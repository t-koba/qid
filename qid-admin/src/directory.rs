use super::AdminPermission as Perm;
use super::*;
use qid_core::oauth::{RedirectUriError, is_supported_grant_type, validate_redirect_uri};
use qid_core::web::JsonObject;

pub(crate) async fn list_realms<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let (_admin, _elevation) = admin_read!(state, &headers, Perm::RealmAdmin, None);
    match state.repo.list_realms().await {
        Ok(realms) => {
            let items: Vec<serde_json::Value> = realms
                .into_iter()
                .map(|(id, issuer)| serde_json::json!({ "id": id, "issuer": issuer }))
                .collect();
            (StatusCode::OK, Json(serde_json::json!(items))).into_response()
        }
        Err(e) => qid_http::error_response(e),
    }
}

#[derive(Deserialize)]
pub(crate) struct CreateRealmRequest {
    id: String,
    issuer: String,
    display_name: Option<String>,
}

pub(crate) async fn create_realm<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    JsonObject(req): JsonObject<CreateRealmRequest>,
) -> impl IntoResponse {
    let (_admin, _elevation) = admin_mutation!(state, &headers, Perm::RealmAdmin, None);
    let realm_id = RealmId(req.id.clone());
    match state
        .repo
        .create_realm(
            &TenantId::from(_admin.tenant_id.clone()),
            &realm_id,
            &req.issuer,
            req.display_name.as_deref(),
        )
        .await
    {
        Ok(()) => {
            if let Err(e) = append_admin_audit(
                &state,
                &headers,
                &_admin,
                &_elevation,
                Some(req.id.clone()),
                "realm.create",
                "realm",
                &req.id,
                serde_json::json!({ "issuer": req.issuer, "display_name": req.display_name }),
            )
            .await
            {
                return qid_http::error_response(e);
            }
            (
                StatusCode::CREATED,
                Json(serde_json::json!({ "id": req.id, "issuer": req.issuer })),
            )
                .into_response()
        }
        Err(e) => qid_http::error_response(e),
    }
}

pub(crate) async fn get_realm<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    Path(realm): Path<String>,
) -> impl IntoResponse {
    let (_admin, _elevation) = admin_read!(state, &headers, Perm::RealmAdmin, Some(&realm));
    match state.repo.get_realm_issuer(&RealmId(realm.clone())).await {
        Ok(Some(issuer)) => {
            let display_name = state
                .config
                .realms
                .iter()
                .find(|r| r.id == realm)
                .and_then(|r| r.display_name.clone());
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "id": realm,
                    "issuer": issuer,
                    "display_name": display_name,
                })),
            )
                .into_response()
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "realm not found" })),
        )
            .into_response(),
        Err(e) => qid_http::error_response(e),
    }
}

pub(crate) async fn delete_realm<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    Path(realm): Path<String>,
) -> impl IntoResponse {
    let (_admin, _elevation) = admin_mutation!(state, &headers, Perm::RealmAdmin, Some(&realm));
    audit_no_content(
        state
            .repo
            .delete_realm(&RealmId(realm.clone()), &_admin.tenant_id.clone().into())
            .await,
        &state,
        &headers,
        &_admin,
        &_elevation,
        Some(realm.clone()),
        "realm.delete",
        "realm",
        &realm,
        serde_json::json!({}),
    )
    .await
}

// ── Admin overview ────────────────────────────────────────────────────────────

pub(crate) async fn overview<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    Path(realm): Path<String>,
) -> impl IntoResponse {
    let (_admin, _elevation, permissions) = match authorize_admin_any(
        &state,
        &headers,
        &[
            Perm::RealmAdmin,
            Perm::DirectoryAdmin,
            Perm::TenantAdmin,
            Perm::AuditRead,
        ],
        &state.config.admin.security,
        Some(&realm),
    )
    .await
    {
        Ok(context) => context,
        Err(error) => return qid_http::error_response(error),
    };
    let realm_id = RealmId(realm.clone());
    let mut body = serde_json::json!({ "realm_id": realm });
    if permissions.contains(&Perm::RealmAdmin) {
        let issuer = match state.repo.get_realm_issuer(&realm_id).await {
            Ok(issuer) => issuer,
            Err(e) => return qid_http::error_response(e),
        };
        body["issuer"] = serde_json::json!(issuer);
    }
    if permissions.contains(&Perm::DirectoryAdmin) {
        let users = match state.repo.count_users(&realm_id).await {
            Ok(count) => count,
            Err(e) => return qid_http::error_response(e),
        };
        body["users"] = serde_json::json!(users);
    }
    if permissions.contains(&Perm::TenantAdmin) {
        let clients = match state.repo.count_clients(&realm_id).await {
            Ok(count) => count,
            Err(e) => return qid_http::error_response(e),
        };
        body["clients"] = serde_json::json!(clients);
    }
    if permissions.contains(&Perm::AuditRead) {
        let total = match state.repo.count_audit_events(&realm_id).await {
            Ok(count) => count,
            Err(e) => return qid_http::error_response(e),
        };
        let events = match state.repo.list_audit_events(Some(&realm_id), 10).await {
            Ok(events) => events,
            Err(e) => return qid_http::error_response(e),
        };
        let recent: Vec<serde_json::Value> = events
            .into_iter()
            .map(|event| audit_event_json(event, true))
            .collect();
        body["audit_total"] = serde_json::json!(total);
        body["recent_audit_events"] = serde_json::json!(recent);
    }
    (StatusCode::OK, Json(body)).into_response()
}

const ADMIN_UI_HTML: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>qid Admin Overview</title>
</head>
<body>
<h1>qid Admin Overview</h1>
<form id="overview-form">
  <label for="realm">Realm</label>
  <input id="realm" name="realm" type="text" autocomplete="off">
  <button type="submit">Load overview</button>
</form>

<section id="sign-in">
  <h2>Sign in</h2>
  <p>Enter the realm above, then sign in with an administrator account. The overview loads automatically when sign-in satisfies the configured elevation assurance.</p>
  <form id="password-form" method="post" action="/admin/ui">
    <label for="email">Email</label>
    <input id="email" name="email" type="email" autocomplete="username">
    <label for="password">Password</label>
    <input id="password" name="password" type="password" autocomplete="current-password">
    <button type="submit">Sign in with password</button>
    <button type="button" id="passkey-signin">Sign in with passkey</button>
  </form>
  <div id="passkey-enroll-step" hidden>
    <p id="passkey-enroll-status" role="status"></p>
    <button type="button" id="passkey-enroll">Enroll a passkey</button>
  </div>
  <div id="push-step" hidden>
    <p id="push-status" role="status"></p>
    <button type="button" id="push-complete">Complete push sign-in</button>
  </div>
  <form id="totp-form" method="post" action="/admin/ui" hidden>
    <label for="totp-code">Authenticator code</label>
    <input id="totp-code" name="totp-code" type="text" inputmode="numeric" autocomplete="one-time-code">
    <button type="submit">Sign in with authenticator code</button>
  </form>
</section>

<p id="status" role="status" aria-live="polite"></p>
<div id="overview"></div>
<script nonce="__QID_CSP_NONCE__">
(function () {
  'use strict';
  var ROUTES = __QID_ROUTES_JSON__;
  var form = document.getElementById('overview-form');
  var realmInput = document.getElementById('realm');
  var statusEl = document.getElementById('status');
  var overviewEl = document.getElementById('overview');
  var passwordForm = document.getElementById('password-form');
  var emailInput = document.getElementById('email');
  var passwordInput = document.getElementById('password');
  var passkeyButton = document.getElementById('passkey-signin');
  var passkeyEnrollStep = document.getElementById('passkey-enroll-step');
  var passkeyEnrollStatus = document.getElementById('passkey-enroll-status');
  var passkeyEnrollButton = document.getElementById('passkey-enroll');
  var pushStep = document.getElementById('push-step');
  var pushStatus = document.getElementById('push-status');
  var pushCompleteButton = document.getElementById('push-complete');
  var totpForm = document.getElementById('totp-form');
  var totpCodeInput = document.getElementById('totp-code');
  var currentUserId = null;
  var currentUserEmail = null;
  var pendingPush = null;

  function clear(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function showError(error) {
    clear(overviewEl);
    statusEl.textContent = error && error.message ? error.message : String(error);
  }

  function line(parent, label, value) {
    var row = document.createElement('p');
    var strong = document.createElement('strong');
    strong.textContent = label + ': ';
    row.appendChild(strong);
    row.appendChild(document.createTextNode(value === null || value === undefined ? 'null' : String(value)));
    parent.appendChild(row);
  }

  function requireRealm() {
    var realm = realmInput.value.trim();
    if (!realm) {
      throw new Error('Enter a realm.');
    }
    return realm;
  }

  function pathFor(template, realm) {
    return String(template).split(':realm').join(encodeURIComponent(realm));
  }

  function resetSignInState() {
    currentUserId = null;
    currentUserEmail = null;
    pendingPush = null;
    passkeyEnrollStep.hidden = true;
    passkeyEnrollStatus.textContent = '';
    pushStep.hidden = true;
    pushStatus.textContent = '';
    totpForm.hidden = true;
  }

  async function readJson(response) {
    var text = await response.text();
    var data = {};
    if (text) {
      try {
        data = JSON.parse(text);
      } catch (error) {
        data = { error: text };
      }
    }
    if (!response.ok) {
      var message = data && (data.error || data.message)
        ? data.error || data.message
        : (response.statusText || 'request failed');
      var httpError = new Error(response.status + ' ' + message);
      httpError.status = response.status;
      httpError.data = data;
      throw httpError;
    }
    return data;
  }

  async function postJson(path, body) {
    var response = await fetch(path, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    });
    return readJson(response);
  }

  async function loadOverview(realm) {
    clear(overviewEl);
    passkeyEnrollStep.hidden = true;
    passkeyEnrollStatus.textContent = '';
    statusEl.textContent = 'Loading...';
    try {
      var elevationResponse = await fetch(
        pathFor(ROUTES.elevation, realm),
        {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'x-qid-admin-reason': 'admin-overview' }
        }
      );
      var elevation = await readJson(elevationResponse);
      if (!elevation.admin_session_id) {
        throw new Error('elevation response did not include admin_session_id');
      }
      var overviewResponse = await fetch(
        pathFor(ROUTES.overview, realm),
        { headers: { 'x-qid-admin-session-id': elevation.admin_session_id } }
      );
      var data = await readJson(overviewResponse);
      statusEl.textContent = '';
      line(overviewEl, 'Realm', data.realm_id);
      if (Object.prototype.hasOwnProperty.call(data, 'issuer')) {
        line(overviewEl, 'Issuer', data.issuer);
      }
      if (Object.prototype.hasOwnProperty.call(data, 'users')) {
        line(overviewEl, 'Users', data.users);
      }
      if (Object.prototype.hasOwnProperty.call(data, 'clients')) {
        line(overviewEl, 'Clients', data.clients);
      }
      if (Object.prototype.hasOwnProperty.call(data, 'audit_total')) {
        line(overviewEl, 'Audit total', data.audit_total);
        var list = document.createElement('ul');
        var events = Array.isArray(data.recent_audit_events) ? data.recent_audit_events : [];
        if (events.length === 0) {
          var empty = document.createElement('li');
          empty.textContent = 'No recent audit events.';
          list.appendChild(empty);
        } else {
          events.forEach(function (event) {
            var item = document.createElement('li');
            item.textContent = String(event.action) + ' - ' + String(event.actor) + ' - ' + String(event.created_at);
            list.appendChild(item);
          });
        }
        overviewEl.appendChild(list);
      }
    } catch (error) {
      clear(overviewEl);
      var message = error && error.message ? error.message : String(error);
      if (error && error.status === 401 && /step-up/i.test(message)) {
        if (/totp/i.test(message)) {
          totpForm.hidden = false;
          message += ' Complete step-up with a passkey or authenticator code below.';
        } else {
          message += ' Complete step-up with a passkey below.';
        }
        if (currentUserId && currentUserEmail) {
          passkeyEnrollStep.hidden = false;
          passkeyEnrollStatus.textContent =
            'If this account has no passkey, enroll one here, then sign in with it.';
        }
      } else if (error && error.status === 401) {
        message += ' Sign in below, then load the overview again.';
      }
      statusEl.textContent = message;
    }
  }

  function recordSignedInUser(data) {
    if (data && data.user && data.user.id) {
      currentUserId = data.user.id;
      currentUserEmail = data.user.email || emailInput.value.trim();
    }
  }

  async function finishSignIn(realm, data, message) {
    recordSignedInUser(data);
    statusEl.textContent = message;
    await loadOverview(realm);
  }

  async function signInWithPassword() {
    var realm = requireRealm();
    var email = emailInput.value.trim();
    var password = passwordInput.value;
    if (!email) {
      throw new Error('Enter your email.');
    }
    if (!password) {
      throw new Error('Enter your password.');
    }
    try {
      var data = await postJson(pathFor(ROUTES.password, realm), {
        email: email,
        password: password
      });
      if (data.challenge === 'push_required') {
        currentUserId = data.user_id || null;
        pendingPush = {
          userId: data.user_id,
          challengeId: data.challenge_id
        };
        pushStatus.textContent = 'Approve the sign-in on your device'
          + (data.transaction_number ? ' (transaction ' + data.transaction_number + ')' : '')
          + ', then complete the push sign-in.';
        pushStep.hidden = false;
        statusEl.textContent = 'Push approval required.';
        clear(overviewEl);
        return;
      }
      await finishSignIn(realm, data, 'Signed in. Loading overview...');
    } finally {
      passwordInput.value = '';
    }
  }

  async function completePushSignIn() {
    if (!pendingPush) {
      throw new Error('No push sign-in is in progress.');
    }
    var realm = requireRealm();
    var pending = pendingPush;
    var data = await postJson(pathFor(ROUTES.password + '/push/complete', realm), {
      user_id: pending.userId,
      challenge_id: pending.challengeId
    });
    pendingPush = null;
    pushStep.hidden = true;
    pushStatus.textContent = '';
    await finishSignIn(realm, data, 'Push sign-in complete. Loading overview...');
  }

  function base64UrlToBuffer(value) {
    var padding = '';
    var remainder = value.length % 4;
    if (remainder === 2) {
      padding = '==';
    } else if (remainder === 3) {
      padding = '=';
    }
    var base64 = value.replace(/-/g, '+').replace(/_/g, '/') + padding;
    var binary = atob(base64);
    var bytes = new Uint8Array(binary.length);
    for (var i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes.buffer;
  }

  function bufferToBase64Url(buffer) {
    var bytes = new Uint8Array(buffer);
    var binary = '';
    var chunkSize = 32768;
    for (var offset = 0; offset < bytes.length; offset += chunkSize) {
      binary += String.fromCharCode.apply(null, bytes.subarray(offset, offset + chunkSize));
    }
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function bufferField(value, name) {
    if (!value || typeof value.byteLength !== 'number') {
      throw new Error('passkey response did not include ' + name);
    }
    return bufferToBase64Url(value);
  }

  function serializeCredential(credential) {
    var response = {
      clientDataJSON: bufferField(credential.response.clientDataJSON, 'clientDataJSON'),
      authenticatorData: bufferField(credential.response.authenticatorData, 'authenticatorData'),
      signature: bufferField(credential.response.signature, 'signature')
    };
    if (credential.response.userHandle) {
      response.userHandle = bufferField(credential.response.userHandle, 'userHandle');
    }
    return {
      id: typeof credential.id === 'string' && credential.id
        ? credential.id
        : bufferToBase64Url(credential.rawId),
      rawId: bufferField(credential.rawId, 'rawId'),
      type: credential.type,
      response: response
    };
  }

  function serializeRegistrationCredential(credential) {
    return {
      id: typeof credential.id === 'string' && credential.id
        ? credential.id
        : bufferToBase64Url(credential.rawId),
      rawId: bufferField(credential.rawId, 'rawId'),
      type: credential.type,
      response: {
        clientDataJSON: bufferField(credential.response.clientDataJSON, 'clientDataJSON'),
        attestationObject: bufferField(credential.response.attestationObject, 'attestationObject')
      }
    };
  }

  async function enrollPasskey() {
    var realm = requireRealm();
    if (!currentUserId || !currentUserEmail) {
      throw new Error('Sign in with this account’s password before enrolling a passkey.');
    }
    if (!window.PublicKeyCredential || !navigator.credentials || typeof navigator.credentials.create !== 'function') {
      throw new Error('This browser does not support passkey enrollment.');
    }
    passkeyEnrollStatus.textContent = 'Waiting for passkey enrollment...';
    var start = await postJson(pathFor(ROUTES.webauthnRegisterStart, realm), {
      email: currentUserEmail
    });
    if (!start || !start.challenge || typeof start.challenge !== 'object') {
      throw new Error('passkey enrollment did not return a challenge');
    }
    var options = start.challenge;
    if (typeof options.challenge !== 'string' || !options.user || typeof options.user.id !== 'string') {
      throw new Error('passkey enrollment did not return valid creation options');
    }
    options.challenge = base64UrlToBuffer(options.challenge);
    options.user.id = base64UrlToBuffer(options.user.id);
    (options.excludeCredentials || []).forEach(function (credential) {
      if (typeof credential.id === 'string') {
        credential.id = base64UrlToBuffer(credential.id);
      }
    });
    var credential = await navigator.credentials.create({ publicKey: options });
    if (!credential || !credential.response) {
      throw new Error('Passkey enrollment was cancelled or unavailable.');
    }
    await postJson(pathFor(ROUTES.webauthnRegisterFinish, realm), {
      user_id: currentUserId,
      response: serializeRegistrationCredential(credential)
    });
    passkeyEnrollStep.hidden = true;
    passkeyEnrollStatus.textContent = '';
    emailInput.value = currentUserEmail;
    statusEl.textContent = 'Passkey enrolled. Sign in with it to complete the configured elevation requirement.';
  }

  async function signInWithPasskey() {
    var realm = requireRealm();
    var email = (currentUserEmail || emailInput.value).trim();
    if (!email) {
      throw new Error('Enter your email, then sign in with your passkey.');
    }
    if (!window.PublicKeyCredential || !navigator.credentials || typeof navigator.credentials.get !== 'function') {
      throw new Error('This browser does not support passkey sign-in.');
    }
    statusEl.textContent = 'Waiting for your passkey...';
    var start = await postJson(pathFor(ROUTES.webauthnAuthStart, realm), { email: email });
    if (!start || !start.challenge || typeof start.challenge !== 'object') {
      throw new Error('passkey sign-in did not return a challenge');
    }
    var options = start.challenge;
    if (typeof options.challenge !== 'string') {
      throw new Error('passkey sign-in did not return a challenge');
    }
    options.challenge = base64UrlToBuffer(options.challenge);
    (options.allowCredentials || []).forEach(function (credential) {
      if (typeof credential.id === 'string') {
        credential.id = base64UrlToBuffer(credential.id);
      }
    });
    var credential = await navigator.credentials.get({ publicKey: options });
    if (!credential || !credential.response) {
      throw new Error('Passkey sign-in was cancelled or unavailable.');
    }
    var data = await postJson(pathFor(ROUTES.webauthnAuthFinish, realm), {
      email: email,
      response: serializeCredential(credential)
    });
    await finishSignIn(realm, data, 'Passkey sign-in complete. Loading overview...');
  }

  async function signInWithTotp() {
    var realm = requireRealm();
    var code = totpCodeInput.value.trim();
    if (!currentUserId) {
      throw new Error('Sign in with password first, then enter your authenticator code.');
    }
    if (!code) {
      throw new Error('Enter your authenticator code.');
    }
    try {
      var data = await postJson(pathFor(ROUTES.totpAuthenticate, realm), {
        user_id: currentUserId,
        code: code
      });
      await finishSignIn(realm, data, 'Authenticator sign-in complete. Loading overview...');
    } finally {
      totpCodeInput.value = '';
    }
  }

  realmInput.addEventListener('input', resetSignInState);
  form.addEventListener('submit', function (event) {
    event.preventDefault();
    var realm = realmInput.value.trim();
    if (!realm) {
      showError(new Error('Enter a realm.'));
      return;
    }
    loadOverview(realm);
  });
  passwordForm.addEventListener('submit', function (event) {
    event.preventDefault();
    signInWithPassword().catch(showError);
  });
  passkeyButton.addEventListener('click', function () {
    signInWithPasskey().catch(showError);
  });
  passkeyEnrollButton.addEventListener('click', function () {
    enrollPasskey().catch(showError);
  });
  pushCompleteButton.addEventListener('click', function () {
    completePushSignIn().catch(showError);
  });
  totpForm.addEventListener('submit', function (event) {
    event.preventDefault();
    signInWithTotp().catch(showError);
  });
})();
</script>
</body>
</html>
"##;

pub(crate) async fn admin_ui<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
) -> impl IntoResponse {
    // The production CSP layer inserts `script-src 'none'` only when a handler
    // sets no policy (qid-http csp_headers_layer), so this page owns a
    // per-response nonce policy like the self-contained sign-in pages do.
    let nonce = hex::nonce();
    let routes = serde_json::json!({
        "elevation": "/admin/api/v1/:realm/elevation",
        "overview": "/admin/api/v1/:realm/overview",
        "password": state.paths.auth_password,
        "webauthnRegisterStart": state.paths.auth_webauthn_start,
        "webauthnRegisterFinish": state.paths.auth_webauthn_finish,
        "webauthnAuthStart": state.paths.auth_webauthn_auth_start,
        "webauthnAuthFinish": state.paths.auth_webauthn_auth_finish,
        "totpAuthenticate": "/api/v1/:realm/auth/totp/authenticate",
    });
    // A configured path is server configuration, but keep a literal
    // `</script>` out of the inline script regardless of path validation.
    let routes_json = routes.to_string().replace('<', "\\u003c");
    let page = ADMIN_UI_HTML
        .replace("__QID_CSP_NONCE__", &nonce)
        .replace("__QID_ROUTES_JSON__", &routes_json);
    let csp = format!(
        "default-src 'none'; script-src 'nonce-{nonce}'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    );
    let mut response = axum::response::Html(page).into_response();
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    if let Ok(value) = axum::http::HeaderValue::from_str(&csp) {
        response
            .headers_mut()
            .insert(axum::http::header::CONTENT_SECURITY_POLICY, value);
    }
    response
}

mod hex {
    use rand::RngCore;

    /// 32 random bytes as lowercase hex: a CSP `nonce` value.
    pub(crate) fn nonce() -> String {
        let mut bytes = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        let mut out = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            out.push_str(&format!("{byte:02x}"));
        }
        out
    }
}

// ── User handlers ─────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub(crate) struct DirectoryListQuery {
    limit: Option<usize>,
    offset: Option<usize>,
}

fn directory_page(query: &DirectoryListQuery) -> (usize, usize) {
    (
        query.offset.unwrap_or(0),
        query.limit.unwrap_or(100).min(500),
    )
}

pub(crate) async fn list_users<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    Path(realm): Path<String>,
    Query(query): Query<DirectoryListQuery>,
) -> impl IntoResponse {
    let (_admin, _elevation) = admin_read!(state, &headers, Perm::DirectoryAdmin, Some(&realm));
    let (offset, limit) = directory_page(&query);
    match state
        .repo
        .list_users_page(&RealmId(realm), offset, limit)
        .await
    {
        Ok(users) => {
            let items: Vec<serde_json::Value> = users
                .into_iter()
                .map(|u| {
                    serde_json::json!({
                        "id": u.id,
                        "realm_id": u.realm_id,
                        "email": u.email,
                        "email_verified": u.email_verified,
                        "display_name": u.display_name,
                    })
                })
                .collect();
            (StatusCode::OK, Json(serde_json::json!(items))).into_response()
        }
        Err(e) => qid_http::error_response(e),
    }
}

#[derive(Deserialize)]
pub(crate) struct CreateUserRequest {
    id: Option<String>,
    email: String,
    display_name: Option<String>,
}

pub(crate) async fn create_user<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path(realm): Path<String>,
    headers: HeaderMap,
    JsonObject(req): JsonObject<CreateUserRequest>,
) -> impl IntoResponse {
    let (_admin, _elevation) = admin_mutation!(state, &headers, Perm::DirectoryAdmin, Some(&realm));
    let user_id = req.id.unwrap_or_else(|| Ulid::new().to_string());
    let user = User {
        id: user_id.clone(),
        realm_id: realm.clone(),
        email: Some(req.email),
        email_verified: false,
        display_name: req.display_name,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    match state.repo.create_user(&user).await {
        Ok(()) => {
            if let Err(e) = append_admin_audit(
                &state,
                &headers,
                &_admin,
                &_elevation,
                Some(realm.clone()),
                "user.create",
                "user",
                &user_id,
                serde_json::json!({ "email": user.email, "display_name": user.display_name }),
            )
            .await
            {
                return qid_http::error_response(e);
            }
            (
                StatusCode::CREATED,
                Json(serde_json::json!({
                    "id": user_id,
                    "realm_id": realm,
                    "email": user.email,
                    "email_verified": false,
                    "display_name": user.display_name,
                })),
            )
                .into_response()
        }
        Err(e) => qid_http::error_response(e),
    }
}

pub(crate) async fn get_user<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    Path((realm, user_id)): Path<(String, String)>,
) -> impl IntoResponse {
    let (_admin, _elevation) = admin_read!(state, &headers, Perm::DirectoryAdmin, Some(&realm));
    match state.repo.get_user_by_id(&user_id).await {
        Ok(Some(u)) => {
            if u.realm_id != realm {
                return qid_http::error_response(QidError::NotFound {
                    resource: format!("user {user_id}"),
                });
            }
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "id": u.id,
                    "realm_id": u.realm_id,
                    "email": u.email,
                    "email_verified": u.email_verified,
                    "display_name": u.display_name,
                })),
            )
                .into_response()
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "user not found" })),
        )
            .into_response(),
        Err(e) => qid_http::error_response(e),
    }
}

#[derive(Deserialize)]
pub(crate) struct UpdateUserRequest {
    email: Option<String>,
    display_name: Option<String>,
    email_verified: Option<bool>,
}

pub(crate) async fn update_user<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path((realm, user_id)): Path<(String, String)>,
    headers: HeaderMap,
    JsonObject(req): JsonObject<UpdateUserRequest>,
) -> impl IntoResponse {
    let (_admin, _elevation) = admin_mutation!(state, &headers, Perm::DirectoryAdmin, Some(&realm));
    let patch = qid_storage::UserPatch {
        email: req.email.map(Some),
        display_name: req.display_name,
        email_verified: req.email_verified,
    };
    match state.repo.update_user(&realm, &user_id, patch).await {
        Ok((before, updated)) => {
            if let Err(e) = append_admin_audit(
                &state,
                &headers,
                &_admin,
                &_elevation,
                Some(realm),
                "user.update",
                "user",
                &user_id,
                serde_json::json!({
                    "email_changed": before.email != updated.email,
                    "display_name_changed": before.display_name != updated.display_name,
                    "email_verified_changed": before.email_verified != updated.email_verified,
                }),
            )
            .await
            {
                return qid_http::error_response(e);
            }
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "id": updated.id,
                    "realm_id": updated.realm_id,
                    "email": updated.email,
                    "email_verified": updated.email_verified,
                    "display_name": updated.display_name,
                })),
            )
                .into_response()
        }
        Err(e) => qid_http::error_response(e),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PutAttestation {
    trust_framework: String,
    expires_at_epoch_seconds: u64,
    claims: std::collections::BTreeMap<String, String>,
}

pub(crate) async fn put_attestation<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    Path(target): Path<(String, String)>,
    body: Result<JsonObject<PutAttestation>, QidError>,
) -> impl IntoResponse {
    // Typed deserialization diagnostics can contain submitted values.
    let Ok(JsonObject(request)) = body else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    mutate_attestation(state, headers, target, Some(request)).await
}

pub(crate) async fn revoke_attestation<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    Path(target): Path<(String, String)>,
) -> impl IntoResponse {
    mutate_attestation(state, headers, target, None).await
}

async fn mutate_attestation<R: Repository>(
    state: Arc<SharedState<R>>,
    headers: HeaderMap,
    (realm, user_id): (String, String),
    request: Option<PutAttestation>,
) -> axum::response::Response {
    let (admin, elevation) = admin_mutation!(state, &headers, Perm::DirectoryAdmin, Some(&realm));
    let Some(config) = state.config.realms.iter().find(|r| r.id == realm) else {
        return StatusCode::FORBIDDEN.into_response();
    };
    let ciam = &config.protocols.ciam;
    let policy = &ciam.attestation;
    // Elevation binds subject to the live source session's user, not the admin ID.
    if admin.subject == user_id
        || !policy.trusted_admin_ids.contains(&admin.id)
        || request.as_ref().is_some_and(|req| {
            !ciam.identity_proofing
                || !policy.allowed_frameworks.contains(&req.trust_framework)
                || req
                    .claims
                    .keys()
                    .any(|name| !policy.allowed_claims.contains(name))
        })
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    match state.repo.get_user_by_id(&user_id).await {
        Ok(Some(user)) if user.realm_id == realm => (),
        Ok(_) => return StatusCode::NOT_FOUND.into_response(),
        Err(error) => return qid_http::error_response(error),
    }
    let action = if request.is_some() {
        "ciam.attestation.put"
    } else {
        "ciam.attestation.revoke"
    };
    let audit = match admin_audit_event(
        &state,
        &headers,
        &admin,
        &elevation,
        Some(realm.clone()),
        action,
        "user",
        &user_id,
        serde_json::json!({}),
    ) {
        Ok(event) => event,
        Err(error) => return qid_http::error_response(error),
    };
    let result = if let Some(req) = request {
        let snapshot = qid_core::identity_assurance::Attestation {
            realm_id: realm,
            user_id,
            trust_framework: req.trust_framework,
            verified_at_epoch_seconds: audit.created_at,
            expires_at_epoch_seconds: req.expires_at_epoch_seconds,
            claims: req.claims,
        };
        state
            .repo
            .put_ciam_attestation(&snapshot, audit.created_at, &audit)
            .await
    } else {
        state
            .repo
            .revoke_ciam_attestation(&RealmId(realm), &user_id, &audit)
            .await
    };
    match result {
        Ok(()) => StatusCode::NO_CONTENT,
        Err(error) => {
            StatusCode::from_u16(error.status_code()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
    .into_response()
}

pub(crate) async fn delete_user<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path((realm, user_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let (_admin, _elevation) = admin_mutation!(state, &headers, Perm::DirectoryAdmin, Some(&realm));
    let existing = match state.repo.get_user_by_id(&user_id).await {
        Ok(Some(user)) => user,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": "user not found" })),
            )
                .into_response();
        }
        Err(error) => return qid_http::error_response(error),
    };
    if existing.realm_id != realm {
        return qid_http::error_response(QidError::NotFound {
            resource: format!("user {user_id}"),
        });
    }
    audit_no_content(
        state.repo.delete_user(&user_id, Some(&realm)).await,
        &state,
        &headers,
        &_admin,
        &_elevation,
        Some(realm),
        "user.delete",
        "user",
        &user_id,
        serde_json::json!({}),
    )
    .await
}

// ── Client handlers ───────────────────────────────────────────────────────────

pub(crate) async fn list_clients<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    Path(realm): Path<String>,
    Query(query): Query<DirectoryListQuery>,
) -> impl IntoResponse {
    let (_admin, _elevation) = admin_read!(state, &headers, Perm::TenantAdmin, Some(&realm));
    let (offset, limit) = directory_page(&query);
    match state
        .repo
        .list_clients_page(&RealmId(realm), offset, limit)
        .await
    {
        Ok(clients) => {
            let items: Vec<serde_json::Value> = clients
                .into_iter()
                .map(|c| {
                    serde_json::json!({
                        "id": c.id,
                        "realm_id": c.realm_id,
                        "client_id": c.client_id,
                        "client_type": c.client_type,
                        "redirect_uris": c.redirect_uris,
                        "grant_types": c.grant_types,
                    })
                })
                .collect();
            (StatusCode::OK, Json(serde_json::json!(items))).into_response()
        }
        Err(e) => qid_http::error_response(e),
    }
}

fn validate_client_grant_types(
    realm: &str,
    client_id: &str,
    grant_types: &[String],
) -> QidResult<()> {
    if let Some(grant) = grant_types
        .iter()
        .find(|grant| !is_supported_grant_type(grant))
    {
        return Err(QidError::BadRequest {
            message: format!(
                "realm {realm} client {client_id} has unsupported grant_type: {grant}"
            ),
        });
    }
    Ok(())
}

fn validate_client_redirect_uris(
    realm: &str,
    client_id: &str,
    redirect_uris: &[String],
) -> QidResult<()> {
    for uri in redirect_uris {
        let reason = match validate_redirect_uri(uri) {
            Ok(()) => continue,
            Err(RedirectUriError::Wildcard) => "must not contain wildcards".to_string(),
            Err(RedirectUriError::Fragment) => "must not contain a fragment".to_string(),
            Err(RedirectUriError::InsecureScheme) => {
                "must use https except loopback http".to_string()
            }
            Err(RedirectUriError::InvalidUrl(detail)) => format!("is not valid: {detail}"),
        };
        return Err(QidError::BadRequest {
            message: format!("realm {realm} client {client_id} redirect_uri {uri} {reason}"),
        });
    }
    Ok(())
}

#[derive(Deserialize)]
pub(crate) struct CreateClientRequest {
    client_id: String,
    client_type: ClientType,
    client_secret: Option<String>,
    redirect_uris: Vec<String>,
    grant_types: Vec<String>,
}

pub(crate) async fn create_client<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path(realm): Path<String>,
    headers: HeaderMap,
    JsonObject(req): JsonObject<CreateClientRequest>,
) -> impl IntoResponse {
    let (_admin, _elevation) = admin_mutation!(state, &headers, Perm::AppAdmin, Some(&realm));
    if let Err(e) = validate_client_grant_types(&realm, &req.client_id, &req.grant_types) {
        return qid_http::error_response(e);
    }
    if let Err(e) = validate_client_redirect_uris(&realm, &req.client_id, &req.redirect_uris) {
        return qid_http::error_response(e);
    }
    let token_endpoint_auth_method = match req.client_type {
        ClientType::Public => "none".to_string(),
        ClientType::Confidential => qid_core::models::default_token_endpoint_auth_method(),
    };
    let client_secret_hash = match req.client_type {
        ClientType::Public => {
            if req.client_secret.is_some() {
                return qid_http::error_response(QidError::BadRequest {
                    message: "public clients must not declare client_secret".to_string(),
                });
            }
            None
        }
        ClientType::Confidential => {
            let Some(secret) = req.client_secret.as_deref() else {
                return qid_http::error_response(QidError::BadRequest {
                    message: "confidential clients require client_secret".to_string(),
                });
            };
            Some(qid_core::util::client_secret_hash(secret))
        }
    };
    let client = Client {
        id: Ulid::new().to_string(),
        realm_id: realm.clone(),
        client_id: req.client_id,
        client_type: req.client_type,
        token_endpoint_auth_method,
        client_secret_hash,
        mtls_certificate_thumbprints: Vec::new(),
        jwks: qid_core::models::default_client_jwks(),
        redirect_uris: req.redirect_uris,
        grant_types: req.grant_types,
        client_name: None,
        client_uri: None,
        logo_uri: None,
        contacts: Vec::new(),
        post_logout_redirect_uris: Vec::new(),
        default_max_age: None,
        require_auth_time: false,
        sector_identifier_uri: None,
        subject_type: None,
        backchannel_logout_uri: None,
        frontchannel_logout_uri: None,
        backchannel_client_notification_endpoint: None,
        require_pushed_authorization_requests: false,
    };
    match state.repo.create_client(&client).await {
        Ok(()) => {
            if let Err(e) = append_admin_audit(
                &state,
                &headers,
                &_admin,
                &_elevation,
                Some(realm),
                "client.create",
                "client",
                &client.client_id,
                serde_json::json!({
                    "client_type": client.client_type,
                    "redirect_uris": client.redirect_uris,
                    "grant_types": client.grant_types,
                }),
            )
            .await
            {
                return qid_http::error_response(e);
            }
            (
                StatusCode::CREATED,
                Json(serde_json::json!({
                    "id": client.id,
                    "realm_id": client.realm_id,
                    "client_id": client.client_id,
                    "client_type": client.client_type,
                    "redirect_uris": client.redirect_uris,
                    "grant_types": client.grant_types,
                })),
            )
                .into_response()
        }
        Err(e) => qid_http::error_response(e),
    }
}

pub(crate) async fn delete_client<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path((realm, client_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let (_admin, _elevation) = admin_mutation!(state, &headers, Perm::AppAdmin, Some(&realm));
    let client = match state
        .repo
        .get_client_by_client_id(&RealmId(realm.clone()), &client_id)
        .await
    {
        Ok(Some(c)) => c,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": "client not found" })),
            )
                .into_response();
        }
        Err(e) => return qid_http::error_response(e),
    };
    audit_no_content(
        state
            .repo
            .delete_client(&RealmId::from(realm.clone()), &client.id)
            .await,
        &state,
        &headers,
        &_admin,
        &_elevation,
        Some(realm),
        "client.delete",
        "client",
        &client_id,
        serde_json::json!({ "client_internal_id": client.id }),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admin_client_grant_validation_accepts_extension_grant() {
        let grants = vec!["urn:ietf:params:oauth:grant-type:jwt-bearer".to_string()];
        assert!(validate_client_grant_types("corp", "worker", &grants).is_ok());
    }

    #[test]
    fn admin_client_grant_validation_rejects_typo() {
        let grants = vec!["authorization_codee".to_string()];
        let err = validate_client_grant_types("corp", "worker", &grants).unwrap_err();
        assert!(matches!(err, QidError::BadRequest { .. }));
        assert!(
            err.message().contains(
                "realm corp client worker has unsupported grant_type: authorization_codee"
            ),
            "{}",
            err.message()
        );
    }
}
