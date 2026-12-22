use super::metadata::metadata_realm;
use super::*;

pub(super) async fn check_session_iframe<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
) -> Response {
    let realm = match metadata_realm(&state, None) {
        Ok(realm) => realm,
        Err(error) => return qid_http::error_response(error),
    };
    check_session_iframe_response(&state, &realm.id)
}

pub(super) async fn check_session_iframe_for_realm<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path(realm): Path<String>,
) -> Response {
    check_session_iframe_response(&state, &realm)
}

fn check_session_iframe_response<R: Repository>(
    state: &SharedState<R>,
    realm_id: &str,
) -> Response {
    let cookie_name = match state.realm(realm_id) {
        Some(realm) => realm.browser_session.cookie_name.clone(),
        None => {
            return qid_http::error_response(not_found(format!("realm {realm_id}")));
        }
    };
    let html = format!(
        r#"<!doctype html>
<html>
  <body>
    <script>
      window.addEventListener("message", function(e) {{
        if (typeof e.data !== "object") return;
        switch (e.data.type) {{
          case "op.si.check":
            var sid = readCookie("{cookie_name}");
            setTimeout(function() {{
              if (sid && e.data.sid && sid === e.data.sid) {{
                e.source.postMessage("unchanged", e.origin);
              }} else if (sid && e.data.sid) {{
                e.source.postMessage("changed", e.origin);
              }} else {{
                e.source.postMessage("unchanged", e.origin);
              }}
            }}, 0);
            break;
        }}
      }});
      function readCookie(name) {{
        var match = document.cookie.match(new RegExp("(^| )" + name + "=([^;]+)"));
        return match ? decodeURIComponent(match[2]) : null;
      }}
    </script>
  </body>
</html>"#
    );
    ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], html).into_response()
}
