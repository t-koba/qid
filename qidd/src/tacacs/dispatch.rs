use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use qid_core::state::PasswordCredentials;
use qid_core::throttle::FailureBudget;
use qid_network::{
    AccountingLineSink, TacacsAccountingReply, TacacsAuthorizationReply,
    encode_tacacs_accounting_reply, encode_tacacs_authorization_reply,
    parse_tacacs_accounting_request, parse_tacacs_authorization_request,
};
use qid_session::auth::PasswordPolicy;
use qid_storage::AnyRepository;
use tokio::io::AsyncWrite;
use tokio::sync::watch;

use super::authentication::handle_authentication;
use super::authorization::{authorization_pass, tacacs_user_exists};
use super::{Pending, write_response_or_shutdown};

/// This server only emits GETUSER/GETPASS continuations; any other status
/// (PASS/FAIL/ERROR, plus RESTART/FOLLOW which we never emit) completes the
/// session.
fn authentication_is_terminal(wire_body: &[u8]) -> bool {
    !matches!(
        wire_body.first().copied(),
        Some(
            qid_network::tacacs::AUTHEN_STATUS_GETDATA
                | qid_network::tacacs::AUTHEN_STATUS_GETUSER
                | qid_network::tacacs::AUTHEN_STATUS_GETPASS
        )
    )
}

/// Serve one authentication exchange and return whether the connection stays open.
#[allow(clippy::too_many_arguments)]
pub(super) async fn serve_authentication<W, F>(
    session_id: u32,
    clear: &[u8],
    pending: &mut HashMap<u32, Pending>,
    repo: &Arc<AnyRepository>,
    password_contexts: &BTreeMap<String, Arc<dyn PasswordCredentials>>,
    realm_id: &str,
    password_policy: PasswordPolicy,
    failure_budget: &Arc<FailureBudget>,
    writer: &mut W,
    shutdown: &mut watch::Receiver<bool>,
    reply_for: &F,
    first_reply: &mut bool,
    single_connect: &mut bool,
    negotiated: bool,
) -> bool
where
    W: AsyncWrite + Unpin,
    F: Fn(Vec<u8>) -> Option<Vec<u8>>,
{
    let wire = handle_authentication(
        session_id,
        clear,
        pending,
        repo,
        password_contexts,
        realm_id,
        password_policy,
        failure_budget,
    )
    .await;
    let Some(wire_body) = wire else {
        return false;
    };
    let terminal = authentication_is_terminal(&wire_body);
    let Some(wire) = reply_for(wire_body) else {
        return false;
    };
    if !write_response_or_shutdown(writer, &wire, shutdown).await {
        return false;
    }
    *first_reply = false;
    *single_connect = negotiated;
    negotiated || !terminal
}

/// Serve one authorization exchange and return whether the connection stays open.
#[allow(clippy::too_many_arguments)]
pub(super) async fn serve_authorization<W, F>(
    clear: &[u8],
    repo: &Arc<AnyRepository>,
    realm_id: &str,
    max_priv_lvl: u8,
    writer: &mut W,
    shutdown: &mut watch::Receiver<bool>,
    reply_for: &F,
    first_reply: &mut bool,
    single_connect: &mut bool,
    negotiated: bool,
) -> bool
where
    W: AsyncWrite + Unpin,
    F: Fn(Vec<u8>) -> Option<Vec<u8>>,
{
    let request = match parse_tacacs_authorization_request(clear) {
        Ok(request) => request,
        Err(_) => return false,
    };
    let (status, arguments) = if tacacs_user_exists(repo, realm_id, &request.user).await {
        authorization_pass(request, max_priv_lvl)
    } else {
        (qid_network::tacacs::AUTHOR_STATUS_FAIL, Vec::new())
    };
    let clear_body = match encode_tacacs_authorization_reply(&TacacsAuthorizationReply {
        status,
        server_msg: String::new(),
        data: Vec::new(),
        arguments,
    }) {
        Ok(body) => body,
        Err(_) => return false,
    };
    let Some(wire) = reply_for(clear_body) else {
        return false;
    };
    if !write_response_or_shutdown(writer, &wire, shutdown).await {
        return false;
    }
    *first_reply = false;
    *single_connect = negotiated;
    // Authorization is a single request/reply exchange: without
    // negotiation the session (and the connection) ends here.
    negotiated
}

/// Serve one accounting exchange and return whether the connection stays open.
#[allow(clippy::too_many_arguments)]
pub(super) async fn serve_accounting<W, F>(
    clear: &[u8],
    realm_id: &str,
    accounting_sink: &Arc<dyn AccountingLineSink>,
    writer: &mut W,
    shutdown: &mut watch::Receiver<bool>,
    reply_for: &F,
    first_reply: &mut bool,
    single_connect: &mut bool,
    negotiated: bool,
) -> bool
where
    W: AsyncWrite + Unpin,
    F: Fn(Vec<u8>) -> Option<Vec<u8>>,
{
    let request = match parse_tacacs_accounting_request(clear) {
        Ok(request) => request,
        Err(_) => return false,
    };
    let line = serde_json::json!({
        "realm": realm_id,
        "user": request.user,
        "arguments": request.arguments,
        "flags": request.flags,
        "authen_method": request.authentication_method,
        "priv_lvl": request.privilege_level,
        "authen_type": request.authentication_type,
        "authen_service": request.authentication_service,
        "port": request.port,
        "remote_address": request.remote_address,
    })
    .to_string();
    let status = match accounting_sink.record(line).await {
        Ok(()) => qid_network::tacacs::ACCT_STATUS_SUCCESS,
        Err(_) => qid_network::tacacs::ACCT_STATUS_ERROR,
    };
    let clear_body = match encode_tacacs_accounting_reply(&TacacsAccountingReply {
        status,
        server_msg: String::new(),
        data: Vec::new(),
    }) {
        Ok(body) => body,
        Err(_) => return false,
    };
    let Some(wire) = reply_for(clear_body) else {
        return false;
    };
    if !write_response_or_shutdown(writer, &wire, shutdown).await {
        return false;
    }
    *first_reply = false;
    *single_connect = negotiated;
    // Accounting is a single request/reply exchange: without
    // negotiation the session (and the connection) ends here.
    negotiated
}
