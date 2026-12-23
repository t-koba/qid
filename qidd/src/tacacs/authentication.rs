use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use qid_core::state::PasswordCredentials;
use qid_core::throttle::FailureBudget;
use qid_network::{
    TacacsAuthenticationReply, TacacsAuthenticationStart, encode_tacacs_authentication_reply,
    parse_tacacs_authentication_continue, parse_tacacs_authentication_start,
};
use qid_session::auth::PasswordPolicy;
use qid_storage::AnyRepository;

use super::Pending;
use super::authorization::verify_tacacs_password;

#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_authentication(
    session_id: u32,
    clear: &[u8],
    pending: &mut HashMap<u32, Pending>,
    repo: &Arc<AnyRepository>,
    password_contexts: &BTreeMap<String, Arc<dyn PasswordCredentials>>,
    realm_id: &str,
    password_policy: PasswordPolicy,
    failure_budget: &Arc<FailureBudget>,
) -> Option<Vec<u8>> {
    match pending.remove(&session_id) {
        Some(Pending::AwaitingUser) => continue_awaiting_user(session_id, clear, pending),
        Some(Pending::AwaitingPass(user)) => {
            continue_awaiting_password(
                user,
                clear,
                repo,
                password_contexts,
                realm_id,
                password_policy,
                failure_budget,
            )
            .await
        }
        None => {
            start_authentication(
                session_id,
                clear,
                pending,
                repo,
                password_contexts,
                realm_id,
                password_policy,
                failure_budget,
            )
            .await
        }
    }
}

fn continue_awaiting_user(
    session_id: u32,
    clear: &[u8],
    pending: &mut HashMap<u32, Pending>,
) -> Option<Vec<u8>> {
    match parse_tacacs_authentication_continue(clear) {
        Ok(continue_msg) => {
            let user = continue_msg.user_msg.clone();
            pending.insert(session_id, Pending::AwaitingPass(user));
            encode_tacacs_authentication_reply(&TacacsAuthenticationReply {
                status: qid_network::tacacs::AUTHEN_STATUS_GETPASS,
                flags: qid_network::tacacs::AUTHEN_FLAG_NOECHO,
                msg: "Password:".to_string(),
                data: Vec::new(),
            })
            .ok()
        }
        Err(_) => encode_tacacs_authentication_reply(&TacacsAuthenticationReply {
            status: qid_network::tacacs::AUTHEN_STATUS_FAIL,
            flags: 0,
            msg: String::new(),
            data: Vec::new(),
        })
        .ok(),
    }
}

async fn continue_awaiting_password(
    user: String,
    clear: &[u8],
    repo: &Arc<AnyRepository>,
    password_contexts: &BTreeMap<String, Arc<dyn PasswordCredentials>>,
    realm_id: &str,
    password_policy: PasswordPolicy,
    failure_budget: &Arc<FailureBudget>,
) -> Option<Vec<u8>> {
    match parse_tacacs_authentication_continue(clear) {
        Ok(continue_msg) => {
            let password = continue_msg.user_msg.clone();
            if verify_tacacs_password(
                repo,
                password_contexts,
                realm_id,
                &user,
                &password,
                password_policy,
                failure_budget,
            )
            .await
            {
                encode_tacacs_authentication_reply(&TacacsAuthenticationReply {
                    status: qid_network::tacacs::AUTHEN_STATUS_PASS,
                    flags: 0,
                    msg: String::new(),
                    data: Vec::new(),
                })
                .ok()
            } else {
                encode_tacacs_authentication_reply(&TacacsAuthenticationReply {
                    status: qid_network::tacacs::AUTHEN_STATUS_FAIL,
                    flags: 0,
                    msg: String::new(),
                    data: Vec::new(),
                })
                .ok()
            }
        }
        Err(_) => encode_tacacs_authentication_reply(&TacacsAuthenticationReply {
            status: qid_network::tacacs::AUTHEN_STATUS_FAIL,
            flags: 0,
            msg: String::new(),
            data: Vec::new(),
        })
        .ok(),
    }
}

#[allow(clippy::too_many_arguments)]
async fn start_authentication(
    session_id: u32,
    clear: &[u8],
    pending: &mut HashMap<u32, Pending>,
    repo: &Arc<AnyRepository>,
    password_contexts: &BTreeMap<String, Arc<dyn PasswordCredentials>>,
    realm_id: &str,
    password_policy: PasswordPolicy,
    failure_budget: &Arc<FailureBudget>,
) -> Option<Vec<u8>> {
    match parse_tacacs_authentication_start(clear) {
        Ok(start) => match start.authentication_type {
            t if t == qid_network::tacacs::AUTHEN_TYPE_PAP => {
                authenticate_pap(
                    start,
                    repo,
                    password_contexts,
                    realm_id,
                    password_policy,
                    failure_budget,
                )
                .await
            }
            t if t == qid_network::tacacs::AUTHEN_TYPE_ASCII => {
                start_ascii_authentication(session_id, start, pending)
            }
            _ => encode_tacacs_authentication_reply(&TacacsAuthenticationReply {
                status: qid_network::tacacs::AUTHEN_STATUS_FAIL,
                flags: 0,
                msg: String::new(),
                data: Vec::new(),
            })
            .ok(),
        },
        Err(_) => reject_unparsed_start(session_id, clear, pending),
    }
}

async fn authenticate_pap(
    start: TacacsAuthenticationStart,
    repo: &Arc<AnyRepository>,
    password_contexts: &BTreeMap<String, Arc<dyn PasswordCredentials>>,
    realm_id: &str,
    password_policy: PasswordPolicy,
    failure_budget: &Arc<FailureBudget>,
) -> Option<Vec<u8>> {
    let password = match String::from_utf8(start.data.clone()) {
        Ok(password) => password,
        Err(_) => {
            return encode_tacacs_authentication_reply(&TacacsAuthenticationReply {
                status: qid_network::tacacs::AUTHEN_STATUS_FAIL,
                flags: 0,
                msg: String::new(),
                data: Vec::new(),
            })
            .ok();
        }
    };
    if verify_tacacs_password(
        repo,
        password_contexts,
        realm_id,
        &start.user,
        &password,
        password_policy,
        failure_budget,
    )
    .await
    {
        encode_tacacs_authentication_reply(&TacacsAuthenticationReply {
            status: qid_network::tacacs::AUTHEN_STATUS_PASS,
            flags: 0,
            msg: String::new(),
            data: Vec::new(),
        })
        .ok()
    } else {
        encode_tacacs_authentication_reply(&TacacsAuthenticationReply {
            status: qid_network::tacacs::AUTHEN_STATUS_FAIL,
            flags: 0,
            msg: String::new(),
            data: Vec::new(),
        })
        .ok()
    }
}

fn start_ascii_authentication(
    session_id: u32,
    start: TacacsAuthenticationStart,
    pending: &mut HashMap<u32, Pending>,
) -> Option<Vec<u8>> {
    if start.user.is_empty() {
        pending.insert(session_id, Pending::AwaitingUser);
        encode_tacacs_authentication_reply(&TacacsAuthenticationReply {
            status: qid_network::tacacs::AUTHEN_STATUS_GETUSER,
            flags: 0,
            msg: "Username:".to_string(),
            data: Vec::new(),
        })
        .ok()
    } else {
        pending.insert(session_id, Pending::AwaitingPass(start.user.clone()));
        encode_tacacs_authentication_reply(&TacacsAuthenticationReply {
            status: qid_network::tacacs::AUTHEN_STATUS_GETPASS,
            flags: qid_network::tacacs::AUTHEN_FLAG_NOECHO,
            msg: "Password:".to_string(),
            data: Vec::new(),
        })
        .ok()
    }
}

fn reject_unparsed_start(
    session_id: u32,
    clear: &[u8],
    pending: &mut HashMap<u32, Pending>,
) -> Option<Vec<u8>> {
    // Either a stray CONTINUE for an unknown/completed session_id or a
    // malformed START. A CONTINUE here means the session has no pending
    // state, so FAIL only that session and leave every other pending session
    // A body that is neither START nor CONTINUE is a malformed START.
    if parse_tacacs_authentication_continue(clear).is_ok() {
        pending.remove(&session_id);
    }
    encode_tacacs_authentication_reply(&TacacsAuthenticationReply {
        status: qid_network::tacacs::AUTHEN_STATUS_FAIL,
        flags: 0,
        msg: String::new(),
        data: Vec::new(),
    })
    .ok()
}
