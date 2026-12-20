use anyhow::Context;
use qid_core::config::{
    DeploymentProfile, NetworkAaaProtocolConfig, QidConfig, RadiusTlsProfile, RealmConfig,
};
use qid_core::tenant::RealmId;
use qid_storage::{AnyRepository, UserRepository};
use std::sync::Arc;
use tokio::sync::oneshot;
use tracing::{info, warn};

use super::radius_eap_tls::{self, RadSecEapRequest};
use super::tacacs;

/// One network-AAA listener: its shutdown signal plus the task serving it.
///
/// The task holds its own repository clone and exits when the shutdown
/// signal fires (or the sender is dropped); awaiting the task releases that
/// clone, so all handles must be awaited before the repository is closed.
#[derive(Debug)]
pub(super) struct NetworkAaaListenerHandle {
    pub(super) shutdown: oneshot::Sender<()>,
    pub(super) task: tokio::task::JoinHandle<()>,
}

/// Signal every listener, then await every task. Tasks are awaited in order;
/// each one releases its repository clone on exit.
pub(super) async fn stop_network_aaa_listeners(handles: Vec<NetworkAaaListenerHandle>) {
    let mut tasks = Vec::with_capacity(handles.len());
    for handle in handles {
        let _ = handle.shutdown.send(());
        tasks.push(handle.task);
    }
    join_network_aaa_listener_tasks(tasks).await;
}

pub(super) async fn join_network_aaa_listener_tasks(tasks: Vec<tokio::task::JoinHandle<()>>) {
    for task in tasks {
        if let Err(error) = task.await {
            warn!(%error, "network-AAA listener task failed during shutdown");
        }
    }
}

pub(super) async fn start_network_aaa_listeners(
    config: &QidConfig,
    repo: Arc<AnyRepository>,
) -> anyhow::Result<Vec<NetworkAaaListenerHandle>> {
    if !matches!(config.profile, DeploymentProfile::NetworkAaa) {
        return Ok(Vec::new());
    }

    let mut handles = Vec::new();
    if let Err(error) = start_network_aaa_listeners_inner(config, repo, &mut handles).await {
        stop_network_aaa_listeners(handles).await;
        return Err(error);
    }
    Ok(handles)
}

async fn start_network_aaa_listeners_inner(
    config: &QidConfig,
    repo: Arc<AnyRepository>,
    handles: &mut Vec<NetworkAaaListenerHandle>,
) -> anyhow::Result<()> {
    for realm in &config.realms {
        let network_aaa = &realm.protocols.network_aaa;
        let sink = network_aaa_accounting_sink(realm, network_aaa)?;
        ensure_network_aaa_transport(realm, network_aaa)?;
        let authorizer = build_radius_authorizer(repo.clone(), &realm.id, network_aaa.eap_tls);
        let eap_tls = radius_eap_tls::RadiusEapTls::new(realm).with_context(|| {
            format!("failed to configure RADIUS EAP-TLS for realm {}", realm.id)
        })?;

        let (radsec_eap_tx, radsec_eap_rx) = if network_aaa.radius_tls && eap_tls.is_some() {
            // One pending handoff; additional TLS requests wait in their connection task.
            let (tx, rx) = tokio::sync::mpsc::channel(1);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };

        start_radius_authentication_listener(
            realm,
            network_aaa,
            &repo,
            &authorizer,
            eap_tls,
            radsec_eap_rx,
            handles,
        )
        .await?;
        start_radius_accounting_listener(realm, network_aaa, &sink, handles).await?;
        start_tacacs_listener(realm, config, network_aaa, &repo, &sink, handles).await?;
        start_radius_coa_listener(realm, network_aaa, handles).await?;
        start_radius_tls_listener(
            realm,
            network_aaa,
            authorizer,
            radsec_eap_tx,
            &sink,
            handles,
        )
        .await?;
    }

    Ok(())
}

fn network_aaa_accounting_sink(
    realm: &RealmConfig,
    network_aaa: &NetworkAaaProtocolConfig,
) -> anyhow::Result<Arc<dyn qid_network::AccountingLineSink>> {
    Ok(Arc::new(qid_network::StdoutAccountingLineSink::stdout_with(
        usize::try_from(network_aaa.accounting_sink_queue_capacity).map_err(|_| {
            anyhow::anyhow!(
                "accounting_sink_queue_capacity for realm {} must fit in usize on this platform",
                realm.id
            )
        })?,
        std::time::Duration::from_secs(network_aaa.accounting_sink_record_timeout_seconds),
    )))
}

fn ensure_network_aaa_transport(
    realm: &RealmConfig,
    network_aaa: &NetworkAaaProtocolConfig,
) -> anyhow::Result<()> {
    if !(network_aaa.radius || network_aaa.radius_tls) {
        anyhow::bail!(
            "profile network-aaa requires an authentication transport for realm {}",
            realm.id
        );
    }
    Ok(())
}

fn network_aaa_shared_secret(network_aaa: &NetworkAaaProtocolConfig) -> anyhow::Result<Vec<u8>> {
    network_aaa
        .shared_secret
        .as_deref()
        .map(|secret| secret.as_bytes().to_vec())
        .context("network-aaa shared_secret is required for legacy RADIUS")
}

async fn start_radius_authentication_listener(
    realm: &RealmConfig,
    network_aaa: &NetworkAaaProtocolConfig,
    repo: &Arc<AnyRepository>,
    authorizer: &qid_network::server::RadiusAccessAuthorizer,
    eap_tls: Option<radius_eap_tls::RadiusEapTls>,
    radsec_eap_rx: Option<tokio::sync::mpsc::Receiver<RadSecEapRequest>>,
    handles: &mut Vec<NetworkAaaListenerHandle>,
) -> anyhow::Result<()> {
    let auth_socket = if network_aaa.radius {
        let secret = network_aaa_shared_secret(network_aaa)?;
        let auth_bind = parse_network_bind(
            network_aaa.radius_authentication_bind.as_deref(),
            "radius_authentication_bind",
            &realm.id,
        )?;
        let socket = tokio::net::UdpSocket::bind(auth_bind)
            .await
            .with_context(|| {
                format!(
                    "failed to bind RADIUS authentication listener for realm {}",
                    realm.id
                )
            })?;
        info!(realm = %realm.id, bind = %auth_bind, "starting RADIUS authentication listener");
        Some((socket, secret))
    } else {
        None
    };
    if eap_tls.is_some() || auth_socket.is_some() {
        let (auth_tx, auth_rx) = oneshot::channel();
        let auth_realm = realm.id.clone();
        let auth_repo = repo.clone();
        let auth_authorizer = authorizer.clone();
        let auth_cache_config = network_aaa.radius_udp_duplicate_cache;
        let auth_task = tokio::spawn(async move {
            if let Some(eap_tls) = eap_tls {
                eap_tls
                    .serve(
                        auth_socket,
                        auth_authorizer,
                        auth_repo,
                        radsec_eap_rx,
                        auth_rx,
                    )
                    .await;
            } else if let Some((auth_socket, auth_secret)) = auth_socket
                && let Err(error) =
                    qid_network::server::run_radius_server_with_socket_and_cache_config(
                        auth_socket,
                        auth_secret,
                        auth_authorizer,
                        auth_cache_config,
                        auth_rx,
                    )
                    .await
            {
                tracing::error!(realm = %auth_realm, error = %error, "RADIUS authentication listener stopped");
            }
        });
        handles.push(NetworkAaaListenerHandle {
            shutdown: auth_tx,
            task: auth_task,
        });
    }
    Ok(())
}

async fn start_radius_accounting_listener(
    realm: &RealmConfig,
    network_aaa: &NetworkAaaProtocolConfig,
    sink: &Arc<dyn qid_network::AccountingLineSink>,
    handles: &mut Vec<NetworkAaaListenerHandle>,
) -> anyhow::Result<()> {
    if network_aaa.accounting {
        let accounting_secret = network_aaa_shared_secret(network_aaa)?;
        let accounting_bind = parse_network_bind(
            network_aaa.accounting_bind.as_deref(),
            "accounting_bind",
            &realm.id,
        )?;
        let accounting_socket = tokio::net::UdpSocket::bind(accounting_bind)
            .await
            .with_context(|| {
                format!(
                    "failed to bind RADIUS accounting listener for realm {}",
                    realm.id
                )
            })?;
        let (accounting_tx, accounting_rx) = oneshot::channel();
        let accounting_realm = realm.id.clone();
        let accounting_sink = sink.clone();
        let accounting_task = tokio::spawn(async move {
            info!(realm = %accounting_realm, bind = %accounting_bind, "starting RADIUS accounting listener");
            if let Err(error) = qid_network::server::run_radius_accounting_server_with_socket(
                accounting_socket,
                accounting_secret,
                accounting_sink,
                accounting_rx,
            )
            .await
            {
                tracing::error!(realm = %accounting_realm, error = %error, "RADIUS accounting listener stopped");
            }
        });
        handles.push(NetworkAaaListenerHandle {
            shutdown: accounting_tx,
            task: accounting_task,
        });
    }
    Ok(())
}

async fn start_tacacs_listener(
    realm: &RealmConfig,
    config: &QidConfig,
    network_aaa: &NetworkAaaProtocolConfig,
    repo: &Arc<AnyRepository>,
    sink: &Arc<dyn qid_network::AccountingLineSink>,
    handles: &mut Vec<NetworkAaaListenerHandle>,
) -> anyhow::Result<()> {
    if network_aaa.tacacs_plus {
        let secret = network_aaa_shared_secret(network_aaa)?;
        let bind = parse_network_bind(
            network_aaa.tacacs_plus_bind.as_deref(),
            "tacacs_plus_bind",
            &realm.id,
        )?;
        let listener = tokio::net::TcpListener::bind(bind)
            .await
            .with_context(|| format!("failed to bind TACACS+ listener for realm {}", realm.id))?;
        let password_contexts =
            qid_crypto::resolve_password_contexts(config).with_context(|| {
                format!(
                    "failed to resolve password contexts for TACACS+ realm {}",
                    realm.id
                )
            })?;
        let (tx, rx) = oneshot::channel();
        let tacacs_realm = realm.id.clone();
        let tacacs_repo = repo.clone();
        let tacacs_max_priv_lvl = network_aaa.tacacs_plus_max_priv_lvl;
        let tacacs_single_connect_idle_timeout = std::time::Duration::from_secs(
            network_aaa.tacacs_plus_single_connect_idle_timeout_seconds,
        );
        let tacacs_password_policy =
            qid_session::auth::PasswordPolicy::from_config(&realm.authentication.password);
        let accounting_sink = sink.clone();
        let tacacs_task = tokio::spawn(async move {
            info!(realm = %tacacs_realm, bind = %bind, "starting TACACS+ listener");
            tacacs::serve_tacacs(
                listener,
                secret,
                tacacs_realm,
                tacacs_repo,
                password_contexts,
                tacacs_max_priv_lvl,
                tacacs_single_connect_idle_timeout,
                tacacs_password_policy,
                accounting_sink,
                rx,
            )
            .await;
        });
        handles.push(NetworkAaaListenerHandle {
            shutdown: tx,
            task: tacacs_task,
        });
    }
    Ok(())
}

async fn start_radius_coa_listener(
    realm: &RealmConfig,
    network_aaa: &NetworkAaaProtocolConfig,
    handles: &mut Vec<NetworkAaaListenerHandle>,
) -> anyhow::Result<()> {
    if network_aaa.coa {
        let coa_secret = network_aaa_shared_secret(network_aaa)?;
        let coa_bind = parse_network_bind(network_aaa.coa_bind.as_deref(), "coa_bind", &realm.id)?;
        let coa_socket = tokio::net::UdpSocket::bind(coa_bind)
            .await
            .with_context(|| {
                format!("failed to bind RADIUS CoA listener for realm {}", realm.id)
            })?;
        let (coa_tx, coa_rx) = oneshot::channel();
        let coa_realm = realm.id.clone();
        let coa_task = tokio::spawn(async move {
            info!(realm = %coa_realm, bind = %coa_bind, "starting RADIUS CoA listener");
            if let Err(error) = qid_network::server::run_radius_coa_server_with_socket(
                coa_socket, coa_secret, coa_rx,
            )
            .await
            {
                tracing::error!(realm = %coa_realm, error = %error, "RADIUS CoA listener stopped");
            }
        });
        handles.push(NetworkAaaListenerHandle {
            shutdown: coa_tx,
            task: coa_task,
        });
    }
    Ok(())
}

async fn start_radius_tls_listener(
    realm: &RealmConfig,
    network_aaa: &NetworkAaaProtocolConfig,
    authorizer: qid_network::server::RadiusAccessAuthorizer,
    radsec_eap_tx: Option<tokio::sync::mpsc::Sender<RadSecEapRequest>>,
    sink: &Arc<dyn qid_network::AccountingLineSink>,
    handles: &mut Vec<NetworkAaaListenerHandle>,
) -> anyhow::Result<()> {
    if network_aaa.radius_tls {
        let tls_client_pins = network_aaa.radius_tls_client_pins(&realm.id)?;
        let tls_bind = network_aaa
            .radius_tls_bind
            .clone()
            .context("network-aaa radius_tls_bind is required")?;
        let tls_listener = tokio::net::TcpListener::bind(&tls_bind)
            .await
            .with_context(|| {
                format!("failed to bind RADIUS/TLS listener for realm {}", realm.id)
            })?;
        let certificate_der = read_network_aaa_material(
            network_aaa.radius_tls_certificate_path.as_deref(),
            "radius_tls_certificate_path",
            &realm.id,
        )
        .await?;
        let private_key_der = read_network_aaa_material(
            network_aaa.radius_tls_private_key_path.as_deref(),
            "radius_tls_private_key_path",
            &realm.id,
        )
        .await?;
        let client_ca_certificate_der = read_network_aaa_material(
            network_aaa.radius_tls_client_ca_path.as_deref(),
            "radius_tls_client_ca_path",
            &realm.id,
        )
        .await?;
        let (tls_tx, tls_rx) = oneshot::channel();
        let tls_realm = realm.id.clone();
        let limits = network_aaa.radius_tls_connection_limits;
        let tls_config = qid_network::radius_tls::RadiusTlsServerConfig {
            bind_address: tls_bind.clone(),
            profile: network_aaa.radius_tls_profile,
            certificate_der,
            private_key_der,
            client_ca_certificate_der,
            client_fingerprints: tls_client_pins,
            max_connections: limits.max_connections,
            handshake_timeout: std::time::Duration::from_secs(limits.handshake_timeout_seconds),
            idle_timeout: std::time::Duration::from_secs(limits.idle_timeout_seconds),
            frame_timeout: std::time::Duration::from_secs(limits.frame_timeout_seconds),
            write_timeout: std::time::Duration::from_secs(limits.write_timeout_seconds),
        };
        qid_network::radius_tls::validate_radius_tls_server_config(&tls_config)
            .with_context(|| format!("invalid RADIUS/TLS configuration for realm {}", realm.id))?;
        let legacy_secret = match tls_config.profile {
            RadiusTlsProfile::Rfc6614 => Some(network_aaa_shared_secret(network_aaa)?),
            RadiusTlsProfile::RadiusV11 => None,
        };
        let accounting_enabled = network_aaa.accounting;
        let coa_tls_enabled = network_aaa.coa_tls;
        let accounting_sink = sink.clone();
        let tls_task = tokio::spawn(async move {
            info!(realm = %tls_realm, bind = %tls_bind, "starting RADIUS/TLS listener");
            if let Err(error) = radius_eap_tls::serve_radsec(
                tls_config,
                tls_listener,
                legacy_secret,
                accounting_enabled,
                coa_tls_enabled,
                authorizer,
                radsec_eap_tx,
                accounting_sink,
                tls_rx,
            )
            .await
            {
                tracing::error!(realm = %tls_realm, error = %error, "RADIUS/TLS listener stopped");
            }
        });
        handles.push(NetworkAaaListenerHandle {
            shutdown: tls_tx,
            task: tls_task,
        });
    }
    Ok(())
}

pub(super) fn build_radius_authorizer(
    repo: Arc<AnyRepository>,
    realm_id: &str,
    require_eap_tls: bool,
) -> qid_network::server::RadiusAccessAuthorizer {
    use qid_network::server::{RadiusAccessDecision, RadiusAccessRequest, attrs};
    let realm = RealmId::from(realm_id);
    Arc::new(move |_, user_name, request| {
        let repo = repo.clone();
        let realm = realm.clone();
        Box::pin(async move {
            let attributes = request.attributes();
            if matches!(request, RadiusAccessRequest::Legacy(_))
                && !attributes
                    .iter()
                    .any(|attr| attr.kind == attrs::MESSAGE_AUTHENTICATOR)
            {
                return RadiusAccessDecision::Reject {
                    reply_message: "RADIUS Access-Request requires Message-Authenticator"
                        .to_string(),
                };
            }
            let has_eap = attributes
                .iter()
                .any(|attr| attr.kind == attrs::EAP_MESSAGE);
            if has_eap || require_eap_tls {
                return RadiusAccessDecision::Reject {
                    reply_message: "EAP method authentication is not implemented".to_string(),
                };
            }

            // The transport has verified the legacy Message-Authenticator or a
            // pinned RADIUS/1.1 TLS leaf. This policy trusts that client to assert
            // the subject; it does not verify User-Password or another user secret.
            let present = match repo.get_user_by_id_in_realm(&realm, user_name).await {
                Ok(Some(user)) => user.id == user_name,
                Ok(None) => match repo.get_user_by_email(&realm, user_name).await {
                    Ok(Some(user)) => user.email.as_deref() == Some(user_name),
                    Ok(None) => false,
                    Err(error) => {
                        warn!(realm = realm.as_str(), %error, "RADIUS email lookup failed; denying access");
                        false
                    }
                },
                Err(error) => {
                    warn!(realm = realm.as_str(), %error, "RADIUS user ID lookup failed; denying access");
                    false
                }
            };
            if present {
                RadiusAccessDecision::Accept {
                    reply_message: "access accepted by directory authority".to_string(),
                    session_timeout_seconds: Some(3600),
                }
            } else {
                RadiusAccessDecision::Reject {
                    reply_message: "subject is not present in directory authority".to_string(),
                }
            }
        })
    })
}

fn parse_network_bind(
    value: Option<&str>,
    field: &str,
    realm_id: &str,
) -> anyhow::Result<std::net::SocketAddr> {
    let value =
        value.with_context(|| format!("network-aaa {field} is required for realm {realm_id}"))?;
    value.parse().with_context(|| {
        format!("network-aaa {field} is not a valid socket address for realm {realm_id}: {value}")
    })
}

async fn read_network_aaa_material(
    path: Option<&str>,
    field: &str,
    realm_id: &str,
) -> anyhow::Result<Vec<u8>> {
    let path =
        path.with_context(|| format!("network-aaa {field} is required for realm {realm_id}"))?;
    tokio::fs::read(path)
        .await
        .with_context(|| format!("failed to read network-aaa {field} for realm {realm_id}: {path}"))
}
