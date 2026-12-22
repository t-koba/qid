use super::*;

#[must_use = "shut down Shared Signals publishers before closing storage"]
pub struct PublisherRegistration {
    subscription_id: Option<usize>,
    cancel_sender: Option<oneshot::Sender<()>>,
    worker: Option<JoinHandle<()>>,
}

impl PublisherRegistration {
    fn unsubscribe(&mut self) {
        if let Some(id) = self.subscription_id.take() {
            GLOBAL_EVENT_BUS.unsubscribe(id);
        }
    }

    /// Stop admission, drain work until the shared shutdown deadline, then
    /// cancel and join any remaining best-effort deliveries.
    pub async fn shutdown_until(mut self, deadline: tokio::time::Instant) {
        self.unsubscribe();
        let Some(mut worker) = self.worker.take() else {
            return;
        };
        let budget = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(budget, &mut worker).await {
            Ok(Ok(())) => {
                self.cancel_sender.take();
            }
            Ok(Err(error)) => {
                self.cancel_sender.take();
                tracing::warn!("Shared Signals publisher worker failed: {error}");
            }
            Err(_) => {
                if let Some(cancel) = self.cancel_sender.take() {
                    let _ = cancel.send(());
                }
                if let Err(error) = worker.await {
                    tracing::warn!(
                        "Shared Signals publisher worker failed while cancelling: {error}"
                    );
                }
                tracing::warn!(
                    "Shared Signals shutdown deadline elapsed; unfinished deliveries cancelled"
                );
            }
        }
    }
}

impl Drop for PublisherRegistration {
    fn drop(&mut self) {
        self.unsubscribe();
        if let Some(cancel) = self.cancel_sender.take() {
            let _ = cancel.send(());
        }
    }
}

fn register_publisher<R, F, Fut>(
    state: Arc<SharedState<R>>,
    accepts: fn(&Event) -> bool,
    publish: F,
) -> PublisherRegistration
where
    R: Repository + 'static,
    F: Fn(Arc<SharedState<R>>, Event) -> Fut + Clone + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let (sender, receiver) = mpsc::channel(state.delivery_capacity_per_pool);
    let subscription_id = GLOBAL_EVENT_BUS.subscribe(move |event| {
        if !accepts(event) {
            return;
        }
        match sender.try_reserve() {
            Ok(slot) => slot.send(event.clone()),
            Err(mpsc::error::TrySendError::Full(())) => {
                tracing::warn!("Shared Signals queue full; dropping incoming event");
            }
            Err(mpsc::error::TrySendError::Closed(())) => {}
        }
    });
    let (cancel_sender, cancel_receiver) = oneshot::channel();
    let worker = tokio::spawn(run_publisher(state, receiver, cancel_receiver, publish));
    PublisherRegistration {
        subscription_id: Some(subscription_id),
        cancel_sender: Some(cancel_sender),
        worker: Some(worker),
    }
}

async fn run_publisher<R, F, Fut>(
    state: Arc<SharedState<R>>,
    mut receiver: mpsc::Receiver<Event>,
    mut cancel: oneshot::Receiver<()>,
    publish: F,
) where
    R: Repository + 'static,
    F: Fn(Arc<SharedState<R>>, Event) -> Fut + Clone + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let mut deliveries = JoinSet::new();
    let mut pending = None;
    let mut receiving = true;
    while receiving || pending.is_some() || !deliveries.is_empty() {
        tokio::select! {
            biased;
            _ = &mut cancel => {
                deliveries.abort_all();
                while deliveries.join_next().await.is_some() {}
                return;
            }
            result = deliveries.join_next(), if !deliveries.is_empty() => {
                if let Some(Err(error)) = result {
                    tracing::warn!("Shared Signals delivery task failed: {error}");
                }
            }
            event = receiver.recv(), if receiving && pending.is_none() => match event {
                Some(event) => pending = Some(event),
                None => receiving = false,
            },
            permit = state.callback_delivery_slots.clone().acquire_owned(), if pending.is_some() => {
                let Ok(permit) = permit else {
                    tracing::warn!("Shared Signals delivery slots closed; stopping publisher");
                    return;
                };
                let Some(event) = pending.take() else {
                    continue;
                };
                let state = state.clone();
                let publish = publish.clone();
                deliveries.spawn(async move {
                    let _permit = permit;
                    publish(state, event).await;
                });
            }
        }
    }
}

pub fn install_scim_set_publisher<R: Repository + 'static>(
    state: Arc<SharedState<R>>,
) -> PublisherRegistration {
    register_publisher(
        state,
        |event| event.kind == EventKind::ScimProvisioned,
        |state, event| async move {
            let Some(realm_id) = event.realm_id.clone() else {
                return;
            };
            let Some(event_type) = scim_set_event_type(&event) else {
                return;
            };
            if let Err(error) = publish_scim_set_event(state, realm_id, event_type, event).await {
                tracing::warn!("SCIM SET publication failed: {}", error.message());
            }
        },
    )
}

fn scim_set_event_type(event: &Event) -> Option<&'static str> {
    match event
        .payload
        .get("operation")
        .and_then(|value| value.as_str())
    {
        Some("created") => Some("urn:ietf:params:scim:event:create"),
        Some("replaced" | "patched" | "updated") => Some("urn:ietf:params:scim:event:update"),
        Some("soft_deleted" | "hard_deleted" | "deleted") => {
            Some("urn:ietf:params:scim:event:delete")
        }
        _ => None,
    }
}

async fn publish_scim_set_event<R: Repository>(
    state: Arc<SharedState<R>>,
    realm_id: String,
    event_type: &'static str,
    event: Event,
) -> QidResult<()> {
    let realm = state
        .config
        .realms
        .iter()
        .find(|realm| realm.id == realm_id)
        .ok_or_else(|| bad_request("SCIM SET realm is not configured"))?;
    let subscriptions = state
        .repo
        .list_scim_event_subscriptions(&qid_core::tenant::RealmId(realm_id.clone()))
        .await?;
    if subscriptions.is_empty() {
        return Ok(());
    }
    let client = set_client(state.config.server.notification.as_ref())?;
    for subscription in subscriptions {
        if !subscription.enabled
            || !subscription
                .event_types
                .iter()
                .any(|configured| configured == event_type)
        {
            continue;
        }
        if let Err(error) = send_set(&state, &client, &subscription.callback_url, SetClaims {
            issuer: &realm.issuer, subject: "qid-scim", audience: &subscription.callback_url,
            stream_id: subscription.id.clone(), sub_id: None,
            events: serde_json::json!({event_type: {"realm_id": realm_id, "event": event.payload}}),
        }).await {
            tracing::warn!(subscription_id = %subscription.id, "SCIM SET failed: {}", error.message());
        }
    }
    Ok(())
}

pub fn install_caep_session_revoked_publisher<R: Repository + 'static>(
    state: Arc<SharedState<R>>,
) -> PublisherRegistration {
    register_publisher(
        state,
        |event| event.kind == EventKind::SessionRevoked,
        |state, event| async move {
            if let Err(error) = publish_session_revoked(&state, event).await {
                tracing::warn!("CAEP SET publication failed: {}", error.message());
            }
        },
    )
}

async fn publish_session_revoked<R: Repository>(
    state: &SharedState<R>,
    event: Event,
) -> QidResult<()> {
    let Some(realm_id) = event.realm_id.as_deref() else {
        return Ok(());
    };
    let Some(realm) = state.config.realms.iter().find(|r| r.id == realm_id) else {
        return Ok(());
    };
    let subject = event.payload["user_id"]
        .as_str()
        .filter(|id| !id.trim().is_empty())
        .ok_or_else(|| bad_request("CAEP session revocation missing user_id"))?;
    let mut revoked = serde_json::json!({
        "event_timestamp": event.timestamp,
        "reason": "session_revoked",
    });
    if let Some(id) = event.payload["session_id"].as_str() {
        revoked["id"] = id.into();
    }
    let streams = state.repo.list_ssf_streams(realm_id).await?;
    if streams.is_empty() {
        return Ok(());
    }
    let client = set_client(state.config.server.notification.as_ref())?;
    for stream in streams {
        if !stream.outbound_transmission
            || stream.status != "active"
            || !stream
                .events_requested
                .iter()
                .any(|ty| ty == SESSION_REVOKED)
        {
            continue;
        }
        let Ok(DeliveryMethod::HttpPost { url, .. }) = serde_json::from_value(stream.delivery_json)
        else {
            tracing::warn!(stream_id = %stream.stream_id, "Invalid CAEP SET delivery method");
            continue;
        };
        // Stored streams may predate outbound delivery. Never transmit over remote plaintext.
        if !reqwest::Url::parse(&url).is_ok_and(|u| {
            u.username().is_empty()
                && u.password().is_none()
                && u.fragment().is_none()
                && (u.scheme() == "https"
                    || (u.scheme() == "http"
                        && u.host_str().is_some_and(|host| {
                            host.trim_matches(['[', ']'])
                                .parse::<std::net::IpAddr>()
                                .is_ok_and(|ip| ip.is_loopback())
                        })))
        }) {
            tracing::warn!(stream_id = %stream.stream_id, "Invalid CAEP SET destination");
            continue;
        }
        // Unlike SCIM subscriptions, independent SSF streams must survive a failed delivery.
        if let Err(error) = send_set(
            state,
            &client,
            &url,
            SetClaims {
                issuer: &realm.issuer,
                subject,
                sub_id: Some(
                    serde_json::json!({"format":"iss_sub", "iss":realm.issuer, "sub":subject}),
                ),
                audience: &stream.audience,
                stream_id: stream.stream_id.clone(),
                events: serde_json::json!({SESSION_REVOKED: revoked}),
            },
        )
        .await
        {
            tracing::warn!(stream_id = %stream.stream_id, "CAEP SET failed: {}", error.message());
        }
    }
    Ok(())
}

fn set_client(
    notification: Option<&qid_core::config::ServerNotificationConfig>,
) -> QidResult<reqwest::Client> {
    let seconds = notification.map_or(10, |config| config.timeout_seconds);
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(seconds))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| internal_error("SET client build failed"))
}

struct SetClaims<'a> {
    issuer: &'a str,
    subject: &'a str,
    sub_id: Option<serde_json::Value>,
    audience: &'a str,
    stream_id: String,
    events: serde_json::Value,
}

async fn send_set<R: Repository>(
    state: &SharedState<R>,
    client: &reqwest::Client,
    url: &str,
    claims: SetClaims<'_>,
) -> QidResult<()> {
    let now = util::now_seconds() as usize;
    let token = state
        .signer
        .sign_with_typ(
            &JwtClaims {
                iss: Some(claims.issuer.into()),
                sub: Some(claims.subject.into()),
                aud: Some(Audience::single(claims.audience.to_owned())),
                exp: Some(now + 300),
                nbf: Some(now),
                iat: Some(now),
                jti: Some(ulid::Ulid::new().to_string()),
                extra: [
                    ("stream_id".into(), claims.stream_id.into()),
                    ("events".into(), claims.events),
                ]
                .into_iter()
                .chain(claims.sub_id.map(|id| ("sub_id".into(), id)))
                .collect(),
            },
            "secevent+jwt",
        )
        .map_err(|error| internal_error(format!("failed to sign SET: {error}")))?;
    let response = client
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, "application/secevent+jwt")
        .body(token)
        .send()
        .await
        .map_err(|error| internal_error(format!("SET delivery failed: {}", error.without_url())))?;
    if !response.status().is_success() {
        return Err(internal_error(format!(
            "SET receiver returned non-success status {}",
            response.status()
        )));
    }
    Ok(())
}
