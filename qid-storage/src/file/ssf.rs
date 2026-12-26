use async_trait::async_trait;

use super::*;

#[async_trait]
impl SsfRepository for FileRepository {
    async fn upsert_ssf_stream(&self, stream: &SsfStreamRecord) -> QidResult<()> {
        self.put_record(
            |s| &mut s.ssf_streams,
            |_| {
                Ok(Some((
                    ssf_stream_key(&stream.realm_id, &stream.stream_id),
                    stream.clone(),
                )))
            },
        )
        .await
    }

    async fn list_ssf_streams(&self, realm_id: &str) -> QidResult<Vec<SsfStreamRecord>> {
        let store = self.store.read().await;
        let mut streams: Vec<_> = store
            .ssf_streams
            .values()
            .filter(|stream| stream.realm_id == realm_id)
            .cloned()
            .collect();
        streams.sort_by(|a, b| a.stream_id.cmp(&b.stream_id));
        Ok(streams)
    }

    async fn get_ssf_stream(
        &self,
        realm_id: &str,
        stream_id: &str,
    ) -> QidResult<Option<SsfStreamRecord>> {
        let store = self.store.read().await;
        Ok(store
            .ssf_streams
            .get(&ssf_stream_key(realm_id, stream_id))
            .cloned())
    }

    async fn delete_ssf_stream(&self, realm_id: &str, stream_id: &str) -> QidResult<bool> {
        self.commit_change(|store| {
            let Some(removed) = store
                .ssf_streams
                .remove_entry(&ssf_stream_key(realm_id, stream_id))
            else {
                return Ok((false, None));
            };
            Ok((
                true,
                Some(move |store: &mut Store, _| store.ssf_streams.extend([removed])),
            ))
        })
        .await
    }

    async fn record_ssf_set_jti(
        &self,
        realm_id: &str,
        issuer: &str,
        stream_id: &str,
        jti: &str,
        expires_at: u64,
        now: u64,
    ) -> QidResult<bool> {
        let key = ssf_set_replay_key(realm_id, issuer, stream_id, jti);
        self.commit_change(move |store| {
            let replay = &mut store.ssf_set_replay;
            let expired: Vec<_> = replay.extract_if(|_, exp| *exp <= now).collect();
            let admitted = !replay.contains_key(&key);
            if admitted {
                replay.insert(key.clone(), expires_at.min(i64::MAX as u64));
            } else if expired.is_empty() {
                return Ok((false, None));
            }
            Ok((
                admitted,
                Some(move |store: &mut Store, _| {
                    if admitted {
                        store.ssf_set_replay.remove(&key);
                    }
                    store.ssf_set_replay.extend(expired);
                }),
            ))
        })
        .await
    }
}
