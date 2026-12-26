use async_trait::async_trait;

use super::*;

#[async_trait]
impl DeviceRepository for FileRepository {
    async fn register_device(&self, device: &Device) -> QidResult<()> {
        self.insert_id_if_absent(
            |store| &mut store.devices,
            device.id.clone(),
            device.clone(),
            || crate::domain::conflict::device(&device.id),
        )
        .await
    }

    async fn get_device(&self, device_id: &str) -> QidResult<Option<Device>> {
        Ok(self.map_get(|store| store.devices.get(device_id)).await)
    }

    async fn get_user_devices(&self, user_id: &str) -> QidResult<Vec<Device>> {
        let store = self.store.read().await;
        let mut devices: Vec<_> = store
            .devices
            .values()
            .filter(|d| d.user_id == user_id)
            .cloned()
            .collect();
        devices.sort_by(|a, b| (a.registered_at, &a.id).cmp(&(b.registered_at, &b.id)));
        Ok(devices)
    }

    async fn update_device_last_seen(&self, device: &Device) -> QidResult<()> {
        self.put_record(
            |s| &mut s.devices,
            |store| {
                let Some(stored) = store.devices.get(&device.id).filter(|d| {
                    d.realm_id == device.realm_id
                        && d.user_id == device.user_id
                        && d.last_seen_at < device.last_seen_at
                }) else {
                    return Ok(None);
                };
                let mut updated = stored.clone();
                updated.last_seen_at = device.last_seen_at;
                Ok(Some((device.id.clone(), updated)))
            },
        )
        .await
    }
}
