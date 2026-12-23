use async_trait::async_trait;

use super::*;

#[async_trait]
impl DeviceRepository for SqlRepository {
    async fn register_device(&self, device: &Device) -> QidResult<()> {
        // The primary key on `id` holds the identity of a device, so the
        // insert itself refuses a second device that carries a taken record
        // ID. The read names the reason of the refusal.
        let result = sqlx::query(
            "INSERT INTO devices (id, user_id, realm_id, device_name, device_type, posture, registered_at, last_seen_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT(id) DO NOTHING",
        )
        .bind(&device.id)
        .bind(&device.user_id)
        .bind(&device.realm_id)
        .bind(&device.device_name)
        .bind(&device.device_type)
        .bind(serde_json::to_string(&device.posture).unwrap_or_default())
        .bind(device.registered_at as i64)
        .bind(device.last_seen_at as i64)
        .execute(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        crate::ownership::ensure_upsert_applied(result.rows_affected(), || {
            crate::domain::conflict::device(&device.id)
        })
    }

    async fn get_device(&self, device_id: &str) -> QidResult<Option<Device>> {
        let row: Option<DeviceRow> = sqlx::query_as("SELECT * FROM devices WHERE id = $1")
            .bind(device_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(storage_to_qid_error)?;
        Ok(row.map(Into::into))
    }

    async fn get_user_devices(&self, user_id: &str) -> QidResult<Vec<Device>> {
        let rows: Vec<DeviceRow> = sqlx::query_as(
            "SELECT * FROM devices WHERE user_id = $1 ORDER BY registered_at ASC, id ASC",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn update_device_last_seen(&self, device: &Device) -> QidResult<()> {
        sqlx::query(
            "UPDATE devices SET last_seen_at = CASE WHEN last_seen_at < $1 THEN $2 ELSE last_seen_at END WHERE id = $3 AND realm_id = $4 AND user_id = $5",
        )
        .bind(device.last_seen_at as i64)
        .bind(device.last_seen_at as i64)
        .bind(&device.id)
        .bind(&device.realm_id)
        .bind(&device.user_id)
        .execute(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        Ok(())
    }
}
