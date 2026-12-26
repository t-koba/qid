use async_trait::async_trait;

use super::*;

#[async_trait]
impl WorkloadRepository for SqlRepository {
    async fn create_workload_identity(&self, wi: &WorkloadIdentity) -> QidResult<()> {
        // The unique index on (realm_id, spiffe_id) holds the invariant, so
        // the insert itself refuses a second identity for one SPIFFE ID.
        // The conflict clause covers the identity ID, so a violation that
        // reaches the error mapping is the SPIFFE ID's.
        let result = sqlx::query(
            "INSERT INTO workload_identities (id, realm_id, spiffe_id, description, trust_domain, authorities_json) VALUES ($1, $2, $3, $4, $5, $6) \
             ON CONFLICT(id) DO UPDATE SET description = excluded.description, trust_domain = excluded.trust_domain, authorities_json = excluded.authorities_json \
             WHERE workload_identities.realm_id = excluded.realm_id AND workload_identities.spiffe_id = excluded.spiffe_id",
        )
        .bind(&wi.id)
        .bind(&wi.realm_id)
        .bind(&wi.spiffe_id)
        .bind(&wi.description)
        .bind(&wi.trust_domain)
        .bind(wi.authorities_json.to_string())
        .execute(&self.pool)
        .await
        .map_err(|error| {
            unique_violation_to_qid_error(error, || QidError::BadRequest {
                message: crate::domain::conflict::spiffe_identity_registered(),
            })
        })?;
        crate::ownership::ensure_upsert_applied(
            result.rows_affected(),
            crate::domain::conflict::workload_identity_other_identity,
        )
    }

    async fn get_workload_identity_by_spiffe(
        &self,
        realm_id: &RealmId,
        spiffe_id: &str,
    ) -> QidResult<Option<WorkloadIdentity>> {
        let row: Option<WorkloadIdentityRow> = sqlx::query_as(
            "SELECT * FROM workload_identities WHERE realm_id = $1 AND spiffe_id = $2",
        )
        .bind(realm_id.as_str())
        .bind(spiffe_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        Ok(row.map(Into::into))
    }

    async fn list_workload_identities(
        &self,
        realm_id: &RealmId,
    ) -> QidResult<Vec<WorkloadIdentity>> {
        let rows: Vec<WorkloadIdentityRow> =
            sqlx::query_as("SELECT * FROM workload_identities WHERE realm_id = $1 ORDER BY id")
                .bind(realm_id.as_str())
                .fetch_all(&self.pool)
                .await
                .map_err(storage_to_qid_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn delete_workload_identity(&self, realm_id: &RealmId, id: &str) -> QidResult<()> {
        let result = sqlx::query("DELETE FROM workload_identities WHERE realm_id = $1 AND id = $2")
            .bind(realm_id.as_str())
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(storage_to_qid_error)?;
        crate::ownership::ensure_row_present(result.rows_affected(), || {
            crate::domain::resource::workload_identity(id)
        })?;
        Ok(())
    }

    async fn store_workload_certificate(&self, certificate: &WorkloadCertificate) -> QidResult<()> {
        certificate.validate()?;
        // History survives workload deletion, so no foreign key holds this
        // binding stable between validation and the certificate write.
        let mut tx = self
            .begin_write("BEGIN ISOLATION LEVEL READ COMMITTED")
            .await?;
        let workload: Option<(String, String)> = sqlx::query_as(match self.database_kind {
            SqlDatabaseKind::Sqlite => {
                "SELECT realm_id, spiffe_id FROM workload_identities WHERE id = $1"
            }
            SqlDatabaseKind::Postgres => {
                "SELECT realm_id, spiffe_id FROM workload_identities WHERE id = $1 FOR SHARE"
            }
        })
        .bind(&certificate.workload_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage_to_qid_error)?;
        certificate.validate_workload_identity_binding(
            workload
                .as_ref()
                .map(|(realm, spiffe)| (realm.as_str(), spiffe.as_str())),
        )?;
        let result = sqlx::query(
            "INSERT INTO workload_certificates (id, realm_id, workload_id, spiffe_id, serial_number, x5t_s256, public_key_sha256, csr_sha256, certificate_pem, issuer_key_ref, issued_at, not_before, not_after, revoked_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) \
             ON CONFLICT(id) DO UPDATE SET serial_number = excluded.serial_number, x5t_s256 = excluded.x5t_s256, public_key_sha256 = excluded.public_key_sha256, csr_sha256 = excluded.csr_sha256, certificate_pem = excluded.certificate_pem, issuer_key_ref = excluded.issuer_key_ref, issued_at = excluded.issued_at, not_before = excluded.not_before, not_after = excluded.not_after, revoked_at = excluded.revoked_at \
             WHERE workload_certificates.realm_id = excluded.realm_id AND workload_certificates.workload_id = excluded.workload_id AND workload_certificates.spiffe_id = excluded.spiffe_id AND workload_certificates.revoked_at IS NULL",
        )
        .bind(&certificate.id)
        .bind(&certificate.realm_id)
        .bind(&certificate.workload_id)
        .bind(&certificate.spiffe_id)
        .bind(&certificate.serial_number)
        .bind(&certificate.x5t_s256)
        .bind(&certificate.public_key_sha256)
        .bind(&certificate.csr_sha256)
        .bind(&certificate.certificate_pem)
        .bind(&certificate.issuer_key_ref)
        .bind(certificate.issued_at as i64)
        .bind(certificate.not_before as i64)
        .bind(certificate.not_after as i64)
        .bind(certificate.revoked_at.map(|value| value as i64))
        .execute(&mut *tx)
        .await
        .map_err(|error| {
            unique_violation_to_qid_error(error, || QidError::BadRequest {
                message: crate::domain::conflict::workload_certificate_thumbprint(),
            })
        })?;
        crate::ownership::ensure_upsert_applied(
            result.rows_affected(),
            crate::domain::conflict::workload_certificate_conflict,
        )?;
        tx.commit().await.map_err(storage_to_qid_error)
    }

    async fn list_workload_certificates(
        &self,
        realm_id: &RealmId,
        workload_id: Option<&str>,
    ) -> QidResult<Vec<WorkloadCertificate>> {
        let mut query = sqlx::query_as::<_, WorkloadCertificateRow>(match workload_id {
            Some(_) => "SELECT * FROM workload_certificates WHERE realm_id = $1 AND workload_id = $2 ORDER BY not_after DESC, id ASC",
            None => "SELECT * FROM workload_certificates WHERE realm_id = $1 ORDER BY not_after DESC, id ASC",
        })
        .bind(realm_id.as_str());
        if let Some(workload_id) = workload_id {
            query = query.bind(workload_id);
        }
        let rows = query.fetch_all(&self.pool).await;
        let rows = rows.map_err(storage_to_qid_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn has_eligible_cert(&self, workload: &WorkloadIdentity, now: u64) -> QidResult<bool> {
        let now = now as i64;
        sqlx::query_scalar::<_, i64>(
            r#"SELECT CAST(EXISTS(SELECT 1 FROM workload_certificates AS cert
                WHERE cert.realm_id = $1 AND cert.workload_id = $2 AND cert.spiffe_id = $3 AND cert.revoked_at IS NULL
                AND (((($4 < 0) = (cert.not_before < 0)) AND $5 >= cert.not_before) OR ($6 < 0 AND cert.not_before >= 0))
                AND (((($7 < 0) = (cert.not_after < 0)) AND cert.not_after > $8) OR (cert.not_after < 0 AND $9 >= 0))) AS BIGINT)"#,
        )
        .bind(&workload.realm_id)
        .bind(&workload.id)
        .bind(&workload.spiffe_id)
        .bind(now).bind(now).bind(now).bind(now).bind(now).bind(now)
        .fetch_one(&self.pool)
        .await.map_err(storage_to_qid_error).map(|exists| exists != 0)
    }

    async fn revoke_workload_certificate(
        &self,
        realm_id: &RealmId,
        id: &str,
        revoked_at: u64,
    ) -> QidResult<()> {
        // Store u64 timestamps in the signed SQL integer column by their bit
        // pattern. This predicate compares those values as unsigned: signed
        // order is preserved within each half, and the negative half sorts last.
        let revoked_at_sql = revoked_at as i64;
        let result = sqlx::query(
            "UPDATE workload_certificates SET revoked_at = $1 WHERE realm_id = $2 AND id = $3 AND ((($4 < 0) = (issued_at < 0) AND $5 >= issued_at) OR ($6 < 0 AND issued_at >= 0))",
        )
        .bind(revoked_at_sql)
        .bind(realm_id.as_str())
        .bind(id)
        .bind(revoked_at_sql)
        .bind(revoked_at_sql)
        .bind(revoked_at_sql)
        .execute(&self.pool)
        .await
        .map_err(storage_to_qid_error)?;
        if result.rows_affected() == 0 {
            // Classify only after the guarded write: an invalid timestamp
            // is BadRequest, while a present valid row may be an identical
            // no-op update. The failed guard never changes the incumbent.
            let issued_at: Option<i64> = sqlx::query_scalar(
                "SELECT issued_at FROM workload_certificates WHERE realm_id = $1 AND id = $2",
            )
            .bind(realm_id.as_str())
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(storage_to_qid_error)?;
            let Some(issued_at) = issued_at else {
                return Err(QidError::NotFound {
                    resource: crate::domain::resource::workload_certificate(id),
                });
            };
            if revoked_at < issued_at as u64 {
                return Err(QidError::BadRequest {
                    message: "workload certificate revoked_at must not be before issued_at"
                        .to_string(),
                });
            }
        }
        Ok(())
    }
}
