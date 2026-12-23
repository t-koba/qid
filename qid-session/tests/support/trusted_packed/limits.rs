use super::*;

#[tokio::test]
async fn trusted_packed_byte_limits_are_inclusive() -> anyhow::Result<()> {
    let pki = Pki::new("valid")?;
    let certificate_bytes = pki.chain.iter().map(Vec::len).max().context("chain")?;
    for dimension in ["evidence", "client", "certificate"] {
        for over_limit in [false, true] {
            let mut policy = pki.policy()?;
            // The identical valid fixture is exactly at the ceiling, or one byte over it.
            let excess = usize::from(over_limit);
            match dimension {
                "evidence" => policy.limits.evidence_bytes = 2048 - excess,
                "client" => policy.limits.client_data_bytes = 256 - excess,
                "certificate" => policy.limits.certificate_bytes = certificate_bytes - excess,
                _ => unreachable!(),
            }
            policy.validate(true)?;
            let app = app_with_policy(Some(policy)).await?;
            let challenge = start_with_attestation(&app, "direct").await?;
            let response = pki.response(&challenge, "boundaries")?;
            let (status, body) = finish(&app, response.clone()).await?;
            if over_limit {
                assert_ne!(status, StatusCode::CREATED, "{dimension}: {body}");
            } else {
                assert_eq!(status, StatusCode::CREATED, "{dimension}: {body}");
            }
            let expected = usize::from(!over_limit);
            assert_eq!(
                app.repo.get_webauthn_credentials("alice").await?.len(),
                expected
            );
            let (status, body) = finish(&app, response).await?;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{dimension}: {body}");
            assert!(
                body.contains("no registration in progress"),
                "{dimension}: {body}"
            );
            assert_eq!(
                app.repo.get_webauthn_credentials("alice").await?.len(),
                expected
            );
        }
    }
    Ok(())
}
