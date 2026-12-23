use super::*;
use base64::engine::general_purpose::STANDARD;
use qid_core::config::PackedAttestationPolicy;
use rcgen::{
    BasicConstraints, CertificateParams, CustomExtension, DnType, IsCa, KeyPair, KeyUsagePurpose,
};
use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _},
};

const MODEL: &str = "11111111-1111-1111-1111-111111111111";

struct Pki {
    root: Vec<u8>,
    chain: Vec<Vec<u8>>,
    key: EcdsaKeyPair,
    credential_key: EcdsaKeyPair,
}

impl Pki {
    fn new(case: &str) -> anyhow::Result<Self> {
        let root_key = KeyPair::generate()?;
        let mut ca = CertificateParams::default();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let mut root_params = ca.clone();
        if case == "pinned-root" {
            root_params.not_after = rcgen::date_time_ymd(2000, 1, 1);
            root_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        }
        let root = root_params.self_signed(&root_key)?;
        let intermediate_key = KeyPair::generate()?;
        let mut intermediate = ca.clone();
        intermediate
            .distinguished_name
            .push(DnType::CommonName, "Intermediate");
        match case {
            "non-ca" => intermediate.is_ca = IsCa::ExplicitNoCa,
            "intermediate-ku" => intermediate.key_usages = vec![KeyUsagePurpose::DigitalSignature],
            "expired-intermediate" => intermediate.not_after = rcgen::date_time_ymd(2000, 1, 1),
            _ => {}
        }
        if case == "path-length" {
            intermediate.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        }
        let intermediate_cert = intermediate.signed_by(&intermediate_key, &root, &root_key)?;
        let extra_key = KeyPair::generate()?;
        let mut extra = ca.clone();
        extra
            .distinguished_name
            .push(DnType::CommonName, "Extra Intermediate");
        let extra_cert = extra.signed_by(&extra_key, &intermediate_cert, &intermediate_key)?;
        let mut leaf = CertificateParams::default();
        leaf.is_ca = IsCa::ExplicitNoCa;
        leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        leaf.distinguished_name.push(DnType::CountryName, "JP");
        leaf.distinguished_name
            .push(DnType::OrganizationName, "Synthetic Authenticator");
        leaf.distinguished_name.push(
            DnType::OrganizationalUnitName,
            if case == "subject" {
                "Wrong OU"
            } else {
                "Authenticator Attestation"
            },
        );
        if case != "missing-aaguid" {
            let mut value = vec![4, 16]; // DER OCTET STRING.
            value.extend_from_slice(&[if case == "aaguid" { 0x22 } else { 0x11 }; 16]);
            let mut ext =
                CustomExtension::from_oid_content(&[1, 3, 6, 1, 4, 1, 45724, 1, 1, 4], value);
            ext.set_criticality(case == "critical-aaguid");
            leaf.custom_extensions.push(ext);
        }
        match case {
            "expired" => leaf.not_after = rcgen::date_time_ymd(2000, 1, 1),
            "future-cert" => leaf.not_before = rcgen::date_time_ymd(2099, 1, 1),
            "ca-leaf" => leaf.is_ca = IsCa::Ca(BasicConstraints::Unconstrained),
            "missing-bc" => leaf.is_ca = IsCa::NoCa,
            "leaf-ku" => leaf.key_usages = vec![KeyUsagePurpose::KeyEncipherment],
            "eku" => leaf.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth],
            "malformed-eku" | "empty-eku" => {
                let value = if case == "empty-eku" {
                    vec![0x30, 0]
                } else {
                    vec![0x30, 6, 6, 2, 0x2a, 3, 5, 0]
                }; // OID then invalid NULL suffix.
                leaf.custom_extensions
                    .push(CustomExtension::from_oid_content(&[2, 5, 29, 37], value));
            }
            "critical" => {
                let mut ext = CustomExtension::from_oid_content(&[1, 2, 3, 4, 5], vec![5, 0]);
                ext.set_criticality(true);
                leaf.custom_extensions.push(ext);
            }
            _ => {}
        }
        let key = KeyPair::generate()?;
        let leaf_cert = if case == "path-length" {
            leaf.signed_by(&key, &extra_cert, &extra_key)?
        } else {
            leaf.signed_by(&key, &intermediate_cert, &intermediate_key)?
        };
        let mut chain = vec![leaf_cert.der().to_vec()];
        if case == "path-length" {
            chain.push(extra_cert.der().to_vec());
        }
        chain.push(intermediate_cert.der().to_vec());
        // Retain a separate synthetic credential key so enrolled credentials can
        // authenticate without confusing the attestation and credential signers.
        let credential_pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
                .map_err(|_| anyhow::anyhow!("synthetic credential key"))?;
        Ok(Self {
            credential_key: EcdsaKeyPair::from_pkcs8(
                &ECDSA_P256_SHA256_ASN1_SIGNING,
                credential_pkcs8.as_ref(),
                &SystemRandom::new(),
            )
            .map_err(|_| anyhow::anyhow!("synthetic credential key"))?,
            root: root.der().to_vec(),
            chain,
            key: EcdsaKeyPair::from_pkcs8(
                &ECDSA_P256_SHA256_ASN1_SIGNING,
                &key.serialize_der(),
                &SystemRandom::new(),
            )
            .map_err(|_| anyhow::anyhow!("synthetic signing key"))?,
        })
    }

    fn policy(&self) -> anyhow::Result<PackedAttestationPolicy> {
        Ok(serde_json::from_value(json!({
            "metadata": {"not_before": 1, "expires_at": 4102444800u64,
                "models": {MODEL: {"status": "allowed", "roots": [STANDARD.encode(&self.root)]}}}
        }))?)
    }

    fn assertion(
        &self,
        challenge: &serde_json::Value,
        counter: u32,
        case: &str,
    ) -> anyhow::Result<serde_json::Value> {
        let client_data = serde_json::to_vec(&json!({
            "type": "webauthn.get",
            "challenge": if case == "challenge" {
                json!(URL_SAFE_NO_PAD.encode([0; 32]))
            } else {
                challenge["challenge"]["challenge"].clone()
            },
            "origin": "https://id.example.com",
            "crossOrigin": false
        }))?;
        let mut auth_data = Sha256::digest(b"id.example.com").to_vec();
        auth_data.push(0x01); // User present, same as enrollment.
        auth_data.extend_from_slice(&counter.to_be_bytes());
        let mut signed = auth_data.clone();
        signed.extend_from_slice(&Sha256::digest(&client_data));
        let mut signature = self
            .credential_key
            .sign(&SystemRandom::new(), &signed)
            .map_err(|_| anyhow::anyhow!("synthetic assertion signature"))?
            .as_ref()
            .to_vec();
        if case == "signature" {
            *signature.last_mut().context("signature")? ^= 1;
        }
        Ok(json!({
            "id": URL_SAFE_NO_PAD.encode(b"cred"),
            "rawId": URL_SAFE_NO_PAD.encode(b"cred"),
            "type": "public-key",
            "response": {
                "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data),
                "authenticatorData": URL_SAFE_NO_PAD.encode(auth_data),
                "signature": URL_SAFE_NO_PAD.encode(signature),
                "userHandle": URL_SAFE_NO_PAD.encode(&Sha256::digest(b"alice")[..16])
            }
        }))
    }

    fn response(
        &self,
        challenge: &serde_json::Value,
        case: &str,
    ) -> anyhow::Result<serde_json::Value> {
        let mut fields = attestation_fields()?;
        {
            // Self-attestation signs with the credential key; all other cases
            // bind a distinct credential key to the PKI attestation statement.
            let CborValue::Bytes(auth_data) = &mut fields[1].1 else {
                anyhow::bail!("auth data")
            };
            auth_data.truncate(59); // RP/flags/counter/AAGUID/credential ID.
            let key = if case == "self" {
                self.key.public_key().as_ref()
            } else {
                self.credential_key.public_key().as_ref()
            };
            auth_data.extend(cbor(CborValue::Map(vec![
                (1.into(), 2.into()),
                (3.into(), (-7).into()),
                ((-1).into(), 1.into()),
                ((-2).into(), CborValue::Bytes(key[1..33].to_vec())),
                ((-3).into(), CborValue::Bytes(key[33..65].to_vec())),
            ]))?);
        }
        let CborValue::Bytes(auth_data) = &fields[1].1 else {
            anyhow::bail!("auth data")
        };
        let mut response = registration_response(challenge, &[]);
        let mut client_data = URL_SAFE_NO_PAD.decode(
            response["response"]["response"]["clientDataJSON"]
                .as_str()
                .context("client data")?,
        )?;
        // Mutate before signing: these are valid statements over invalid ceremony data.
        if matches!(case, "origin" | "client-type") {
            let mut client: serde_json::Value = serde_json::from_slice(&client_data)?;
            if case == "origin" {
                client["origin"] = "https://other.example.com".into();
            } else {
                client["type"] = "webauthn.get".into();
            }
            client_data = serde_json::to_vec(&client)?;
        }
        if case == "boundaries" {
            client_data.resize(256, b' '); // Valid JSON trailing whitespace.
        }
        response["response"]["response"]["clientDataJSON"] =
            URL_SAFE_NO_PAD.encode(&client_data).into();
        let mut signed = auth_data.clone();
        signed.extend_from_slice(&Sha256::digest(&client_data));
        let mut sig = self
            .key
            .sign(&SystemRandom::new(), &signed)
            .map_err(|_| anyhow::anyhow!("sign"))?
            .as_ref()
            .to_vec();
        if case == "signature" {
            sig[10] ^= 1;
        }
        let mut chain = self.chain.clone();
        if case == "broken-chain" {
            *chain[1].last_mut().context("certificate signature")? ^= 1;
        }
        let mut stmt = vec![
            (
                "alg".into(),
                (if case == "algorithm" { -35 } else { -7 }).into(),
            ),
            ("sig".into(), CborValue::Bytes(sig)),
        ];
        if case != "self" {
            stmt.push((
                "x5c".into(),
                CborValue::Array(chain.into_iter().map(CborValue::Bytes).collect()),
            ));
        }
        fields[0].1 = (if case == "unsupported" {
            "tpm"
        } else if case == "none" {
            "none"
        } else {
            "packed"
        })
        .into();
        fields[2].1 = if case == "none" {
            CborValue::Map(vec![])
        } else {
            CborValue::Map(stmt)
        };
        if case == "boundaries" {
            // An ignored field pads the CBOR without changing signed authData.
            // Keep the byte-string header width constant despite ECDSA size variation.
            fields.push(("padding".into(), CborValue::Bytes(vec![0; 512])));
            let len = cbor(CborValue::Map(fields.clone()))?.len();
            fields.last_mut().context("padding")?.1 = CborValue::Bytes(vec![0; 512 + 2048 - len]);
        }
        let evidence = cbor(CborValue::Map(fields))?;
        if case == "boundaries" {
            assert_eq!(evidence.len(), 2048);
        }
        response["response"]["response"]["attestationObject"] =
            URL_SAFE_NO_PAD.encode(evidence).into();
        Ok(response)
    }
}

async fn finish(
    app: &TestApp,
    response: serde_json::Value,
) -> anyhow::Result<(StatusCode, String)> {
    post(
        app.router.clone(),
        "/api/v1/corp/auth/webauthn/finish",
        response,
        Some(&app.cookie),
    )
    .await
}

mod configuration;
mod enrollment;
mod isolation;
mod limits;
