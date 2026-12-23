use qid_core::error::{QidError, QidResult};
use qid_crypto::Jwk;
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};

use super::sd_jwt::{new_disclosure_salt, rfc9901_object_disclosure};

pub(super) fn sd_jwt_compact(issuer_jwt: String, disclosures: Vec<String>) -> String {
    let mut compact = issuer_jwt;
    compact.push('~');
    for disclosure in disclosures {
        compact.push_str(&disclosure);
        compact.push('~');
    }
    compact
}

pub(super) fn object_disclosures(
    disclosed: &BTreeMap<String, Value>,
) -> QidResult<(Vec<String>, Vec<Value>)> {
    let mut seen_salts = HashSet::new();
    let mut disclosures: Vec<String> = Vec::new();
    let mut digests: Vec<Value> = Vec::new();
    for (claim_name, claim_value) in disclosed {
        let salt = loop {
            let candidate = new_disclosure_salt();
            if seen_salts.insert(candidate.clone()) {
                break candidate;
            }
        };
        let (disclosure, digest) = rfc9901_object_disclosure(&salt, claim_name, claim_value)?;
        disclosures.push(disclosure);
        digests.push(Value::String(digest));
    }
    disclosures.sort();
    digests.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
    Ok((disclosures, digests))
}

/// Public JWK material for `cnf.jwk`: key members plus `kid` only when the
/// holder supplied one. Private members never appear here; the proof JWK
/// parser already rejects them fail-closed.
pub(super) fn public_holder_jwk_value(holder_jwk: &Jwk) -> Value {
    let mut members = serde_json::Map::new();
    members.insert("kty".to_string(), Value::String(holder_jwk.kty.clone()));
    if let Some(crv) = holder_jwk.crv.as_deref().filter(|value| !value.is_empty()) {
        members.insert("crv".to_string(), Value::String(crv.to_string()));
    }
    if let Some(x) = holder_jwk.x.as_deref().filter(|value| !value.is_empty()) {
        members.insert("x".to_string(), Value::String(x.to_string()));
    }
    if let Some(y) = holder_jwk.y.as_deref().filter(|value| !value.is_empty()) {
        members.insert("y".to_string(), Value::String(y.to_string()));
    }
    if let Some(n) = holder_jwk.n.as_deref().filter(|value| !value.is_empty()) {
        members.insert("n".to_string(), Value::String(n.to_string()));
    }
    if let Some(e) = holder_jwk.e.as_deref().filter(|value| !value.is_empty()) {
        members.insert("e".to_string(), Value::String(e.to_string()));
    }
    if !holder_jwk.kid.trim().is_empty() {
        members.insert("kid".to_string(), Value::String(holder_jwk.kid.clone()));
    }
    Value::Object(members)
}

pub(super) fn format_rfc3339_utc(epoch_seconds: u64) -> String {
    let days = (epoch_seconds / 86_400) as i64;
    let seconds_of_day = (epoch_seconds % 86_400) as i64;
    let hour = seconds_of_day / 3600;
    let minute = (seconds_of_day % 3600) / 60;
    let second = seconds_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    if month <= 2 {
        year += 1;
    }
    (year, month, day)
}

pub(crate) fn jwk_thumbprint(jwk: &Jwk) -> QidResult<String> {
    let value = serde_json::to_value(jwk).map_err(|err| QidError::BadRequest {
        message: format!("Failed to serialize holder JWK thumbprint input: {err}"),
    })?;
    qid_core::jwk::thumbprint(&value).ok_or_else(|| QidError::BadRequest {
        message: "Holder JWK is not a valid public key".to_string(),
    })
}
