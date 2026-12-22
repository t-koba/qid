use super::errors::{error, wrap_signed_error};
use super::models::{EntityStatement, TrustAnchor, TrustChainValidation};
use super::statement::{decode_unverified, verify_with_jwks};
use super::trust_marks::{validate_trust_mark_issuers, verify_signed_trust_marks};
use super::*;

/// Validate a signed trust chain in the standard OpenID Federation chain
/// shape: `chain[0]` is the leaf Entity Configuration (`iss == sub` ==
/// subject, self-signed), `chain[i]` for `i >= 1` is a subordinate
/// statement issued by a superior about the entity below (`sub` names the
/// child, `iss` names the issuer), and the last statement is the
/// trust-anchor Entity Configuration (`iss == sub` == anchor).
///
/// Trust flows top-down from the configured [`TrustAnchor`]: the anchor EC
/// is verified with the configured anchor `jwks`, each subordinate
/// statement is verified with the issuer keys bound in the next statement's
/// `jwks` claim (which carries its subject's keys, equal to the issuer by
/// the `iss == sub` link checked first), and the leaf Entity Configuration
/// is verified with the subject keys bound by its superior's statement
/// (the `jwks` in the statement about the leaf). No caller-supplied issuer
/// keys are consulted, so an unbound key can never substitute for a bound
/// one.
///
/// Each token is first strict-decoded unverified (routing only, never
/// trusted) and then verified under the same asymmetric-JWKS rules as
/// inbound broker tokens: only RS256/RS384/RS512, ES256/ES384 and EdDSA
/// are accepted, HMAC algorithms are rejected fail-closed, `kid` is
/// required in the header and matched against the chain-bound JWKS (the next
/// statement's `jwks` for subordinate statements, the superior-bound subject
/// keys for the leaf Entity Configuration), the
/// JWKS must contain a `keys` array, and a `typ` header is rejected unless
/// it is `entity-statement+jwt`. `jsonwebtoken`'s own `exp`/`aud`
/// enforcement stays disabled because [`validate_trust_chain`] applies the
/// `iat`/`exp` window against the injected `now_epoch_seconds`.
///
/// Trust marks are verified cryptographically on this path only: after the
/// structural [`validate_trust_chain`] checks pass, every `trust_marks[]`
/// entry carries its required `trust_mark` JWT, which is verified with the
/// keys the JWT `iss` routes to in the verified chain (the statement whose
/// `sub` equals that `iss`) under required `trust-mark+jwt` `typ`, with
/// `iss`/`sub`/`trust_mark_type` binding and Final lifetime checks
/// (`iat` required, `exp` optional non-expiring). The structural validator
/// alone checks mark types only; issuer trust is enforced on this signed
/// path via chain-bound keys.
pub fn validate_signed_trust_chain(
    subject: &str,
    signed_chain: &[String],
    anchors: &[TrustAnchor],
    now_epoch_seconds: u64,
    max_depth: usize,
) -> Result<TrustChainValidation, QidError> {
    check_chain_depth(signed_chain.len(), max_depth)?;
    // Strict-decode every token unverified first; signature and decode
    // failures below are wrapped as `signed_entity_statement_invalid`
    // while trust-anchor, link and JWKS-binding errors pass through.
    let unverified = signed_chain
        .iter()
        .map(|token| {
            decode_unverified(token)
                .map(|decoded| decoded.3)
                .map_err(wrap_signed_error)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let Some(root) = unverified.last() else {
        return Err(error("empty_trust_chain", "Trust chain is empty"));
    };
    let Some(anchor) = anchors.iter().find(|anchor| anchor.entity_id == root.sub) else {
        return Err(error(
            "unknown_trust_anchor",
            "Trust chain does not terminate at a configured trust anchor",
        ));
    };
    if root.iss != root.sub {
        return Err(error(
            "trust_anchor_not_self_issued",
            "Trust anchor entity statement must be self-issued",
        ));
    }
    let Some(anchor_jwks) = anchor.jwks.as_ref() else {
        return Err(error(
            "trust_anchor_missing_jwks",
            &format!(
                "Trust anchor {:?} has no configured JWKS to verify its statement",
                anchor.entity_id
            ),
        ));
    };
    // Verify top-down from the anchor: the loop invariant is that
    // `verified` holds the verified parent chain in root-first order. Each
    // subordinate statement `Ti` is verified with the issuer keys bound in
    // the next statement's `jwks` claim, which carries its subject's keys
    // (equal to `Ti`'s issuer by the link checked first); the leaf Entity
    // Configuration is verified with the superior-bound subject keys (the
    // verified `T1` `jwks` claim), never with self-claimed keys.
    let root_index = unverified.len() - 1;
    let mut verified = Vec::with_capacity(unverified.len());
    verified
        .push(verify_with_jwks(&signed_chain[root_index], anchor_jwks).map_err(wrap_signed_error)?);
    for index in (1..root_index).rev() {
        let parent = verified[verified.len() - 1].clone();
        let child = &unverified[index];
        if child.iss != parent.sub {
            return Err(error(
                "broken_issuer_link",
                "Entity statement issuer must match the next authority subject",
            ));
        }
        let Some(parent_jwks) = parent.jwks.as_ref() else {
            return Err(error(
                "entity_statement_missing_jwks",
                &format!(
                    "Entity statement for {:?} carries no JWKS to verify its subordinate",
                    parent.sub
                ),
            ));
        };
        verified
            .push(verify_with_jwks(&signed_chain[index], parent_jwks).map_err(wrap_signed_error)?);
    }
    if root_index == 0 {
        // Single-token chain: token 0 is the anchor EC already verified
        // with the configured anchor keys; do not verify it again.
    } else {
        let leaf_unverified = &unverified[0];
        let parent = verified[verified.len() - 1].clone();
        if leaf_unverified.iss != parent.sub {
            return Err(error(
                "broken_issuer_link",
                "Entity statement issuer must match the next authority subject",
            ));
        }
        let Some(superior_jwks) = parent.jwks.as_ref() else {
            return Err(error(
                "entity_statement_missing_jwks",
                &format!(
                    "Entity statement for {:?} carries no JWKS to verify its subordinate",
                    parent.sub
                ),
            ));
        };
        verified
            .push(verify_with_jwks(&signed_chain[0], superior_jwks).map_err(wrap_signed_error)?);
    }
    verified.reverse();
    // Structural checks first so existing structural codes win over mark
    // crypto failures; then every mark JWT is verified against the
    // chain-bound keys of its issuer statement.
    let validation =
        validate_trust_chain(subject, &verified, anchors, now_epoch_seconds, max_depth)?;
    verify_signed_trust_marks(&verified, anchor, now_epoch_seconds)?;
    Ok(validation)
}

fn check_chain_depth(depth: usize, max_depth: usize) -> Result<(), QidError> {
    if depth == 0 {
        return Err(error("empty_trust_chain", "Trust chain is empty"));
    }
    if depth > max_depth {
        return Err(error(
            "trust_chain_too_deep",
            &format!("Trust chain depth {depth} exceeds maximum of {max_depth}"),
        ));
    }
    Ok(())
}

pub fn validate_trust_chain(
    subject: &str,
    chain: &[EntityStatement],
    anchors: &[TrustAnchor],
    now_epoch_seconds: u64,
    max_depth: usize,
) -> Result<TrustChainValidation, QidError> {
    check_chain_depth(chain.len(), max_depth)?;
    // Standard chain shape: `chain[0]` is the leaf Entity Configuration
    // (`iss == sub` == subject), each following statement is a subordinate
    // statement issued by a superior about the entity below, and the last
    // statement is the trust-anchor Entity Configuration.
    let leaf = &chain[0];
    if leaf.sub != subject {
        return Err(error(
            "subject_mismatch",
            "Leaf entity statement subject does not match requested subject",
        ));
    }
    if leaf.iss != leaf.sub {
        return Err(error(
            "leaf_ec_not_self_issued",
            "Leaf entity configuration must be self-issued",
        ));
    }

    for statement in chain {
        if statement.iat > now_epoch_seconds || statement.exp <= now_epoch_seconds {
            return Err(error(
                "expired_entity_statement",
                "Entity statement is not valid at the evaluation time",
            ));
        }
    }

    for pair in chain.windows(2) {
        let child = &pair[0];
        let parent = &pair[1];
        if child.iss != parent.sub {
            return Err(error(
                "broken_issuer_link",
                "Entity statement issuer must match the next authority subject",
            ));
        }
    }
    // Authority hints are checked only on the leaf Entity Configuration:
    // when non-empty they must name the superior that issued the statement
    // about the leaf (`chain[1].iss`). Hints on Entity Configurations name
    // the issuer's own superiors, while subordinate statements carried in a
    // fetched chain name no authorities of their own, so per-pair hint
    // checks on the other statements would reject valid chains.
    if chain.len() > 1 {
        let superior_iss = &chain[1].iss;
        if !leaf.authority_hints.is_empty() && !leaf.authority_hints.contains(superior_iss) {
            return Err(error(
                "missing_authority_hint",
                "Authority hint does not name the issuing superior",
            ));
        }
    }

    let Some(root) = chain.last() else {
        return Err(error("empty_trust_chain", "Trust chain is empty"));
    };
    let Some(anchor) = anchors.iter().find(|anchor| anchor.entity_id == root.sub) else {
        return Err(error(
            "unknown_trust_anchor",
            "Trust chain does not terminate at a configured trust anchor",
        ));
    };
    if root.iss != root.sub {
        return Err(error(
            "trust_anchor_not_self_issued",
            "Trust anchor entity statement must be self-issued",
        ));
    }

    let trust_marks = chain
        .iter()
        .filter(|statement| statement.sub == subject)
        .flat_map(|statement| {
            statement
                .trust_marks
                .iter()
                .map(|mark| mark.trust_mark_type.clone())
        })
        .collect::<HashSet<_>>();
    for required in &anchor.required_trust_marks {
        if !trust_marks.contains(required) {
            return Err(error(
                "missing_required_trust_mark",
                "Trust chain is missing a required trust mark",
            ));
        }
    }
    validate_trust_mark_issuers(chain, anchor)?;

    let effective_openid_relying_party = apply_superior_metadata_policies(chain)?
        .openid_relying_party
        .as_ref()
        .map(|rp| apply_metadata_policy(rp, &anchor.allowed_redirect_hosts))
        .transpose()?;
    // Local filtering has already stripped weak grants.
    let automatic_client_trust = effective_openid_relying_party
        .as_ref()
        .and_then(|rp| rp.redirect_uris.as_ref())
        .is_some_and(|uris| !uris.is_empty());

    Ok(TrustChainValidation {
        subject: subject.to_string(),
        trust_anchor: anchor.entity_id.clone(),
        issuers: chain
            .iter()
            .map(|statement| statement.iss.clone())
            .collect(),
        trust_marks: trust_marks.into_iter().collect(),
        automatic_client_trust,
        effective_openid_relying_party,
    })
}
