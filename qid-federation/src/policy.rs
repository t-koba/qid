use super::*;

#[derive(Default)]
struct ParameterPolicy<'a> {
    value: Option<&'a Value>,
    default: Option<&'a Value>,
    add: Option<Vec<&'a str>>,
    one: Option<HashSet<&'a str>>,
    subset: Option<HashSet<&'a str>>,
    superset: Option<HashSet<&'a str>>,
    essential: bool,
}

pub(crate) fn invalid_policy() -> QidError {
    error(
        "metadata_policy_invalid",
        "Invalid metadata policy structure, parameter or operator value",
    )
}

fn supported_operator(name: &str) -> bool {
    matches!(
        name,
        "value" | "add" | "default" | "one_of" | "subset_of" | "superset_of" | "essential"
    )
}

fn string_array(value: &Value) -> Result<Vec<&str>, QidError> {
    value
        .as_array()
        .ok_or_else(invalid_policy)?
        .iter()
        .map(|item| item.as_str().ok_or_else(invalid_policy))
        .collect()
}

fn scope_tokens(scope: &str) -> impl Iterator<Item = &str> {
    scope.split(' ').filter(|s| !s.is_empty())
}

fn parameter_items<'a>(claim: &str, value: &'a Value) -> Result<Vec<&'a str>, QidError> {
    if claim == "scope" {
        Ok(scope_tokens(value.as_str().ok_or_else(invalid_policy)?).collect())
    } else {
        string_array(value)
    }
}

impl<'a> ParameterPolicy<'a> {
    fn merge(
        &mut self,
        entity: &str,
        claim: &str,
        operator: &str,
        operand: &'a Value,
    ) -> Result<(), QidError> {
        let json_array = match (entity, claim) {
            ("openid_relying_party", "redirect_uris" | "grant_types") => true,
            ("openid_relying_party", "scope") | ("openid_provider", "issuer" | "jwks_uri") => false,
            _ => return Err(invalid_policy()),
        };
        // Federation §§6.1.3.1.8 and 6.1.3.1.4: scope is array-typed
        // despite its string encoding, and one_of is scalar-only.
        let array = json_array || claim == "scope";
        match operator {
            "value" | "default" => {
                let valid = if json_array {
                    operand
                        .as_array()
                        .is_some_and(|items| items.iter().all(Value::is_string))
                } else {
                    operand.is_string()
                };
                if operator == "value" {
                    if (!valid && !operand.is_null())
                        || self.value.is_some_and(|previous| previous != operand)
                    {
                        return Err(invalid_policy());
                    }
                    self.value = Some(operand);
                } else if valid {
                    if self.default.is_some_and(|previous| previous != operand) {
                        return Err(invalid_policy());
                    }
                    self.default = Some(operand);
                } else {
                    return Err(invalid_policy());
                }
            }
            "add" if array => {
                let items = string_array(operand)?;
                let add = self.add.get_or_insert_with(Vec::new);
                // Preserve superior-first order; deduplicate with the leaf at application.
                if claim == "scope" {
                    add.extend(items.into_iter().flat_map(scope_tokens));
                } else {
                    add.extend(items);
                }
            }
            "one_of" | "subset_of" if array == (operator == "subset_of") => {
                let mut allowed: HashSet<_> = string_array(operand)?.into_iter().collect();
                let target = if operator == "one_of" {
                    &mut self.one
                } else {
                    &mut self.subset
                };
                if let Some(current) = target {
                    allowed.retain(|item| current.contains(item));
                    if operator == "one_of" && allowed.is_empty() {
                        return Err(invalid_policy());
                    }
                }
                *target = Some(allowed);
            }
            "superset_of" if array => {
                self.superset
                    .get_or_insert_with(HashSet::new)
                    .extend(string_array(operand)?);
            }
            "essential" => self.essential |= operand.as_bool().ok_or_else(invalid_policy)?,
            _ => return Err(invalid_policy()),
        }
        Ok(())
    }

    fn validate(&self, claim: &str) -> Result<(), QidError> {
        if self.value.is_some_and(Value::is_null) && self.essential {
            return Err(invalid_policy());
        }
        if let Some(one) = &self.one {
            if self.add.is_some()
                || self.subset.is_some()
                || self.superset.is_some()
                || self
                    .value
                    .is_some_and(|v| !v.as_str().is_some_and(|s| one.contains(s)))
            {
                return Err(invalid_policy());
            }
        } else {
            let contains_required = |items: &HashSet<&str>| {
                self.add.iter().flatten().all(|s| items.contains(s))
                    && self
                        .superset
                        .as_ref()
                        .is_none_or(|required| required.is_subset(items))
            };
            if self
                .subset
                .as_ref()
                .is_some_and(|allowed| !contains_required(allowed))
            {
                return Err(invalid_policy());
            }
            if let Some(value) = self.value
                && (self.add.is_some()
                    || self.superset.is_some()
                    || (self.subset.is_some() && !value.is_null()))
            {
                let assigned = parameter_items(claim, value)?.into_iter().collect();
                if !contains_required(&assigned)
                    || self
                        .subset
                        .as_ref()
                        .is_some_and(|allowed| !assigned.is_subset(allowed))
                {
                    return Err(invalid_policy());
                }
            }
        }
        Ok(())
    }

    fn apply(
        self,
        parameters: &mut serde_json::Map<String, Value>,
        claim: &str,
    ) -> Result<(), QidError> {
        self.validate(claim)?;
        match self.value {
            Some(Value::Null) => {
                parameters.remove(claim);
            }
            Some(value) => {
                parameters.insert(claim.into(), value.clone());
            }
            None => {}
        }
        if let Some(add) = self.add {
            let mut items = parameters
                .get(claim)
                .map(|v| parameter_items(claim, v))
                .transpose()?
                .unwrap_or_default();
            items.extend(add);
            let mut seen = HashSet::new();
            items.retain(|s| seen.insert(*s));
            parameters.insert(
                claim.into(),
                if claim == "scope" {
                    Value::String(items.join(" "))
                } else {
                    Value::from(items)
                },
            );
        }
        if let Some(default) = self.default {
            parameters.entry(claim).or_insert_with(|| default.clone());
        }
        if let Some(current) = parameters.get_mut(claim) {
            if let Some(one) = self.one
                && !current.as_str().is_some_and(|s| one.contains(s))
            {
                return Err(invalid_policy());
            }
            if let Some(allowed) = self.subset {
                match current {
                    Value::String(scope) if claim == "scope" => {
                        *scope = scope_tokens(scope)
                            .filter(|s| allowed.contains(s))
                            .collect::<Vec<_>>()
                            .join(" ");
                    }
                    Value::Array(items) => {
                        items.retain(|item| item.as_str().is_some_and(|s| allowed.contains(s)))
                    }
                    _ => return Err(invalid_policy()),
                }
            }
            if let Some(required) = self.superset {
                let present = parameter_items(claim, current)?.into_iter().collect();
                if !required.is_subset(&present) {
                    return Err(invalid_policy());
                }
            }
        }
        if self.essential && !parameters.contains_key(claim) {
            return Err(error(
                "metadata_policy_essential_missing",
                &format!("Missing essential metadata parameter {claim}"),
            ));
        }
        Ok(())
    }
}

/// OpenID Federation Final §6.1.4: check critical names chain-wide, but
/// resolve policies only from subordinate statements, most superior first.
pub(crate) fn apply_superior_metadata_policies(
    chain: &[EntityStatement],
) -> Result<FederationMetadata, QidError> {
    for name in chain.iter().flat_map(|s| &s.metadata_policy_crit) {
        if !supported_operator(name) {
            return Err(error(
                "metadata_policy_unknown_operator",
                &format!("Unsupported critical metadata operator {name}"),
            ));
        }
    }
    let subordinates = match chain {
        [_, inner @ .., _] => inner,
        _ => &[],
    };
    let leaf = chain[0].metadata.as_ref();
    let overlay = subordinates.first().and_then(|s| s.metadata.as_ref());
    if overlay.is_none() && subordinates.iter().all(|s| s.metadata_policy.is_none()) {
        return Ok(leaf.cloned().unwrap_or_default());
    }
    let mut metadata = serde_json::to_value(leaf.unwrap_or(&FederationMetadata::default()))
        .map_err(|_| invalid_policy())?;
    // Only the immediate superior describes this subject. Preserve omitted
    // parameters when applying its overlay, including explicit empty arrays.
    if let Some(overlay) = overlay {
        let overlay = serde_json::to_value(overlay).map_err(|_| invalid_policy())?;
        for (entity, fields) in overlay.as_object().ok_or_else(invalid_policy)? {
            for (claim, value) in fields.as_object().ok_or_else(invalid_policy)? {
                metadata[entity][claim] = value.clone();
            }
        }
    }
    let mut resolved = std::collections::BTreeMap::new();
    for policy in subordinates
        .iter()
        .rev()
        .filter_map(|s| s.metadata_policy.as_ref())
    {
        for (entity, claims) in policy.as_object().ok_or_else(invalid_policy)? {
            for (claim, operators) in claims.as_object().ok_or_else(invalid_policy)? {
                for (operator, operand) in operators.as_object().ok_or_else(invalid_policy)? {
                    if metadata.get(entity).is_some() && supported_operator(operator) {
                        resolved
                            .entry((entity, claim))
                            .or_insert_with(ParameterPolicy::default)
                            .merge(entity, claim, operator, operand)?;
                    }
                }
            }
        }
    }
    for ((entity, claim), policy) in resolved {
        policy.apply(
            metadata[entity]
                .as_object_mut()
                .ok_or_else(invalid_policy)?,
            claim,
        )?;
    }
    serde_json::from_value(metadata).map_err(|_| invalid_policy())
}

pub fn apply_metadata_policy(
    metadata: &OpenIdRelyingPartyMetadata,
    allowed_redirect_hosts: &[String],
) -> Result<OpenIdRelyingPartyMetadata, QidError> {
    let allowed: HashSet<String> = allowed_redirect_hosts
        .iter()
        .map(|host| host.to_ascii_lowercase())
        .collect();
    for redirect_uri in metadata.redirect_uris.iter().flatten() {
        let parsed = match qid_core::oauth::validate_redirect_uri_url(redirect_uri) {
            Ok(parsed) => parsed,
            Err(reason) => {
                let code = match reason {
                    qid_core::oauth::RedirectUriError::InsecureScheme => {
                        "redirect_uri_scheme_not_allowed"
                    }
                    _ => "invalid_redirect_uri",
                };
                return Err(error(
                    code,
                    &format!("redirect_uri {redirect_uri} rejected: {reason:?}"),
                ));
            }
        };
        if !allowed.is_empty() {
            let host = parsed.host_str().unwrap_or_default().to_ascii_lowercase();
            if !allowed.contains(&host) {
                return Err(error(
                    "redirect_host_not_allowed",
                    "Relying party redirect URI host is not allowed by metadata policy",
                ));
            }
        }
    }

    let mut filtered = metadata.clone();
    if let Some(grants) = &mut filtered.grant_types {
        grants.retain(|grant| grant != "implicit" && grant != "password");
    }
    Ok(filtered)
}
