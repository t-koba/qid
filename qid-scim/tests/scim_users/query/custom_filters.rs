use super::*;

use super::filter_sort::*;

pub(super) async fn assert_custom_filters(repo: Arc<impl Repository>) {
    use serde_json::{Value, json};

    const SCHEMA: &str = "urn:example:SCIM:2.0:Team'sProfile";
    let mut schema = custom_schema(SCHEMA, "Profile", "StaffCode");
    schema.attributes[0].case_exact = true;
    let mut tags = schema.attributes[0].clone();
    tags.name = "Badges".into();
    tags.multi_valued = true;
    // (type, name, stored value, matching literal, valid nonmatch, invalid literal)
    let primitives = [
        (
            "string",
            "Folded",
            r#""Maße Café ΟΣ\u0000Tail""#,
            r#""MASSE CAFE\u0301 οσ\u0000tail""#,
            r#""MASSE CAFÉ οσ""#,
            "true",
        ),
        ("boolean", "Enabled", "true", "true", "false", r#""true""#),
        (
            "integer",
            "Rank",
            "18446744073709551615",
            "18446744073709551615",
            "18446744073709551614",
            "1.0",
        ),
        (
            "decimal",
            "Amount",
            "9007199254740992.000000000000000001",
            "9007199254740992000000000000000001e-18",
            "9007199254740992.000000000000000002",
            r#""1.0""#,
        ),
        (
            "dateTime",
            "When",
            r#""2026-12-01T00:00:00Z""#,
            r#""2026-12-01T00:00:00Z""#,
            r#""2026-12-01T00:00:00+00:00""#,
            r#""2026-02-30T00:00:00Z""#,
        ),
        (
            "binary",
            "Blob",
            r#""YQ==""#,
            r#""YQ==""#,
            r#""YQ""#,
            r#""?""#,
        ),
        (
            "reference",
            "Link",
            r#""/Users/alice""#,
            r#""/Users/alice""#,
            r#""/users/alice""#,
            r#""/Users/%x""#,
        ),
        (
            "boolean",
            "Disabled",
            "false",
            "false",
            "true",
            r#""false""#,
        ),
    ];
    for (ty, name, ..) in primitives {
        for multi_valued in [false, true] {
            let mut attr = schema.attributes[0].clone();
            attr.name = if multi_valued {
                format!("{name}Many")
            } else {
                name.into()
            };
            attr.r#type = ty.into();
            attr.multi_valued = multi_valued;
            attr.case_exact = false;
            schema.attributes.push(attr);
        }
    }
    for (name, multi_valued) in [("Magnitude", false), ("MagnitudeMany", true)] {
        let mut attr = schema.attributes[0].clone();
        attr.name = name.into();
        attr.r#type = "decimal".into();
        attr.multi_valued = multi_valued;
        schema.attributes.push(attr);
    }
    let mut hidden = schema.attributes[0].clone();
    hidden.name = "Hidden".into();
    hidden.returned = "never".into();
    let mut write_only = schema.attributes[0].clone();
    write_only.name = "WriteOnly".into();
    write_only.mutability = "writeOnly".into();
    write_only.returned.clear();
    schema.attributes.extend([tags, hidden, write_only]);
    let mut config = scim_test_config();
    config.realms[0].protocols.scim.custom_schemas = vec![schema];
    // Single-schema storage preserves the pre-RFC-2141 lowercase key.
    let key = SCHEMA.to_ascii_lowercase();
    let exact = "Ops ' OR '1'='1 \" \\\0tail 東京 Café";
    seed_realms(repo.as_ref()).await;
    const HUGE_EXPONENT: &str = "99999999999999999999999999999";
    let huge: Value = serde_json::from_str(&format!("1.01e{HUGE_EXPONENT}")).unwrap();
    let negative_huge: Value = serde_json::from_str(&format!("-1.01e{HUGE_EXPONENT}")).unwrap();
    for (id, realm, mut attrs) in [
        (
            "d",
            "corp",
            json!({"staffcode": exact, "badges": [exact, "Witness", "Unique-D"], "hidden": "x", "writeonly": "x"}),
        ),
        (
            "a",
            "corp",
            json!({"staffcode": exact, "badges": ["Witness", exact, exact]}),
        ),
        (
            "b",
            "other",
            json!({"staffcode": exact, "badges": [exact, "Witness"]}),
        ),
        ("c", "corp", json!({"staffcode": [exact], "badges": exact})),
        (
            "e",
            "corp",
            json!({"staffcode": 42, "badges": [42, [exact]]}),
        ),
        (
            "f",
            "corp",
            json!({"staffcode": exact.to_ascii_lowercase(), "badges": [exact.to_ascii_lowercase()]}),
        ),
        ("g", "corp", json!({})),
    ] {
        for (_, name, stored, ..) in primitives {
            let name = name.to_ascii_lowercase();
            let value: Value = serde_json::from_str(stored).unwrap();
            let (scalar, many) = match id {
                "a" | "b" | "d" => (value.clone(), json!([value, value])),
                "c" => (json!([value]), value), // correct type, wrong shape
                "e" => (Value::Null, json!([[value]])), // nested arrays do not match
                _ => continue,
            };
            attrs[format!("{name}many")] = many;
            attrs[name] = scalar;
        }
        match id {
            "a" | "b" | "d" => {
                attrs["magnitude"] = if id == "d" {
                    negative_huge.clone()
                } else {
                    huge.clone()
                };
                attrs["magnitudemany"] = json!([null, negative_huge, [0], huge, "-9e999"]);
            }
            "c" => {
                attrs["magnitude"] = json!([huge]);
                attrs["magnitudemany"] = negative_huge.clone();
            }
            "e" => {
                attrs["magnitude"] = Value::Null;
                attrs["magnitudemany"] = json!([null, "9e999", [huge], true]);
            }
            "f" => attrs["magnitudemany"] = json!([]),
            _ => {}
        }
        if id == "f" {
            attrs["rank"] = json!(0);
            attrs["rankmany"] = json!([null, 0, 1.5]);
            attrs["folded"] = json!("");
            attrs["foldedmany"] = json!(["", "", null]);
            attrs["amountmany"] = json!([]);
        }
        let mut user = scim_user(id, realm);
        user.custom_attributes = serde_json::from_value(json!({(key.as_str()): attrs})).unwrap();
        repo.create_scim_user(&user).await.unwrap();
    }
    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests"));
    let state = SharedState::new(config, repo, signer, json!({})).unwrap();
    let app = qid_scim::scim_routes().with_state(Arc::new(state));
    pub async fn request(
        app: &Router,
        realm: &str,
        filter: &str,
        params: &[(&str, &str)],
        expected: StatusCode,
    ) -> Value {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("filter", filter)
            .extend_pairs(params.iter().copied())
            .finish();
        let response = realm_request(
            app,
            Method::GET,
            &format!("Users?{query}"),
            realm,
            Value::Null,
        )
        .await;
        let status = response.status();
        let body = response_json(response).await;
        assert_eq!(status, expected, "{filter}: {body}");
        body
    }
    let scalar = format!(
        "{}:sTaFfCoDe EQ {}",
        SCHEMA.to_ascii_uppercase(),
        json!(exact)
    );
    let multi = format!("{SCHEMA}:Badges eQ {}", json!(exact));
    let search_filter = format!("({scalar}) and {SCHEMA}:Rank ge 18446744073709551615");
    let found = post_search(
        &app,
        "Users/.search",
        json!({"schemas": [SEARCH_SCHEMA], "filter": search_filter}).to_string(),
    )
    .await;
    assert_eq!(found.status(), StatusCode::OK);
    let found = response_json(found).await;
    assert_eq!(found["totalResults"], 2);
    assert_eq!(
        found,
        request(&app, "corp", &search_filter, &[], StatusCode::OK).await
    );

    for filter in [&scalar, &multi] {
        let list = request(&app, "corp", filter, &[("realm", "other")], StatusCode::OK).await;
        assert_eq!(list["totalResults"], 2);
        assert_eq!(list["Resources"][0]["id"], "a");
        assert_eq!(list["Resources"][1]["id"], "d");
        assert_eq!(list["Resources"][0][SCHEMA]["StaffCode"], exact);
    }
    for (_, name, _, yes, no, invalid) in primitives {
        for name in [name.to_owned(), format!("{name}Many")] {
            // f has a different integer or an empty string for these fields.
            let extra = name.starts_with("Rank") || name.starts_with("Folded");
            for (comparison, literal, expected) in [
                ("eq", yes, &["a", "d"][..]),
                ("eq", no, &[]),
                ("NE", yes, if extra { &["f"] } else { &[] }),
                ("ne", no, if extra { &["a", "d", "f"] } else { &["a", "d"] }),
            ] {
                let filter = format!("{SCHEMA}:{name} {comparison} {literal}");
                assert_ids(
                    request(&app, "corp", &filter, &[], StatusCode::OK).await,
                    expected,
                    &filter,
                );
            }
            for comparison in ["eq", "ne"] {
                let filter = format!("{SCHEMA}:{name} {comparison} {invalid}");
                request(&app, "corp", &filter, &[], StatusCode::BAD_REQUEST).await;
            }
            let filter = format!("{SCHEMA}:{name} pr");
            assert_ids(
                request(&app, "corp", &filter, &[], StatusCode::OK).await,
                if name.starts_with("Rank") {
                    &["a", "d", "f"]
                } else {
                    &["a", "d"]
                },
                &filter,
            );
        }
    }
    for (term, expected) in [
        (format!("StaffCode ne {}", json!(exact)), &["f"][..]),
        (
            format!("Badges ne {}", json!(exact.to_ascii_lowercase())),
            &["a", "d"],
        ),
        ("RankMany ne 0".into(), &["a", "d"]),
    ] {
        let filter = format!("{SCHEMA}:{term}");
        assert_ids(
            request(&app, "corp", &filter, &[("realm", "other")], StatusCode::OK).await,
            expected,
            &filter,
        );
    }
    let unprojected = request(&app, "corp", "ACTIVE PR", &[], StatusCode::OK).await;
    let projected = request(
        &app,
        "corp",
        "ACTIVE PR",
        &[("excludedAttributes", SCHEMA)],
        StatusCode::OK,
    )
    .await;
    assert_eq!(unprojected["totalResults"], 6);
    assert_eq!(projected["totalResults"], unprojected["totalResults"]);
    assert_eq!(
        projected["Resources"][0]["id"],
        unprojected["Resources"][0]["id"]
    );
    assert_eq!(unprojected["Resources"][0][SCHEMA]["StaffCode"], exact);
    assert!(projected["Resources"][0].get(SCHEMA).is_none());
    let multi = format!(
        "ACTIVE EQ true AnD {SCHEMA}:FoldedMany EQ {} AND {scalar}",
        primitives[0].3
    );
    let presence = format!(
        "ACTIVE PR AND {}:fOlDeD pR and {SCHEMA}:EnabledMany PR and {scalar}",
        SCHEMA.to_ascii_uppercase()
    );
    let disjunction = format!(r#"userName eq "a" or {SCHEMA}:Folded pr or {scalar}"#);
    // Each substring atom must independently match an array element.
    let substring_and = format!(r#"{SCHEMA}:Badges sw "Ops" and {SCHEMA}:Badges ew "Witness""#);
    let substring_or = format!(r#"userName eq "a" or {SCHEMA}:Badges ew "Unique-D""#);
    // Equality and inequality can both hold for a mixed array.
    let mixed = format!(
        "{SCHEMA}:Badges eq {0} and {SCHEMA}:Badges ne {0}",
        json!(exact)
    );
    for filter in [
        &multi,
        &presence,
        &disjunction,
        &substring_and,
        &substring_or,
        &mixed,
    ] {
        let params = [("count", "1"), ("excludedAttributes", SCHEMA)];
        let first = request(&app, "corp", filter, &params, StatusCode::OK).await;
        assert_eq!(first["totalResults"], 2);
        assert_eq!(first["itemsPerPage"], 1);
        assert_eq!(first["Resources"][0]["id"], "a");
        assert!(first["Resources"][0].get(SCHEMA).is_none());
        let cursor = first["nextCursor"].as_str().unwrap();
        let second = request(
            &app,
            "corp",
            filter,
            &[("count", "1"), ("startIndex", "2")],
            StatusCode::OK,
        )
        .await;
        assert_eq!(second["totalResults"], 2);
        assert_eq!(second["Resources"][0]["id"], "d");
        assert!(second.get("nextCursor").is_none());
        assert_eq!(
            request(
                &app,
                "corp",
                filter,
                &[("cursor", cursor), ("count", "1")],
                StatusCode::OK
            )
            .await,
            second
        );
        request(
            &app,
            "corp",
            &scalar,
            &[("cursor", cursor)],
            StatusCode::BAD_REQUEST,
        )
        .await;
        request(
            &app,
            "other",
            filter,
            &[("realm", "corp")],
            StatusCode::BAD_REQUEST,
        )
        .await;
    }

    // A mixed array can satisfy custom `ne` and still fail `not (eq)`.
    // Missing or wrong-shaped values also fail `eq` and therefore survive `not`.
    let negated = format!("not ({multi})");
    assert_ids(
        request(&app, "corp", &negated, &[], StatusCode::OK).await,
        &["c", "e", "f", "g"],
        &negated,
    );

    for (attribute, op, literal, expected) in [
        (
            "StaffCode",
            "cO",
            exact.strip_suffix("tail 東京 Café").unwrap(),
            &["a", "d"][..],
        ),
        ("StaffCode", "sw", "ops", &["f"]),
        ("Badges", "eW", "\0tail 東京 Café", &["a", "d"]),
        ("Badges", "ew", "Cafe\u{301}", &[]),
        ("Badges", "co", r"\u0000tail", &[]),
        ("Badges", "co", "_%", &[]),
        ("Folded", "co", "CAFE\u{301} ΟΣ\0T", &["a", "d"]),
        ("Folded", "ew", "οσ\0tail", &["a", "d"]),
        ("FoldedMany", "sw", "MASSE CAFÉ", &["a", "d"]),
        ("FoldedMany", "co", "", &["a", "d"]),
        ("Folded", "ew", "", &["a", "d"]),
        ("Folded", "sw", "", &["a", "d"]),
    ] {
        let filter = format!("{SCHEMA}:{attribute} {op} {}", json!(literal));
        assert_ids(
            request(&app, "corp", &filter, &[], StatusCode::OK).await,
            expected,
            &filter,
        );
    }
    for (term, expected) in [
        ("RankMany GT 0".into(), &["a", "d"][..]),
        ("Rank GE 18446744073709551615".into(), &["a", "d"]),
        ("Rank LT 18446744073709551615".into(), &["f"]),
        ("RankMany LE -0".into(), &["f"]),
        (format!("Magnitude gt 1e{HUGE_EXPONENT}"), &["a"]),
        (format!("Magnitude gt 1.010e{HUGE_EXPONENT}"), &[]),
        (format!("Magnitude ge 1.010e{HUGE_EXPONENT}"), &["a"]),
        (format!("Magnitude lt -1e{HUGE_EXPONENT}"), &["d"]),
        (format!("Magnitude lt -1.010e{HUGE_EXPONENT}"), &[]),
        (format!("Magnitude le -1.010e{HUGE_EXPONENT}"), &["d"]),
        (
            format!("MagnitudeMany ge 1.010e{HUGE_EXPONENT}"),
            &["a", "d"],
        ),
        (
            format!("MagnitudeMany le -1.010e{HUGE_EXPONENT}"),
            &["a", "d"],
        ),
        (
            format!(r#"Magnitude gt 0 or {SCHEMA}:Magnitude lt 0 or userName eq "a""#),
            &["a", "d"],
        ),
    ] {
        let filter = format!("{SCHEMA}:{term}");
        assert_ids(
            request(&app, "corp", &filter, &[], StatusCode::OK).await,
            expected,
            &filter,
        );
    }
    // No single array element can satisfy both atoms. Each independently
    // selects a witness; the foreign realm's same values must not affect totals.
    let split = format!(
        "{SCHEMA}:MagnitudeMany gt 1e{HUGE_EXPONENT} and {SCHEMA}:MagnitudeMany lt -1e{HUGE_EXPONENT}"
    );
    let first = request(&app, "corp", &split, &[("count", "1")], StatusCode::OK).await;
    assert_eq!(first["totalResults"], 2);
    assert_eq!(first["Resources"][0]["id"], "a");
    let second = request(
        &app,
        "corp",
        &split,
        &[("startIndex", "2"), ("count", "1")],
        StatusCode::OK,
    )
    .await;
    assert_eq!(second["totalResults"], 2);
    assert_eq!(second["Resources"][0]["id"], "d");
    assert!(second.get("nextCursor").is_none());
    let cursor = first["nextCursor"].as_str().unwrap();
    assert_eq!(
        request(
            &app,
            "corp",
            &split,
            &[("cursor", cursor), ("count", "1")],
            StatusCode::OK
        )
        .await,
        second
    );
    request(
        &app,
        "corp",
        &split.replace(" gt ", " ge "),
        &[("cursor", cursor)],
        StatusCode::BAD_REQUEST,
    )
    .await;

    for attr in ["StaffCode", "Badges"] {
        for mismatch in ["42", exact.split('\0').next().unwrap(), "not present"] {
            let filter = format!("{SCHEMA}:{attr} eq {}", json!(mismatch));
            let list = request(&app, "corp", &filter, &[], StatusCode::OK).await;
            assert_eq!(list["totalResults"], 0, "{filter}");
        }
    }
    for filter in [
        format!(r#"{SCHEMA}:Hidden co "x""#),
        format!(r#"active eq false or {SCHEMA}:WriteOnly sw "x""#),
        format!(r#"{SCHEMA}:When ew "Z""#),
        format!(r#"{SCHEMA}:Badges co ["x"]"#),
        format!("{SCHEMA}:Enabled eq [true]"),
        format!("{SCHEMA}:Amount eq 1e"),
        format!("{SCHEMA}:Amount eq null"),
        format!(r#"{SCHEMA}:Hidden eq "x""#),
        format!(r#"{SCHEMA}:WriteOnly eq "x""#),
        format!(r#"{SCHEMA}:Unknown eq "x""#),
        r#"urn:example:unknown:StaffCode eq "x""#.into(),
        r#"StaffCode eq "x""#.into(),
        format!("{SCHEMA}:StaffCode EQ true"),
        format!(r#"{SCHEMA}:StaffCode eq "\q""#),
        format!(r#"{SCHEMA}:Hidden ne "x""#),
        format!("{SCHEMA}:StaffCode pr true"),
        format!("{SCHEMA}:Hidden pr"),
        format!("{SCHEMA}:WriteOnly pr"),
        format!("{SCHEMA}:Unknown pr"),
        "urn:example:unknown:StaffCode pr".into(),
        "StaffCode pr".into(),
        format!("active pr or {SCHEMA}:Hidden pr"),
        format!("({SCHEMA}:StaffCode pr"),
        format!("{SCHEMA}:Badges[value pr]"),
        format!("{SCHEMA}:Badges.value pr"),
        format!(r#"active eq "true" and {SCHEMA}:Hidden pr"#),
        format!(r#"active eq "true" and {SCHEMA}:StaffCode eq true"#),
        format!("active eq true or {SCHEMA}:StaffCode eq true"),
        format!(r#"{SCHEMA}:Badges[value eq "x"]"#),
        format!(r#"{SCHEMA}:Badges.value eq "x""#),
    ] {
        request(&app, "corp", &filter, &[], StatusCode::BAD_REQUEST).await;
    }

    // Exercise JSON ingestion and filter-key replacement through an HTTP write.
    let (_, _, original, _, distinct, _) = primitives[3];
    let updated = realm_request(
        &app,
        Method::PATCH,
        "Users/d",
        "corp",
        json!({"Operations": [
            {"op": "replace", "path": format!("{SCHEMA}:Amount"),
             "value": serde_json::from_str::<Value>(distinct).unwrap()},
            {"op": "remove", "path": format!("{SCHEMA}:WhenMany")},
            {"op": "replace", "path": format!("{SCHEMA}:Folded"), "value": "Neue Maße"},
            {"op": "remove", "path": format!("{SCHEMA}:MagnitudeMany")}
        ]}),
    )
    .await;
    assert_eq!(updated.status(), StatusCode::OK);
    assert_eq!(
        response_json(updated).await[SCHEMA]["Amount"].to_string(),
        distinct
    );
    for (value, id) in [(original, "a"), (distinct, "d")] {
        let filter = format!("{SCHEMA}:Amount eq {value}");
        let list = request(&app, "corp", &filter, &[], StatusCode::OK).await;
        assert_eq!(list["totalResults"], 1, "{filter}");
        assert_eq!(list["Resources"][0]["id"], id, "{filter}");
    }
    for (literal, id) in [("MASSE CAFÉ", "a"), ("NEUE MASSE", "d")] {
        let filter = format!("{SCHEMA}:Folded sw {}", json!(literal));
        assert_ids(
            request(&app, "corp", &filter, &[], StatusCode::OK).await,
            &[id],
            &filter,
        );
    }
    let filter = format!("{SCHEMA}:WhenMany pr");
    let list = request(&app, "corp", &filter, &[], StatusCode::OK).await;
    assert_eq!(list["totalResults"], 1);
    assert_eq!(list["Resources"][0]["id"], "a");
    for op in ["gt", "ne"] {
        let filter = format!("{SCHEMA}:Amount {op} {original}");
        assert_ids(
            request(&app, "corp", &filter, &[], StatusCode::OK).await,
            &["d"],
            &filter,
        );
    }
    assert_ids(
        request(&app, "corp", &split, &[], StatusCode::OK).await,
        &["a"],
        &split,
    );
}
