use crate::source_size::is_test_rs_file;
use crate::structure::workspace_root;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use walkdir::WalkDir;

pub(crate) fn cmd_docs_routes() -> anyhow::Result<()> {
    let root = workspace_root()?;
    let docs_path = root.join("docs/http-api.md");
    let docs = fs::read_to_string(&docs_path)?;
    let routes = collect_axum_route_literals(&root)?;
    let missing = routes
        .iter()
        .filter(|route| !docs.contains(route.as_str()))
        .cloned()
        .collect::<Vec<_>>();
    if !missing.is_empty() {
        for route in &missing {
            println!("FAIL: route literal missing from docs/http-api.md: {route}");
        }
        anyhow::bail!("docs/http-api.md is missing {} route(s)", missing.len());
    }
    println!(
        "PASS: docs/http-api.md covers {} literal/shared Axum route(s)",
        routes.len()
    );
    Ok(())
}

fn collect_axum_route_literals(root: &Path) -> anyhow::Result<BTreeSet<String>> {
    let mut sources = Vec::new();
    for entry in WalkDir::new(root).into_iter().filter_map(Result::ok) {
        let path = entry.path();
        if !path.is_file() || path.extension().and_then(|ext| ext.to_str()) != Some("rs") {
            continue;
        }
        if path.components().any(|component| {
            let text = component.as_os_str().to_string_lossy();
            text == "target" || text == "fuzz"
        }) {
            continue;
        }
        let Some(first_component) = path
            .strip_prefix(root)
            .ok()
            .and_then(|relative| relative.components().next())
        else {
            continue;
        };
        let first_component = first_component.as_os_str().to_string_lossy();
        if first_component != "qidd" && !first_component.starts_with("qid-") {
            continue;
        }
        if is_test_rs_file(&first_component, path) {
            continue;
        }
        sources.push(fs::read_to_string(path)?);
    }
    let path_constants = sources
        .iter()
        .flat_map(|source| extract_path_constants(source))
        .collect::<BTreeMap<_, _>>();
    Ok(sources
        .iter()
        .flat_map(|source| extract_route_literals_from_source(source, &path_constants))
        .collect())
}

pub(crate) fn extract_path_constants(source: &str) -> BTreeMap<String, String> {
    source
        .lines()
        .filter_map(|line| {
            let declaration = line.trim().strip_prefix("pub const ")?;
            let (name_and_type, value) = declaration.split_once('=')?;
            let name = name_and_type.split(':').next()?.trim();
            if !name.ends_with("_PATH") {
                return None;
            }
            let value = value.trim().strip_suffix(';')?.trim();
            let value = value.strip_prefix('"')?.strip_suffix('"')?;
            Some((name.to_string(), value.to_string()))
        })
        .collect()
}

fn strip_cfg_test_modules(source: &str) -> String {
    let mut filtered = String::with_capacity(source.len());
    let mut pending_test_module_indent = None;
    let mut test_module_indent = None;

    for line in source.split_inclusive('\n') {
        let content = line.strip_suffix('\n').unwrap_or(line);
        let trimmed = content
            .split_once("//")
            .map_or(content, |(code, _)| code)
            .trim();
        let indent = content.len() - content.trim_start().len();

        if let Some(module_indent) = test_module_indent {
            if indent == module_indent && trimmed.starts_with('}') {
                test_module_indent = None;
            }
            if line.ends_with('\n') {
                filtered.push('\n');
            }
            continue;
        }

        if let Some(attribute_indent) = pending_test_module_indent {
            if trimmed.is_empty() {
                if line.ends_with('\n') {
                    filtered.push('\n');
                }
                continue;
            }
            let item = trimmed
                .strip_prefix("pub ")
                .or_else(|| {
                    trimmed
                        .strip_prefix("pub(")?
                        .split_once(')')
                        .map(|(_, rest)| rest.trim_start())
                })
                .unwrap_or(trimmed);
            if indent == attribute_indent && item.starts_with("mod ") && item.ends_with('{') {
                test_module_indent = pending_test_module_indent.take();
                if line.ends_with('\n') {
                    filtered.push('\n');
                }
                continue;
            }
            pending_test_module_indent = None;
        }

        if trimmed == "#[cfg(test)]" {
            pending_test_module_indent = Some(indent);
            if line.ends_with('\n') {
                filtered.push('\n');
            }
        } else {
            filtered.push_str(line);
        }
    }

    filtered
}

pub(crate) fn extract_route_literals_from_source(
    source: &str,
    path_constants: &BTreeMap<String, String>,
) -> BTreeSet<String> {
    let source = strip_cfg_test_modules(source);
    let lines = source.lines().collect::<Vec<_>>();
    let mut routes = BTreeSet::new();
    for (idx, line) in lines.iter().enumerate() {
        if !line.contains(".route(") {
            continue;
        }
        let fragment = lines[idx..std::cmp::min(idx + 8, lines.len())].join("\n");
        let Some(route_call) = fragment.find(".route(") else {
            continue;
        };
        let after_route = fragment[route_call + ".route(".len()..].trim_start();
        let route = if let Some(after_quote) = after_route.strip_prefix('"') {
            let Some(quote_end) = after_quote.find('"') else {
                continue;
            };
            after_quote[..quote_end].to_string()
        } else {
            let name = after_route
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .next()
                .unwrap_or_default();
            if let Some(route) = path_constants.get(name) {
                route.clone()
            } else {
                let Some(quote_start) = after_route.find('"') else {
                    continue;
                };
                let after_quote = &after_route[quote_start + 1..];
                let Some(quote_end) = after_quote.find('"') else {
                    continue;
                };
                after_quote[..quote_end].to_string()
            }
        };
        if route.starts_with('/') {
            routes.insert(route);
        }
    }
    routes
}
