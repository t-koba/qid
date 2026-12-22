use crate::structure::workspace_root;
use clap::ValueEnum;
use std::process::Command as Shell;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum GateSuite {
    /// fmt, clippy, workspace tests, docs, cargo-deny, cargo-audit, structure, source-size (report only), docs-routes.
    Baseline,
    /// OAuth/OIDC, FAPI token flow, SAML interop, SCIM protocol, WebAuthn ceremony, qpx end-to-end.
    Conformance,
    /// JWT/JWK, SAML XML and SCIM filter hardening, policy, token rotation and tenant
    /// isolation properties, migration rollback, chaos checks.
    Assurance,
    /// Fuzz smokes, sanitizer smoke, PEP decision performance regression, release preflight.
    Preflight,
    /// Baseline, conformance, assurance, and preflight checks.
    Release,
    /// Documentation route drift check only.
    DocsRoutes,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GateCommand {
    pub(crate) name: &'static str,
    program: &'static str,
    pub(crate) args: Vec<&'static str>,
    pub(crate) env: Vec<(&'static str, &'static str)>,
}

impl GateCommand {
    pub(crate) fn new(name: &'static str, program: &'static str, args: &[&'static str]) -> Self {
        Self {
            name,
            program,
            args: args.to_vec(),
            env: Vec::new(),
        }
    }

    pub(crate) fn with_env(mut self, key: &'static str, value: &'static str) -> Self {
        self.env.push((key, value));
        self
    }

    pub(crate) fn display(&self) -> String {
        let env = self
            .env
            .iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect::<Vec<_>>()
            .join(" ");
        let command = std::iter::once(self.program)
            .chain(self.args.iter().copied())
            .collect::<Vec<_>>()
            .join(" ");
        if env.is_empty() {
            command
        } else {
            format!("{env} {command}")
        }
    }
}

pub(crate) fn cmd_gate(suite: GateSuite, dry_run: bool) -> anyhow::Result<()> {
    let root = workspace_root()?;
    let plan = gate_plan(suite);
    for command in &plan {
        println!("GATE: {} -> {}", command.name, command.display());
        if dry_run {
            continue;
        }
        let mut child = Shell::new(command.program);
        child.args(&command.args).current_dir(&root);
        for (key, value) in &command.env {
            child.env(key, value);
        }
        let status = child.status()?;
        if !status.success() {
            anyhow::bail!("gate '{}' failed with status {status}", command.name);
        }
    }
    println!("\ngate suite '{suite:?}' passed");
    Ok(())
}

pub(crate) fn gate_plan(suite: GateSuite) -> Vec<GateCommand> {
    match suite {
        GateSuite::Baseline => baseline_gates(),
        GateSuite::DocsRoutes => vec![docs_routes_gate()],
        GateSuite::Conformance => conformance_gates(),
        GateSuite::Assurance => assurance_gates(),
        GateSuite::Preflight => preflight_gates(),
        GateSuite::Release => {
            let mut gates = baseline_gates();
            gates.extend(conformance_gates());
            gates.extend(assurance_gates());
            gates.extend(preflight_gates());
            gates
        }
    }
}

fn baseline_gates() -> Vec<GateCommand> {
    vec![
        GateCommand::new("fmt", "cargo", &["fmt", "--all", "--", "--check"]),
        GateCommand::new(
            "clippy",
            "cargo",
            &[
                "clippy",
                "--workspace",
                "--all-targets",
                "--locked",
                "--",
                "-D",
                "warnings",
            ],
        )
        .with_env("RUSTFLAGS", "-D warnings"),
        GateCommand::new(
            "workspace-tests",
            "cargo",
            &["test", "--workspace", "--locked", "--", "--test-threads=1"],
        )
        .with_env("RUSTFLAGS", "-D warnings"),
        GateCommand::new(
            "docs",
            "cargo",
            &["doc", "--workspace", "--locked", "--no-deps"],
        )
        .with_env("RUSTDOCFLAGS", "-D warnings"),
        GateCommand::new("cargo-deny", "cargo", &["deny", "check"]),
        GateCommand::new("cargo-audit", "cargo", &["audit"]),
        GateCommand::new(
            "structure",
            "cargo",
            &["run", "-p", "xtask", "--", "structure"],
        ),
        GateCommand::new(
            "source-size",
            "cargo",
            &["run", "-p", "xtask", "--", "source-size"],
        ),
        docs_routes_gate(),
    ]
}

fn docs_routes_gate() -> GateCommand {
    GateCommand::new(
        "docs-routes",
        "cargo",
        &["run", "-p", "xtask", "--", "docs-routes"],
    )
}

fn conformance_gates() -> Vec<GateCommand> {
    vec![
        GateCommand::new(
            "oauth-oidc-conformance",
            "cargo",
            &[
                "test",
                "-p",
                "qid-oidc",
                "--test",
                "authorize_par",
                "--locked",
                "--",
                "--test-threads=1",
            ],
        )
        .with_env("RUSTFLAGS", "-D warnings"),
        GateCommand::new(
            "fapi-token-conformance",
            "cargo",
            &[
                "test",
                "-p",
                "qid-oauth",
                "--test",
                "token_flows",
                "--locked",
                "--",
                "--test-threads=1",
            ],
        )
        .with_env("RUSTFLAGS", "-D warnings"),
        GateCommand::new(
            "saml-interop",
            "cargo",
            &[
                "test",
                "-p",
                "qid-saml",
                "--locked",
                "--",
                "--test-threads=1",
            ],
        )
        .with_env("RUSTFLAGS", "-D warnings"),
        GateCommand::new(
            "scim-protocol",
            "cargo",
            &[
                "test",
                "-p",
                "qid-scim",
                "--locked",
                "--",
                "--test-threads=1",
            ],
        )
        .with_env("RUSTFLAGS", "-D warnings"),
        GateCommand::new(
            "webauthn-ceremony",
            "cargo",
            &[
                "test",
                "-p",
                "qid-session",
                "--locked",
                "webauthn",
                "--",
                "--test-threads=1",
            ],
        )
        .with_env("RUSTFLAGS", "-D warnings"),
        GateCommand::new("qpx-e2e", "bash", &["examples/qpx-e2e/run.sh"]),
    ]
}

fn assurance_gates() -> Vec<GateCommand> {
    vec![
        GateCommand::new(
            "jwt-jwk-parser-hardening",
            "cargo",
            &[
                "test",
                "-p",
                "qid-crypto",
                "--locked",
                "jwt::tests",
                "--",
                "--test-threads=1",
            ],
        )
        .with_env("RUSTFLAGS", "-D warnings"),
        GateCommand::new(
            "saml-xml-hardening",
            "cargo",
            &[
                "test",
                "-p",
                "qid-saml",
                "--locked",
                "wrapping",
                "--",
                "--test-threads=1",
            ],
        )
        .with_env("RUSTFLAGS", "-D warnings"),
        GateCommand::new(
            "scim-filter-hardening",
            "cargo",
            &[
                "test",
                "-p",
                "qid-scim",
                "--locked",
                "filter",
                "--",
                "--test-threads=1",
            ],
        )
        .with_env("RUSTFLAGS", "-D warnings"),
        GateCommand::new(
            "policy-property-checks",
            "cargo",
            &[
                "test",
                "-p",
                "qid-policy",
                "--locked",
                "--",
                "--test-threads=1",
            ],
        )
        .with_env("RUSTFLAGS", "-D warnings"),
        GateCommand::new(
            "token-rotation-property",
            "cargo",
            &[
                "test",
                "-p",
                "qid-oauth",
                "--test",
                "token_flows",
                "--locked",
                "refresh",
                "--",
                "--test-threads=1",
            ],
        )
        .with_env("RUSTFLAGS", "-D warnings"),
        GateCommand::new(
            "tenant-isolation-property",
            "cargo",
            &[
                "test",
                "-p",
                "qid-storage",
                "--test",
                "sql_repository",
                "--locked",
                "test_sql_saas_repository_round_trip",
                "--",
                "--test-threads=1",
            ],
        )
        .with_env("RUSTFLAGS", "-D warnings"),
        GateCommand::new(
            "migration-rollback",
            "cargo",
            &[
                "test",
                "-p",
                "qid-ops",
                "--locked",
                "restore_failure_reports_partial_objects_for_rollback_plan",
                "--",
                "--test-threads=1",
            ],
        )
        .with_env("RUSTFLAGS", "-D warnings"),
        GateCommand::new(
            "chaos-cache-down",
            "cargo",
            &[
                "test",
                "-p",
                "qid-ops",
                "--locked",
                "redis_like_cache_health_reports_backend_failure",
                "--",
                "--test-threads=1",
            ],
        )
        .with_env("RUSTFLAGS", "-D warnings"),
        GateCommand::new(
            "chaos-kms-latency",
            "cargo",
            &[
                "test",
                "-p",
                "qid-crypto",
                "--locked",
                "remote_signer_readiness_fails_closed_on_latency",
                "--",
                "--test-threads=1",
            ],
        )
        .with_env("RUSTFLAGS", "-D warnings"),
        GateCommand::new(
            "chaos-pep-decision-timeout",
            "cargo",
            &[
                "test",
                "-p",
                "qid-proxy",
                "--locked",
                "timeout",
                "--",
                "--test-threads=1",
            ],
        )
        .with_env("RUSTFLAGS", "-D warnings"),
    ]
}

fn preflight_gates() -> Vec<GateCommand> {
    vec![
        GateCommand::new(
            "fuzz-smoke-jwt-jwk-jws",
            "cargo",
            &[
                "test",
                "-p",
                "qid-crypto",
                "--locked",
                "jwt",
                "--",
                "--test-threads=1",
            ],
        )
        .with_env("RUSTFLAGS", "-D warnings"),
        GateCommand::new(
            "fuzz-smoke-saml-xml",
            "cargo",
            &[
                "test",
                "-p",
                "qid-saml",
                "--locked",
                "xml",
                "--",
                "--test-threads=1",
            ],
        )
        .with_env("RUSTFLAGS", "-D warnings"),
        GateCommand::new(
            "fuzz-smoke-scim-filter",
            "cargo",
            &[
                "test",
                "-p",
                "qid-scim",
                "--locked",
                "filter",
                "--",
                "--test-threads=1",
            ],
        )
        .with_env("RUSTFLAGS", "-D warnings"),
        GateCommand::new(
            "fuzz-smoke-policy-parser",
            "cargo",
            &[
                "test",
                "-p",
                "qid-policy",
                "--locked",
                "policy",
                "--",
                "--test-threads=1",
            ],
        )
        .with_env("RUSTFLAGS", "-D warnings"),
        GateCommand::new(
            "sanitizer-address-smoke",
            "cargo",
            &[
                "+nightly",
                "test",
                "-p",
                "qid-policy",
                "--locked",
                "--target",
                sanitizer_target(),
                "--",
                "--test-threads=1",
            ],
        )
        .with_env("RUSTFLAGS", "-Z sanitizer=address"),
        GateCommand::new(
            "perf-pep-decision-regression",
            "cargo",
            &[
                "test",
                "-p",
                "qid-proxy",
                "--locked",
                "pep_decision",
                "--",
                "--test-threads=1",
            ],
        )
        .with_env("RUSTFLAGS", "-D warnings"),
        GateCommand::new(
            "release-preflight",
            "cargo",
            &[
                "test",
                "--workspace",
                "--all-features",
                "--locked",
                "--",
                "--test-threads=1",
            ],
        )
        .with_env("RUSTFLAGS", "-D warnings"),
    ]
}

pub(crate) fn sanitizer_target() -> &'static str {
    if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        "aarch64-apple-darwin"
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        "x86_64-apple-darwin"
    } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        "x86_64-unknown-linux-gnu"
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        "aarch64-unknown-linux-gnu"
    } else {
        "x86_64-unknown-linux-gnu"
    }
}
