use clap::Parser;

use coverage::cmd_coverage;
use docs_routes::cmd_docs_routes;
use gate::{GateSuite, cmd_gate};
use source_size::cmd_source_size;
use structure::cmd_structure;

#[derive(Parser)]
#[command(name = "xtask")]
#[command(about = "qid repository tasks")]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Parser)]
enum Command {
    /// Verify crate structure constraints.
    Structure,
    /// Report per-crate and total Rust source/test line counts without thresholds.
    SourceSize,
    /// Verify documented HTTP routes match Axum route literals and shared path constants.
    DocsRoutes,
    /// Run CI quality and conformance gates.
    Gate {
        /// Gate suite to run.
        #[arg(value_enum, default_value_t = GateSuite::Baseline)]
        suite: GateSuite,
        /// Print the command plan without executing it.
        #[arg(long)]
        dry_run: bool,
    },
    /// Measure code coverage with cargo-llvm-cov.
    Coverage {
        /// Minimum line coverage threshold (default 50.0).
        #[arg(long, default_value_t = 50.0)]
        min_pct: f64,
    },
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    match args.command {
        Command::Structure => cmd_structure()?,
        Command::SourceSize => cmd_source_size()?,
        Command::DocsRoutes => cmd_docs_routes()?,
        Command::Gate { suite, dry_run } => cmd_gate(suite, dry_run)?,
        Command::Coverage { min_pct } => cmd_coverage(min_pct)?,
    }

    Ok(())
}

// Route literals in inline `#[cfg(test)]` modules are test fixtures, not
// endpoints installed by qidd. Mask those modules while retaining production
// code that may follow them in the same source file.

#[cfg(test)]
mod source_size_tests;

#[cfg(test)]
mod tests {
    use crate::docs_routes::{extract_path_constants, extract_route_literals_from_source};
    use crate::gate::{GateCommand, GateSuite, gate_plan, sanitizer_target};
    use std::collections::{BTreeMap, BTreeSet};

    fn names(plan: &[GateCommand]) -> Vec<&'static str> {
        plan.iter().map(|command| command.name).collect()
    }

    #[test]
    fn docs_routes_resolve_shared_path_constants() {
        let constants = extract_path_constants(
            r#"pub const CAPPORT_BIND_PATH: &str = "/api/v1/:realm/captive-portal/bind";"#,
        );
        let routes = extract_route_literals_from_source(
            "Router::new().route(CAPPORT_BIND_PATH, post(handler))",
            &constants,
        );
        assert!(routes.contains("/api/v1/:realm/captive-portal/bind"));
    }

    #[test]
    fn docs_routes_ignore_inline_test_modules_but_keep_later_routes() {
        let source = r#"
Router::new().route("/public", get(handler));
#[cfg(test)]
mod tests {
    Router::new().route("/test-only", get(handler));
}
#[cfg(test)]
pub(crate) mod fixtures {
    Router::new().route("/crate-test", get(handler));
}
#[cfg(test)]
pub mod helpers { // test router
    Router::new().route("/public-test", get(handler));
} // helpers
pub mod production {
    Router::new().route("/also-public", get(handler));
}
"#;
        let routes = extract_route_literals_from_source(source, &BTreeMap::new());
        assert_eq!(
            routes,
            BTreeSet::from(["/public".into(), "/also-public".into()])
        );
    }

    #[test]
    fn baseline_gate_plan_covers_repository_quality_gates() {
        let plan = gate_plan(GateSuite::Baseline);
        let names = names(&plan);

        assert_eq!(
            names,
            vec![
                "fmt",
                "clippy",
                "workspace-tests",
                "docs",
                "cargo-deny",
                "cargo-audit",
                "structure",
                "source-size",
                "docs-routes"
            ]
        );
        assert!(
            plan.iter()
                .find(|command| command.name == "clippy")
                .unwrap()
                .env
                .contains(&("RUSTFLAGS", "-D warnings"))
        );
    }

    #[test]
    fn conformance_gate_plan_covers_protocol_suites() {
        let names = names(&gate_plan(GateSuite::Conformance));

        assert!(names.contains(&"oauth-oidc-conformance"));
        assert!(names.contains(&"fapi-token-conformance"));
        assert!(names.contains(&"saml-interop"));
        assert!(names.contains(&"scim-protocol"));
        assert!(names.contains(&"webauthn-ceremony"));
        assert!(names.contains(&"qpx-e2e"));
    }

    #[test]
    fn assurance_gate_plan_covers_security_and_resilience_suites() {
        let names = names(&gate_plan(GateSuite::Assurance));

        assert!(names.contains(&"jwt-jwk-parser-hardening"));
        assert!(names.contains(&"saml-xml-hardening"));
        assert!(names.contains(&"scim-filter-hardening"));
        assert!(names.contains(&"policy-property-checks"));
        assert!(names.contains(&"token-rotation-property"));
        assert!(names.contains(&"tenant-isolation-property"));
        assert!(names.contains(&"migration-rollback"));
        assert!(names.contains(&"chaos-cache-down"));
        assert!(names.contains(&"chaos-kms-latency"));
        assert!(names.contains(&"chaos-pep-decision-timeout"));
    }

    #[test]
    fn preflight_gate_plan_covers_fuzz_sanitizer_perf_and_release_preflight() {
        let names = names(&gate_plan(GateSuite::Preflight));

        assert!(names.contains(&"fuzz-smoke-jwt-jwk-jws"));
        assert!(names.contains(&"fuzz-smoke-saml-xml"));
        assert!(names.contains(&"fuzz-smoke-scim-filter"));
        assert!(names.contains(&"fuzz-smoke-policy-parser"));
        assert!(names.contains(&"sanitizer-address-smoke"));
        assert!(names.contains(&"perf-pep-decision-regression"));
        assert!(names.contains(&"release-preflight"));
    }

    #[test]
    fn release_gate_plan_includes_all_suites_in_order() {
        let release = gate_plan(GateSuite::Release);
        let baseline_len = gate_plan(GateSuite::Baseline).len();
        let conformance_len = gate_plan(GateSuite::Conformance).len();
        let assurance_len = gate_plan(GateSuite::Assurance).len();
        let preflight_len = gate_plan(GateSuite::Preflight).len();

        assert_eq!(
            release.len(),
            baseline_len + conformance_len + assurance_len + preflight_len
        );
        assert_eq!(release.first().unwrap().name, "fmt");
        assert_eq!(release.last().unwrap().name, "release-preflight");
    }

    #[test]
    fn gate_command_display_includes_environment_assignments() {
        let command =
            GateCommand::new("docs", "cargo", &["doc"]).with_env("RUSTDOCFLAGS", "-D warnings");

        assert_eq!(command.display(), "RUSTDOCFLAGS=-D warnings cargo doc");
    }

    #[test]
    fn sanitizer_gate_uses_supported_rust_target() {
        let target = sanitizer_target();

        assert!(target.ends_with("-darwin") || target.ends_with("-gnu"));
    }
}

mod coverage;
mod docs_routes;
mod gate;
mod source_size;
mod structure;
