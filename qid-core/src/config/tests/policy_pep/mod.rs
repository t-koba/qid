use super::super::*;

fn pep_capability(effect: &str) -> PepCapabilityConfig {
    PepCapabilityConfig {
        effect: effect.to_string(),
    }
}

mod cimd;
mod config_guards;
mod iga;
mod pep;
mod push_rebac;
mod vc;
mod workload;
