use super::super::common::*;

use super::rat::{dcr_iat, dcr_metadata, dcr_register, register_dcr_client};

pub(crate) fn test_config_with_dcr() -> QidConfig {
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .enabled = true;
    config
}

pub(crate) fn dcr_open_config() -> QidConfig {
    let mut config = test_config_with_dcr();
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .allow_open_registration = true;
    config
}

mod cap;
mod create;
mod management;
mod realm_isolation;
mod reject_input;
mod secrets;
