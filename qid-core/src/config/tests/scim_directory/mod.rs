use super::super::*;

fn csv_provider(url: &str) -> DirectoryProviderConfig {
    DirectoryProviderConfig {
        webhook: None,
        id: "hr-csv".to_string(),
        provider_type: "csv".to_string(),
        enabled: true,
        connection: DirectoryConnectionConfig {
            url: url.to_string(),
            ..DirectoryConnectionConfig::default()
        },
        sync: DirectorySyncConfig::default(),
        attribute_mapping: DirectoryAttributeMapping::default(),
    }
}

mod csv_provider;
mod ldap_provider;
mod removed_keys;
mod settings;
mod webhook;
