use std::{
    collections::{BTreeMap, HashSet},
    io::Write,
    path::{Path, PathBuf},
};

use rsa::{
    RsaPrivateKey, RsaPublicKey,
    pkcs1::DecodeRsaPrivateKey,
    pkcs8::{DecodePrivateKey, DecodePublicKey},
};
use serde::{Deserialize, Serialize};
use x509_parser::{parse_x509_certificate, pem::parse_x509_pem, public_key::PublicKey};

use crate::{Error, Store, configuration::ConfigValues, model::*, persistence};

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct EnvironmentDescriptor {
    pub id: String,
    pub name: String,
    pub slug: String,
}

impl From<&Environment> for EnvironmentDescriptor {
    fn from(environment: &Environment) -> Self {
        Self {
            id: environment.id.clone(),
            name: environment.name.clone(),
            slug: environment.slug.clone(),
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct BackupConfig {
    pub base_url: String,
    pub bearer_token: String,
    pub auto_open_sync_trace: bool,
    pub scim_disabled: bool,
    pub idp_base_url: String,
    pub trust_forwarded_headers: bool,
    pub tunnel_instance_id: String,
    pub signing_private_key_pem: String,
    pub signing_certificate_pem: String,
    pub filter_supported: bool,
    pub patch_supported: bool,
    pub scim_enterprise_used: bool,
    #[serde(deserialize_with = "crate::model::null_default")]
    pub signing_keys: Vec<serde_json::Value>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct BackupState {
    pub environment: EnvironmentDescriptor,
    #[serde(deserialize_with = "crate::model::null_default")]
    pub environments: Vec<EnvironmentDescriptor>,
    pub config: BackupConfig,
    #[serde(deserialize_with = "crate::model::null_default")]
    pub users: Vec<User>,
    #[serde(deserialize_with = "crate::model::null_default")]
    pub groups: Vec<Group>,
    #[serde(deserialize_with = "crate::model::null_default")]
    pub apps: Vec<Environment>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct StateBackup {
    pub version: i32,
    pub exported_at: String,
    pub state: BackupState,
    #[serde(deserialize_with = "crate::model::null_default")]
    pub user_operations: BTreeMap<String, Vec<OperationLog>>,
    #[serde(deserialize_with = "crate::model::null_default")]
    pub group_operations: BTreeMap<String, Vec<OperationLog>>,
    #[serde(deserialize_with = "crate::model::null_default")]
    pub user_sync: BTreeMap<String, BTreeMap<String, ResourceSyncState>>,
    #[serde(deserialize_with = "crate::model::null_default")]
    pub group_sync: BTreeMap<String, BTreeMap<String, ResourceSyncState>>,
}

impl StateBackup {
    pub const FIELDS: &[&str] = &[
        "version",
        "exported_at",
        "state",
        "user_operations",
        "group_operations",
        "user_sync",
        "group_sync",
    ];
}

impl Store {
    pub fn write_backup(&self, environment: &str, path: &Path) -> Result<(), Error> {
        let data = serde_json::to_vec_pretty(&self.backup(environment)?)?;
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let temporary = parent.join(format!(
            ".scimtest-backup-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let mut options = std::fs::OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary)?;
        let write = (|| -> Result<(), Error> {
            file.write_all(&data)?;
            file.sync_all()?;
            drop(file);
            std::fs::rename(&temporary, path)?;
            persistence::sync_dir(parent)?;
            Ok(())
        })();
        if let Err(error) = write {
            if let Err(cleanup) = std::fs::remove_file(&temporary) {
                return Err(Error::Io(std::io::Error::other(format!(
                    "{error}; remove incomplete backup: {cleanup}"
                ))));
            }
            return Err(error);
        }
        Ok(())
    }

    pub fn backup(&self, environment: &str) -> Result<StateBackup, Error> {
        let connection = self.connection()?;
        let directory = persistence::load_directory(&connection, environment)?;
        let mut config = persistence::config_values(&connection, None)?;
        config.extend(directory.config.clone());
        let mut query =
            connection.prepare("SELECT id, name, slug FROM environments ORDER BY rowid")?;
        let environments = query
            .query_map([], |row| {
                Ok(EnvironmentDescriptor {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    slug: row.get(2)?,
                })
            })?
            .collect::<Result<_, _>>()?;
        Ok(StateBackup {
            version: 1,
            exported_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            state: BackupState {
                environment: (&directory.environment).into(),
                environments,
                config: backup_config(config)?,
                users: directory.users,
                groups: directory.groups,
                apps: vec![directory.environment],
            },
            user_operations: directory.user_operations,
            group_operations: directory.group_operations,
            user_sync: BTreeMap::from([(environment.into(), directory.user_sync)]),
            group_sync: BTreeMap::from([(environment.into(), directory.group_sync)]),
        })
    }

    pub fn restore_backup(
        &self,
        environment: &str,
        mut backup: StateBackup,
    ) -> Result<PathBuf, Error> {
        let _mutation = self.mutation()?;
        if backup.version != 1 {
            return Err(Error::Validation(format!(
                "unsupported backup version {}",
                backup.version
            )));
        }
        if backup.state.environment.id != environment {
            return Err(Error::Validation(
                "backup belongs to a different environment".into(),
            ));
        }
        if backup.state.apps.len() != 1 || backup.state.apps[0].id != environment {
            return Err(Error::Validation(
                "backup must contain exactly its own environment".into(),
            ));
        }
        let mut connection = self.connection()?;
        let mut current = persistence::load_directory(&connection, environment)?;
        let other_apps = persistence::load_other_apps(&connection, environment)?;
        validate_restored_backup(&mut backup, &other_apps)?;
        let config = backup.state.config;
        for (key, value) in [
            ("base_url", config.base_url),
            ("bearer_token", config.bearer_token),
            (
                "auto_open_sync_trace",
                bool_string(config.auto_open_sync_trace),
            ),
            ("scim_disabled", bool_string(config.scim_disabled)),
            (
                "scim_enterprise_used",
                bool_string(config.scim_enterprise_used),
            ),
            ("signing_keys", serde_json::to_string(&config.signing_keys)?),
        ] {
            current.config.insert(key.into(), value);
        }
        let directory = Directory {
            environment: backup.state.apps.remove(0),
            users: backup.state.users,
            groups: backup.state.groups,
            config: current.config,
            user_operations: backup.user_operations,
            group_operations: backup.group_operations,
            user_sync: backup.user_sync.remove(environment).unwrap_or_default(),
            group_sync: backup.group_sync.remove(environment).unwrap_or_default(),
        };
        let safety = persistence::safety_copy(&connection, self.path(), "pre-restore")?;
        let transaction = connection.transaction()?;
        transaction.execute(
            "DELETE FROM operation_logs WHERE environment_id = ?1",
            [environment],
        )?;
        persistence::save_directory(&transaction, &directory)?;
        transaction.commit()?;
        self.changed();
        Ok(safety)
    }
}

/// Validates an HTTP(S) base URL without credentials, query strings, or fragments.
pub fn validate_http_base_url(label: &str, raw_url: &str, required: bool) -> Result<(), Error> {
    let raw = raw_url.trim();
    if raw.is_empty() {
        if required {
            return Err(Error::Validation(format!("{label} is required")));
        }
        return Ok(());
    }
    let parsed = url::Url::parse(raw)
        .map_err(|_| Error::Validation(format!("{label} must be an absolute URL")))?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err(Error::Validation(format!("{label} must use HTTP or HTTPS")));
    }
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err(Error::Validation(format!(
            "{label} must be an absolute URL"
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(Error::Validation(format!(
            "{label} must not contain credentials"
        )));
    }
    if parsed.query().is_some() || raw.contains('?') {
        return Err(Error::Validation(format!(
            "{label} must not contain a query string"
        )));
    }
    if parsed.fragment().is_some() || raw.contains('#') {
        return Err(Error::Validation(format!(
            "{label} must not contain a fragment"
        )));
    }
    Ok(())
}

fn validate_endpoint_strict(label: &str, raw_url: &str) -> Result<(), Error> {
    let parsed = url::Url::parse(raw_url).map_err(|_| {
        Error::Validation(format!(
            "{label} must be an absolute HTTP(S) URL without a fragment"
        ))
    })?;
    if (parsed.scheme() != "http" && parsed.scheme() != "https")
        || parsed.host_str().is_none_or(str::is_empty)
        || parsed.fragment().is_some()
        || raw_url.contains('#')
    {
        return Err(Error::Validation(format!(
            "{label} must be an absolute HTTP(S) URL without a fragment"
        )));
    }
    Ok(())
}

/// Ensures sync maps in a single-environment backup belong only to that environment's app.
pub fn validate_environment_sync_scope(backup: &StateBackup) -> Result<(), Error> {
    let allowed_app_id = if backup.state.apps.len() == 1 {
        backup.state.apps[0].id.as_str()
    } else {
        ""
    };
    for (app_id, entries) in &backup.user_sync {
        if entries.is_empty() {
            continue;
        }
        if allowed_app_id.is_empty() || app_id != allowed_app_id {
            return Err(Error::Validation(format!(
                "user sync state for app {app_id:?} does not belong to environment {:?}",
                backup.state.environment.id
            )));
        }
    }
    for (app_id, entries) in &backup.group_sync {
        if entries.is_empty() {
            continue;
        }
        if allowed_app_id.is_empty() || app_id != allowed_app_id {
            return Err(Error::Validation(format!(
                "group sync state for app {app_id:?} does not belong to environment {:?}",
                backup.state.environment.id
            )));
        }
    }
    Ok(())
}

/// Validates an imported backup before it is saved to SQLite and strips orphan operation logs.
pub fn validate_restored_backup(
    backup: &mut StateBackup,
    other_apps: &[Environment],
) -> Result<(), Error> {
    if backup.version != 1 {
        return Err(Error::Validation(format!(
            "unsupported backup version {}",
            backup.version
        )));
    }
    validate_environment_sync_scope(backup)?;

    let mut all_apps: Vec<&Environment> = other_apps.iter().collect();
    let mut seen_app_ids = HashSet::with_capacity(backup.state.apps.len());
    for app in &backup.state.apps {
        if app.id.trim().is_empty() {
            return Err(Error::Validation("app ID is required".into()));
        }
        if !seen_app_ids.insert(app.id.as_str()) {
            return Err(Error::Validation(format!("duplicate app ID {:?}", app.id)));
        }
        let slug = app.slug.trim();
        if slug.is_empty() || crate::slugify(slug) != slug {
            return Err(Error::Validation(format!(
                "app slug {:?} must be a canonical URL slug",
                app.slug
            )));
        }
        if app.name.trim().is_empty() {
            return Err(Error::Validation("app name is required".into()));
        }
        if !["none", "oidc", "saml", "both", "scim"].contains(&app.settings.protocol.as_str()) {
            return Err(Error::Validation(
                "protocol must be none, oidc, saml, both, or scim".into(),
            ));
        }
        if !["", "list", "identifier"].contains(&app.settings.chooser_mode.trim()) {
            return Err(Error::Validation(
                "chooser mode must be list or identifier".into(),
            ));
        }
        if !["", "generic", "entra", "okta", "google"].contains(&app.settings.persona.trim()) {
            return Err(Error::Validation(
                "persona must be generic, entra, okta, or google".into(),
            ));
        }
        for existing in &all_apps {
            if existing.id != app.id && crate::casefold::equal(&existing.slug, &app.slug) {
                return Err(Error::Validation(format!(
                    "app slug {:?} is already in use",
                    app.slug
                )));
            }
            if !app.settings.oidc_client_id.is_empty()
                && existing.id != app.id
                && existing.settings.oidc_client_id == app.settings.oidc_client_id
            {
                return Err(Error::Validation(format!(
                    "OIDC client ID {:?} is already in use",
                    app.settings.oidc_client_id
                )));
            }
        }
        app.settings.validate()?;
        if app.settings.supports_oidc() {
            for raw_uri in &app.settings.oidc_redirect_uris {
                validate_endpoint_strict("OIDC redirect URI", raw_uri)?;
            }
            if !app.settings.oidc_backchannel_logout_uri.is_empty() {
                validate_endpoint_strict(
                    "Back-channel logout URI",
                    &app.settings.oidc_backchannel_logout_uri,
                )?;
            }
        }
        if app.settings.supports_saml() {
            if !app.settings.saml_acs_url.is_empty() {
                validate_endpoint_strict("SAML ACS URL", &app.settings.saml_acs_url)?;
            }
            if !app.settings.saml_slo_url.is_empty() {
                validate_endpoint_strict("SAML Single Logout URL", &app.settings.saml_slo_url)?;
            }
        }
        validate_http_base_url("SCIM base URL", &app.settings.scim_base_url, false)?;
        all_apps.push(app);
    }

    let temp_directory = Directory {
        users: backup.state.users.clone(),
        ..Default::default()
    };
    let mut live_user_ids = HashSet::new();
    let mut seen_user_ids = HashSet::with_capacity(backup.state.users.len());
    for user in &backup.state.users {
        if user.id.trim().is_empty() {
            return Err(Error::Validation("user ID is required".into()));
        }
        if !seen_user_ids.insert(user.id.clone()) {
            return Err(Error::Validation(format!(
                "duplicate user ID {:?}",
                user.id
            )));
        }
        if !user.deleted {
            live_user_ids.insert(&user.id);
            crate::directory::validate_user(&temp_directory, user)?;
        } else {
            crate::directory::validate_attributes(&user.fields.attributes)?;
        }
        if !user.fields.manager_id.is_empty() && user.fields.manager_id == user.id {
            return Err(Error::Validation(format!(
                "user {:?} cannot manage themselves",
                user.id
            )));
        }
    }

    let mut seen_group_ids = HashSet::with_capacity(backup.state.groups.len());
    for group in &backup.state.groups {
        if group.id.trim().is_empty() {
            return Err(Error::Validation("group ID is required".into()));
        }
        if !seen_group_ids.insert(group.id.clone()) {
            return Err(Error::Validation(format!(
                "duplicate group ID {:?}",
                group.id
            )));
        }
        if !group.deleted {
            crate::directory::validate_group(&group.fields.display_name)?;
            for member in &group.fields.member_ids {
                if !live_user_ids.contains(member) {
                    return Err(Error::Validation(format!(
                        "group {:?} references unknown or deleted user {member:?}",
                        group.id
                    )));
                }
            }
        }
    }

    validate_stored_signing_pair(
        "signing key",
        &backup.state.config.signing_private_key_pem,
        &backup.state.config.signing_certificate_pem,
        true,
    )?;
    for entry in &backup.state.config.signing_keys {
        let key: crate::signing::StoredSigningKey = serde_json::from_value(entry.clone())
            .map_err(|err| Error::Validation(format!("signing key entry is invalid: {err}")))?;
        if key.kid.trim().is_empty() {
            return Err(Error::Validation("signing key ID is required".into()));
        }
        validate_stored_signing_pair(
            &format!("signing key {}", key.kid),
            &key.private_key_pem,
            &key.certificate_pem,
            false,
        )?;
    }

    backup
        .user_operations
        .retain(|id, _| seen_user_ids.contains(id));
    backup
        .group_operations
        .retain(|id, _| seen_group_ids.contains(id));
    Ok(())
}

fn validate_stored_signing_pair(
    label: &str,
    key_pem: &str,
    cert_pem: &str,
    allow_empty: bool,
) -> Result<(), Error> {
    let key_pem = key_pem.trim();
    let cert_pem = cert_pem.trim();
    if key_pem.is_empty() && cert_pem.is_empty() {
        if allow_empty {
            return Ok(());
        }
        return Err(Error::Validation(format!(
            "{label} private key and certificate are required"
        )));
    }
    if key_pem.is_empty() || cert_pem.is_empty() {
        return Err(Error::Validation(format!(
            "{label} must include both private key and certificate"
        )));
    }
    let (key_rest, _) = parse_x509_pem(key_pem.as_bytes())
        .map_err(|_| Error::Validation(format!("{label} private key PEM is invalid")))?;
    if key_rest.iter().any(|byte| !byte.is_ascii_whitespace()) {
        return Err(Error::Validation(format!(
            "{label} private key PEM is invalid"
        )));
    }
    let priv_key = RsaPrivateKey::from_pkcs1_pem(key_pem)
        .or_else(|_| RsaPrivateKey::from_pkcs8_pem(key_pem))
        .map_err(|err| Error::Validation(format!("{label} private key is invalid: {err}")))?;

    let (cert_rest, cert_block) = parse_x509_pem(cert_pem.as_bytes())
        .map_err(|_| Error::Validation(format!("{label} certificate PEM is invalid")))?;
    if cert_block.label != "CERTIFICATE" || cert_rest.iter().any(|byte| !byte.is_ascii_whitespace())
    {
        return Err(Error::Validation(format!(
            "{label} certificate PEM is invalid"
        )));
    }
    let (der_rest, cert) = parse_x509_certificate(&cert_block.contents)
        .map_err(|err| Error::Validation(format!("{label} certificate is invalid: {err}")))?;
    if !der_rest.is_empty() {
        return Err(Error::Validation(format!("{label} certificate is invalid")));
    }
    if cert
        .public_key()
        .parsed()
        .ok()
        .is_none_or(|key| !matches!(key, PublicKey::RSA(_)))
    {
        return Err(Error::Validation(format!(
            "{label} certificate public key must be RSA"
        )));
    }
    let cert_pub = RsaPublicKey::from_public_key_der(cert.public_key().raw)
        .map_err(|err| Error::Validation(format!("{label} certificate is invalid: {err}")))?;
    if RsaPublicKey::from(&priv_key) != cert_pub {
        return Err(Error::Validation(format!(
            "{label} certificate does not match private key"
        )));
    }
    Ok(())
}

fn bool_string(value: bool) -> String {
    if value { "1" } else { "0" }.into()
}

fn backup_config(values: ConfigValues) -> Result<BackupConfig, Error> {
    let mut object = serde_json::Map::new();
    for (key, value) in values {
        let value = match key.as_str() {
            "base_url"
            | "bearer_token"
            | "idp_base_url"
            | "tunnel_instance_id"
            | "signing_private_key_pem"
            | "signing_certificate_pem" => serde_json::Value::String(value),
            "auto_open_sync_trace"
            | "scim_disabled"
            | "trust_forwarded_headers"
            | "filter_supported"
            | "patch_supported"
            | "scim_enterprise_used" => serde_json::Value::Bool(value == "1"),
            "signing_keys" if !value.is_empty() => serde_json::from_str(&value)?,
            _ => continue,
        };
        object.insert(key, value);
    }
    Ok(serde_json::from_value(serde_json::Value::Object(object))?)
}
