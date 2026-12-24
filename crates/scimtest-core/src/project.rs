//! Git-committable sanitized `.scimtest.json` project bundles.
//!
//! Security invariant: plaintext secrets (OIDC client secrets, SCIM bearer tokens,
//! SSF push tokens, signing private keys) are NEVER written to a sanitized bundle.
//! They are replaced with `${ENV_VAR}` or `ephemeral:auto` placeholders.

use std::collections::HashMap;

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::{
    Error, Store,
    configuration::SettingsPatch,
    model::{Environment, EnvironmentInput, EnvironmentPatch, GroupInput, UserInput},
    scim::server::{ScimServerConfig, ScimServerPreset},
    slugify,
};

pub const PROJECT_SCHEMA_VERSION: u32 = 1;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SanitizedProject {
    pub schema_version: u32,
    pub exported_at: String,
    pub name: String,
    pub slug: String,
    pub persona: String,
    pub oidc_enabled: bool,
    pub oidc_client_id: String,
    pub oidc_client_secret_ref: String,
    pub oidc_public_client: bool,
    pub oidc_redirect_uris: Vec<String>,
    pub include_groups_claim: bool,
    pub saml_enabled: bool,
    pub saml_entity_id: String,
    pub saml_acs_url: String,
    pub saml_slo_url: String,
    pub scim_enabled: bool,
    pub scim_base_url: String,
    pub scim_bearer_token_ref: String,
    pub mock_scim_enabled: bool,
    pub mock_scim_preset: String,
    pub mock_scim_bearer_token_ref: String,
    pub users: Vec<SanitizedUser>,
    pub groups: Vec<SanitizedGroup>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SanitizedUser {
    pub given_name: String,
    pub family_name: String,
    pub email: String,
    pub username: String,
    pub active: bool,
    pub department: String,
    pub organization: String,
    pub employee_number: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SanitizedGroup {
    pub display_name: String,
    pub member_emails: Vec<String>,
}

impl Store {
    /// Exports an environment into a Git-safe `.scimtest.json` bundle with zero plaintext secrets.
    pub fn export_sanitized_project(&self, env_id: &str) -> Result<SanitizedProject, Error> {
        let dir = self.directory(env_id)?;
        let env = &dir.environment;
        let s = &env.settings;
        let mock_cfg = self
            .scim_server_config(env_id)
            .unwrap_or_else(|_| ScimServerConfig::default_for(env_id));

        let mut email_by_id = HashMap::new();
        let mut users = Vec::new();
        for u in dir.users.iter().filter(|u| !u.deleted) {
            email_by_id.insert(u.id.clone(), u.fields.email.clone());
            users.push(SanitizedUser {
                given_name: u.fields.given_name.clone(),
                family_name: u.fields.family_name.clone(),
                email: u.fields.email.clone(),
                username: u.fields.username.clone(),
                active: u.fields.active,
                department: u.fields.department.clone(),
                organization: u.fields.organization.clone(),
                employee_number: u.fields.employee_number.clone(),
            });
        }

        let groups = dir
            .groups
            .iter()
            .filter(|g| !g.deleted)
            .map(|g| SanitizedGroup {
                display_name: g.fields.display_name.clone(),
                member_emails: g
                    .fields
                    .member_ids
                    .iter()
                    .filter_map(|id| email_by_id.get(id).cloned())
                    .collect(),
            })
            .collect();

        Ok(SanitizedProject {
            schema_version: PROJECT_SCHEMA_VERSION,
            exported_at: Utc::now().to_rfc3339(),
            name: env.name.clone(),
            slug: env.slug.clone(),
            persona: s.persona.clone(),
            oidc_enabled: s.supports_oidc(),
            oidc_client_id: s.oidc_client_id.clone(),
            oidc_client_secret_ref: if s.oidc_client_secret.is_empty() {
                String::new()
            } else {
                "${SCIMTEST_OIDC_CLIENT_SECRET}".into()
            },
            oidc_public_client: s.oidc_public_client,
            oidc_redirect_uris: s.oidc_redirect_uris.clone(),
            include_groups_claim: s.include_groups_claim,
            saml_enabled: s.supports_saml(),
            saml_entity_id: s.saml_entity_id.clone(),
            saml_acs_url: s.saml_acs_url.clone(),
            saml_slo_url: s.saml_slo_url.clone(),
            scim_enabled: s.scim_enabled,
            scim_base_url: s.scim_base_url.clone(),
            scim_bearer_token_ref: if s.scim_bearer_token.is_empty() {
                String::new()
            } else {
                "${SCIMTEST_SCIM_BEARER_TOKEN}".into()
            },
            mock_scim_enabled: mock_cfg.enabled,
            mock_scim_preset: mock_cfg.preset.as_str().to_owned(),
            mock_scim_bearer_token_ref: if mock_cfg.bearer_token.is_empty() {
                String::new()
            } else {
                "ephemeral:auto".into()
            },
            users,
            groups,
        })
    }

    /// Imports a `.scimtest.json` bundle into a new environment, resolving `${ENV_VAR}` or `ephemeral:auto`.
    pub fn import_sanitized_project(
        &self,
        project: &SanitizedProject,
    ) -> Result<Environment, Error> {
        if project.schema_version != PROJECT_SCHEMA_VERSION {
            return Err(Error::Validation(format!(
                "Unsupported .scimtest project schema_version {}",
                project.schema_version
            )));
        }
        let base_slug = slugify(if project.slug.trim().is_empty() {
            &project.name
        } else {
            &project.slug
        });
        let mut slug = if base_slug.is_empty() {
            "imported".to_owned()
        } else {
            base_slug
        };
        if self.directory_by_slug(&slug).is_ok() {
            let suffix = &uuid::Uuid::new_v4().simple().to_string()[..6];
            slug = format!("{slug}-{suffix}");
        }

        let created = self.create_environment(EnvironmentInput {
            name: if project.name.trim().is_empty() {
                "Imported Workspace".into()
            } else {
                project.name.clone()
            },
            slug: slug.clone(),
            ..Default::default()
        })?;

        let mut client_id = project.oidc_client_id.clone();
        if !client_id.is_empty() {
            let taken: bool = {
                let conn = self.connection()?;
                conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM apps WHERE oidc_client_id = ?1)",
                    [&client_id],
                    |row| row.get(0),
                )?
            };
            if taken {
                let suffix = &uuid::Uuid::new_v4().simple().to_string()[..6];
                client_id = format!("{client_id}-{suffix}");
            }
        }

        let updated = self.update_environment(
            &created.id,
            EnvironmentPatch {
                settings: SettingsPatch {
                    persona: Some(project.persona.clone()),
                    oidc_enabled: Some(project.oidc_enabled),
                    oidc_client_id: Some(client_id),
                    oidc_client_secret: Some(resolve_secret_ref(&project.oidc_client_secret_ref)),
                    oidc_public_client: Some(project.oidc_public_client),
                    oidc_redirect_uris: Some(project.oidc_redirect_uris.clone()),
                    include_groups_claim: Some(project.include_groups_claim),
                    saml_enabled: Some(project.saml_enabled),
                    saml_entity_id: Some(project.saml_entity_id.clone()),
                    saml_acs_url: Some(project.saml_acs_url.clone()),
                    saml_slo_url: Some(project.saml_slo_url.clone()),
                    scim_enabled: Some(project.scim_enabled),
                    scim_base_url: Some(project.scim_base_url.clone()),
                    scim_bearer_token: Some(resolve_secret_ref(&project.scim_bearer_token_ref)),
                    ..Default::default()
                },
                ..Default::default()
            },
        )?;

        if project.mock_scim_enabled {
            let mut mcfg = ScimServerConfig::default_for(&created.id);
            mcfg.enabled = true;
            mcfg.preset = ScimServerPreset::parse(&project.mock_scim_preset);
            mcfg.bearer_token = resolve_secret_ref(&project.mock_scim_bearer_token_ref);
            self.save_scim_server_config(&mcfg)?;
        }

        let mut id_by_email = HashMap::new();
        for u in &project.users {
            if let Ok(saved_u) = self.create_user(
                &created.id,
                UserInput {
                    given_name: u.given_name.clone(),
                    family_name: u.family_name.clone(),
                    email: u.email.clone(),
                    username: u.username.clone(),
                    active: u.active,
                    department: u.department.clone(),
                    organization: u.organization.clone(),
                    employee_number: u.employee_number.clone(),
                    ..Default::default()
                },
            ) {
                id_by_email.insert(saved_u.fields.email.to_ascii_lowercase(), saved_u.id);
            }
        }
        for g in &project.groups {
            let member_ids: Vec<String> = g
                .member_emails
                .iter()
                .filter_map(|e| id_by_email.get(&e.to_ascii_lowercase()).cloned())
                .collect();
            let _ = self.create_group(
                &created.id,
                GroupInput {
                    display_name: g.display_name.clone(),
                    member_ids,
                },
            );
        }

        Ok(updated)
    }
}

fn resolve_secret_ref(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let reference = trimmed.strip_prefix("${").and_then(|s| s.strip_suffix('}'));
    if let Some(var) = reference
        && var.starts_with("SCIMTEST_")
        && var
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        && let Ok(value) = std::env::var(var)
    {
        return value;
    }
    if reference.is_some() || trimmed == "ephemeral:auto" {
        return format!(
            "ephemeral_{}",
            &uuid::Uuid::new_v4().simple().to_string()[..12]
        );
    }
    trimmed.to_owned()
}
