use scimtest_core::{Store, model::UserPatch};

#[test]
fn initial_rust_preview_migrates_with_a_readable_safety_copy() {
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("state.db");
    let database = rusqlite::Connection::open(&path).unwrap();
    database.execute_batch("CREATE TABLE environments (id TEXT PRIMARY KEY, name TEXT NOT NULL, slug TEXT NOT NULL UNIQUE);
        CREATE TABLE users (id TEXT PRIMARY KEY, environment_id TEXT NOT NULL, data TEXT NOT NULL);
        CREATE TABLE groups (id TEXT PRIMARY KEY, environment_id TEXT NOT NULL, data TEXT NOT NULL);
        INSERT INTO environments VALUES ('app_greendale', 'Greendale', 'greendale');
        INSERT INTO users VALUES ('user_troy', 'app_greendale', '{\"id\":\"user_troy\",\"given_name\":\"Troy\",\"email\":\"troy@greendale.edu\",\"active\":false}');
        INSERT INTO groups VALUES ('group_study', 'app_greendale', '{\"id\":\"group_study\",\"display_name\":\"Study Group\",\"member_ids\":[\"user_troy\"]}');
        PRAGMA application_id = 1396920915; PRAGMA user_version = 1;").unwrap();
    drop(database);
    let store = Store::open(&path).unwrap();
    let directory = store.directory("app_greendale").unwrap();
    assert!(!directory.users[0].fields.active);
    assert_eq!(directory.groups[0].fields.member_ids, ["user_troy"]);
    store
        .update_user(
            "app_greendale",
            "user_troy",
            UserPatch {
                department: Some("Film Studies".into()),
                ..Default::default()
            },
        )
        .unwrap();
    let copies = std::fs::read_dir(temporary.path().join("backups"))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(copies.len(), 1);
    let copy = rusqlite::Connection::open(copies[0].path()).unwrap();
    assert_eq!(
        copy.query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert_eq!(
        copy.query_row("SELECT data FROM users", [], |row| row.get::<_, String>(0))
            .unwrap(),
        r#"{"id":"user_troy","given_name":"Troy","email":"troy@greendale.edu","active":false}"#
    );
    drop(store);
    assert_eq!(
        Store::open(&path)
            .unwrap()
            .directory("app_greendale")
            .unwrap()
            .users[0]
            .fields
            .department,
        "Film Studies"
    );
}

#[test]
fn schema_v8_database_migrates_automatically_to_v9_with_safety_copy_and_zero_data_loss() {
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("state.db");
    let database = rusqlite::Connection::open(&path).unwrap();
    // Create an authentic v8 database (all 10 tables, user_version = 8, no lab_keys table).
    database
        .execute_batch(
            "CREATE TABLE environments (id TEXT PRIMARY KEY, name TEXT NOT NULL, slug TEXT NOT NULL UNIQUE);
             CREATE TABLE environment_config (environment_id TEXT NOT NULL, key TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY (environment_id, key));
             CREATE TABLE config (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE users (id TEXT NOT NULL, environment_id TEXT NOT NULL DEFAULT 'env_default', given_name TEXT NOT NULL, family_name TEXT NOT NULL, email TEXT NOT NULL, username TEXT NOT NULL, active INTEGER NOT NULL, remote_id TEXT NOT NULL DEFAULT '', dirty INTEGER NOT NULL, deleted INTEGER NOT NULL, last_error TEXT NOT NULL DEFAULT '', employee_number TEXT NOT NULL DEFAULT '', cost_center TEXT NOT NULL DEFAULT '', organization TEXT NOT NULL DEFAULT '', division TEXT NOT NULL DEFAULT '', department TEXT NOT NULL DEFAULT '', manager_id TEXT NOT NULL DEFAULT '', attributes TEXT NOT NULL DEFAULT '', PRIMARY KEY (environment_id, id));
             CREATE TABLE groups (id TEXT NOT NULL, environment_id TEXT NOT NULL DEFAULT 'env_default', display_name TEXT NOT NULL, remote_id TEXT NOT NULL DEFAULT '', dirty INTEGER NOT NULL, deleted INTEGER NOT NULL, last_error TEXT NOT NULL DEFAULT '', PRIMARY KEY (environment_id, id));
             CREATE TABLE apps (id TEXT PRIMARY KEY, environment_id TEXT NOT NULL DEFAULT 'env_default', name TEXT NOT NULL, slug TEXT NOT NULL, protocol TEXT NOT NULL, oidc_client_id TEXT NOT NULL DEFAULT '', oidc_client_secret TEXT NOT NULL DEFAULT '', oidc_public_client INTEGER NOT NULL DEFAULT 0, oidc_redirect_uris TEXT NOT NULL DEFAULT '', saml_entity_id TEXT NOT NULL DEFAULT '', saml_acs_url TEXT NOT NULL DEFAULT '', saml_audience TEXT NOT NULL DEFAULT '', saml_name_id_field TEXT NOT NULL DEFAULT 'email', saml_name_id_format TEXT NOT NULL DEFAULT '', saml_email_attribute_name TEXT NOT NULL DEFAULT '', saml_verify_requests INTEGER NOT NULL DEFAULT 0, saml_request_certificate_pem TEXT NOT NULL DEFAULT '', saml_encryption_certificate_pem TEXT NOT NULL DEFAULT '', saml_encryption_algorithm TEXT NOT NULL DEFAULT 'aes256-gcm', saml_signing_mode TEXT NOT NULL DEFAULT 'assertion', include_groups_claim INTEGER NOT NULL DEFAULT 0, allow_any_oidc_redirect INTEGER NOT NULL DEFAULT 1, scim_enabled INTEGER NOT NULL DEFAULT 0, scim_base_url TEXT NOT NULL DEFAULT '', scim_bearer_token TEXT NOT NULL DEFAULT '', scim_auto_open_trace INTEGER NOT NULL DEFAULT 0, scim_capabilities_known INTEGER NOT NULL DEFAULT 0, scim_patch_supported INTEGER NOT NULL DEFAULT 0, scim_filter_supported INTEGER NOT NULL DEFAULT 0, oidc_claim_mappings TEXT NOT NULL DEFAULT '', saml_attribute_mappings TEXT NOT NULL DEFAULT '', chooser_mode TEXT NOT NULL DEFAULT 'list', oidc_jwt_access_tokens INTEGER NOT NULL DEFAULT 0, oidc_access_token_audience TEXT NOT NULL DEFAULT '', oidc_backchannel_logout_uri TEXT NOT NULL DEFAULT '', oidc_backchannel_logout_session_required INTEGER NOT NULL DEFAULT 0, persona TEXT NOT NULL DEFAULT 'generic', groups_overage_threshold INTEGER NOT NULL DEFAULT 0, saml_slo_url TEXT NOT NULL DEFAULT '');
             CREATE TABLE app_user_sync (app_id TEXT NOT NULL, user_id TEXT NOT NULL, remote_id TEXT NOT NULL DEFAULT '', dirty INTEGER NOT NULL DEFAULT 1, deleted INTEGER NOT NULL DEFAULT 0, last_error TEXT NOT NULL DEFAULT '', PRIMARY KEY (app_id, user_id));
             CREATE TABLE app_group_sync (app_id TEXT NOT NULL, group_id TEXT NOT NULL, remote_id TEXT NOT NULL DEFAULT '', dirty INTEGER NOT NULL DEFAULT 1, deleted INTEGER NOT NULL DEFAULT 0, last_error TEXT NOT NULL DEFAULT '', PRIMARY KEY (app_id, group_id));
             CREATE TABLE group_members (group_id TEXT NOT NULL, environment_id TEXT NOT NULL DEFAULT 'env_default', user_id TEXT NOT NULL, position INTEGER NOT NULL, PRIMARY KEY (environment_id, group_id, user_id));
             CREATE TABLE operation_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, environment_id TEXT NOT NULL DEFAULT 'env_default', app_id TEXT NOT NULL DEFAULT '', resource_type TEXT NOT NULL, resource_id TEXT NOT NULL, label TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'sync', summary TEXT NOT NULL DEFAULT '', operation TEXT NOT NULL, method TEXT NOT NULL, path TEXT NOT NULL, request_body TEXT NOT NULL, status TEXT NOT NULL, response_retry_after TEXT NOT NULL DEFAULT '', response_body TEXT NOT NULL, error_text TEXT NOT NULL, created_at TEXT NOT NULL);
             INSERT INTO config VALUES ('app_scim_migrated', '1'), ('directory_per_environment_migrated', '1');
             INSERT INTO environments VALUES ('app_greendale', 'Greendale', 'greendale');
             INSERT INTO apps (id, environment_id, name, slug, protocol, oidc_client_id, oidc_client_secret, scim_enabled, scim_base_url, scim_bearer_token) VALUES ('app_greendale', 'app_greendale', 'Greendale', 'greendale', 'oidc', 'greendale-web', 'secret-123', 1, 'http://127.0.0.1:9999/scim/v2', 'scim-tok');
             INSERT INTO users (id, environment_id, given_name, family_name, email, username, active, dirty, deleted, department) VALUES ('user_troy', 'app_greendale', 'Troy', 'Barnes', 'troy@greendale.edu', 'troy', 1, 0, 0, 'Air Conditioning');
             INSERT INTO groups (id, environment_id, display_name, dirty, deleted) VALUES ('group_study', 'app_greendale', 'Study Group', 0, 0);
             INSERT INTO group_members (group_id, environment_id, user_id, position) VALUES ('group_study', 'app_greendale', 'user_troy', 0);
             INSERT INTO app_user_sync (app_id, user_id, remote_id, dirty, deleted) VALUES ('app_greendale', 'user_troy', 'rem-troy', 0, 0);
             PRAGMA application_id = 0;
             PRAGMA user_version = 8;",
        )
        .unwrap();
    drop(database);

    let store = Store::open(&path).unwrap();
    let directory = store.directory("app_greendale").unwrap();
    assert_eq!(directory.environment.name, "Greendale");
    assert_eq!(
        directory.environment.settings.oidc_client_id,
        "greendale-web"
    );
    assert_eq!(directory.projected_users().len(), 1);
    assert_eq!(directory.projected_users()[0].remote_id, "rem-troy");
    assert_eq!(
        directory.projected_users()[0].fields.department,
        "Air Conditioning"
    );
    assert_eq!(
        directory.projected_groups()[0].fields.member_ids,
        ["user_troy"]
    );
    drop(store);

    // Verify schema upgraded to v10 and new tables exist, while pre-migrate backup preserved v8.
    let upgraded = rusqlite::Connection::open(&path).unwrap();
    let version: i64 = upgraded
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap();
    assert_eq!(version, 11);
    for table in [
        "lab_keys",
        "scim_server_configs",
        "external_idps",
        "dcr_clients",
        "ssf_configs",
    ] {
        let exists: bool = upgraded
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
                [table],
                |row| row.get(0),
            )
            .unwrap();
        assert!(exists, "expected table {table} after migration");
    }

    let backups: Vec<_> = std::fs::read_dir(temporary.path().join("backups"))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(backups.len(), 1);
    let backup_db = rusqlite::Connection::open(backups[0].path()).unwrap();
    assert_eq!(
        backup_db
            .query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0))
            .unwrap(),
        8
    );
}

#[test]
fn schema_v9_database_migrates_automatically_to_v10_preserving_lab_keys() {
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("state.db");
    let database = rusqlite::Connection::open(&path).unwrap();
    database
        .execute_batch(
            "CREATE TABLE environments (id TEXT PRIMARY KEY, name TEXT NOT NULL, slug TEXT NOT NULL UNIQUE);
             CREATE TABLE environment_config (environment_id TEXT NOT NULL, key TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY (environment_id, key));
             CREATE TABLE config (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE users (id TEXT NOT NULL, environment_id TEXT NOT NULL DEFAULT 'env_default', given_name TEXT NOT NULL, family_name TEXT NOT NULL, email TEXT NOT NULL, username TEXT NOT NULL, active INTEGER NOT NULL, remote_id TEXT NOT NULL DEFAULT '', dirty INTEGER NOT NULL, deleted INTEGER NOT NULL, last_error TEXT NOT NULL DEFAULT '', employee_number TEXT NOT NULL DEFAULT '', cost_center TEXT NOT NULL DEFAULT '', organization TEXT NOT NULL DEFAULT '', division TEXT NOT NULL DEFAULT '', department TEXT NOT NULL DEFAULT '', manager_id TEXT NOT NULL DEFAULT '', attributes TEXT NOT NULL DEFAULT '', PRIMARY KEY (environment_id, id));
             CREATE TABLE groups (id TEXT NOT NULL, environment_id TEXT NOT NULL DEFAULT 'env_default', display_name TEXT NOT NULL, remote_id TEXT NOT NULL DEFAULT '', dirty INTEGER NOT NULL, deleted INTEGER NOT NULL, last_error TEXT NOT NULL DEFAULT '', PRIMARY KEY (environment_id, id));
             CREATE TABLE apps (id TEXT PRIMARY KEY, environment_id TEXT NOT NULL DEFAULT 'env_default', name TEXT NOT NULL, slug TEXT NOT NULL, protocol TEXT NOT NULL, oidc_client_id TEXT NOT NULL DEFAULT '', oidc_client_secret TEXT NOT NULL DEFAULT '', oidc_public_client INTEGER NOT NULL DEFAULT 0, oidc_redirect_uris TEXT NOT NULL DEFAULT '', saml_entity_id TEXT NOT NULL DEFAULT '', saml_acs_url TEXT NOT NULL DEFAULT '', saml_audience TEXT NOT NULL DEFAULT '', saml_name_id_field TEXT NOT NULL DEFAULT 'email', saml_name_id_format TEXT NOT NULL DEFAULT '', saml_email_attribute_name TEXT NOT NULL DEFAULT '', saml_verify_requests INTEGER NOT NULL DEFAULT 0, saml_request_certificate_pem TEXT NOT NULL DEFAULT '', saml_encryption_certificate_pem TEXT NOT NULL DEFAULT '', saml_encryption_algorithm TEXT NOT NULL DEFAULT 'aes256-gcm', saml_signing_mode TEXT NOT NULL DEFAULT 'assertion', include_groups_claim INTEGER NOT NULL DEFAULT 0, allow_any_oidc_redirect INTEGER NOT NULL DEFAULT 1, scim_enabled INTEGER NOT NULL DEFAULT 0, scim_base_url TEXT NOT NULL DEFAULT '', scim_bearer_token TEXT NOT NULL DEFAULT '', scim_auto_open_trace INTEGER NOT NULL DEFAULT 0, scim_capabilities_known INTEGER NOT NULL DEFAULT 0, scim_patch_supported INTEGER NOT NULL DEFAULT 0, scim_filter_supported INTEGER NOT NULL DEFAULT 0, oidc_claim_mappings TEXT NOT NULL DEFAULT '', saml_attribute_mappings TEXT NOT NULL DEFAULT '', chooser_mode TEXT NOT NULL DEFAULT 'list', oidc_jwt_access_tokens INTEGER NOT NULL DEFAULT 0, oidc_access_token_audience TEXT NOT NULL DEFAULT '', oidc_backchannel_logout_uri TEXT NOT NULL DEFAULT '', oidc_backchannel_logout_session_required INTEGER NOT NULL DEFAULT 0, persona TEXT NOT NULL DEFAULT 'generic', groups_overage_threshold INTEGER NOT NULL DEFAULT 0, saml_slo_url TEXT NOT NULL DEFAULT '');
             CREATE TABLE app_user_sync (app_id TEXT NOT NULL, user_id TEXT NOT NULL, remote_id TEXT NOT NULL DEFAULT '', dirty INTEGER NOT NULL DEFAULT 1, deleted INTEGER NOT NULL DEFAULT 0, last_error TEXT NOT NULL DEFAULT '', PRIMARY KEY (app_id, user_id));
             CREATE TABLE app_group_sync (app_id TEXT NOT NULL, group_id TEXT NOT NULL, remote_id TEXT NOT NULL DEFAULT '', dirty INTEGER NOT NULL DEFAULT 1, deleted INTEGER NOT NULL DEFAULT 0, last_error TEXT NOT NULL DEFAULT '', PRIMARY KEY (app_id, group_id));
             CREATE TABLE group_members (group_id TEXT NOT NULL, environment_id TEXT NOT NULL DEFAULT 'env_default', user_id TEXT NOT NULL, position INTEGER NOT NULL, PRIMARY KEY (environment_id, group_id, user_id));
             CREATE TABLE operation_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, environment_id TEXT NOT NULL DEFAULT 'env_default', app_id TEXT NOT NULL DEFAULT '', resource_type TEXT NOT NULL, resource_id TEXT NOT NULL, label TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'sync', summary TEXT NOT NULL DEFAULT '', operation TEXT NOT NULL, method TEXT NOT NULL, path TEXT NOT NULL, request_body TEXT NOT NULL, status TEXT NOT NULL, response_retry_after TEXT NOT NULL DEFAULT '', response_body TEXT NOT NULL, error_text TEXT NOT NULL, created_at TEXT NOT NULL);
             CREATE TABLE lab_keys (id TEXT PRIMARY KEY, label TEXT NOT NULL, kind TEXT NOT NULL, algorithm TEXT NOT NULL, preset TEXT NOT NULL DEFAULT 'standard', ca_parent_id TEXT NOT NULL DEFAULT '', certificate_pem TEXT NOT NULL, private_key_pem TEXT NOT NULL, created_at TEXT NOT NULL);
             INSERT INTO config VALUES ('app_scim_migrated', '1'), ('directory_per_environment_migrated', '1');
             INSERT INTO environments VALUES ('app_greendale', 'Greendale', 'greendale');
             INSERT INTO apps (id, environment_id, name, slug, protocol) VALUES ('app_greendale', 'app_greendale', 'Greendale', 'greendale', 'oidc');
             INSERT INTO lab_keys VALUES ('lk_1', 'Greendale Root CA', 'ca', 'rsa2048', 'standard', '', '-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----', '-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----', '2026-01-01T00:00:00Z');
             PRAGMA application_id = 0;
             PRAGMA user_version = 9;",
        )
        .unwrap();
    drop(database);

    let store = Store::open(&path).unwrap();
    let keys = store.lab_keys().unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].label, "Greendale Root CA");
    drop(store);

    let upgraded = rusqlite::Connection::open(&path).unwrap();
    assert_eq!(
        upgraded
            .query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0))
            .unwrap(),
        11
    );
    let backups: Vec<_> = std::fs::read_dir(temporary.path().join("backups"))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(backups.len(), 1);
}
