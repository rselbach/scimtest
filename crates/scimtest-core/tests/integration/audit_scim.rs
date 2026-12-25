use std::{collections::BTreeMap, sync::Arc};

use axum::{
    Router,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect},
};
use chrono::{TimeZone, Utc};
use scimtest_core::{
    Error, Store,
    backup::{
        BackupConfig, BackupState, EnvironmentDescriptor, StateBackup, validate_http_base_url,
        validate_restored_backup,
    },
    configuration::{EnvironmentSettings, SettingsPatch},
    model::*,
    scim::{
        Cancellation, Client, MAX_SCIM_TOTAL_TRACE_BYTES, MAX_SCIM_TRACE_ENTRIES, Service, Trace,
        append_traces, human_retry_after, scim_resource_path,
    },
};
use serde_json::json;

fn scim_settings(base_url: &str) -> EnvironmentSettings {
    EnvironmentSettings {
        protocol: "scim".into(),
        scim_enabled: true,
        scim_base_url: base_url.into(),
        scim_bearer_token: "greendale-secret".into(),
        ..Default::default()
    }
}

#[tokio::test]
async fn scim_client_refuses_redirects() {
    let redirected = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let target_flag = redirected.clone();
    let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_url = format!("http://{}", target_listener.local_addr().unwrap());
    let target_app = Router::new().fallback(move || {
        let target_flag = target_flag.clone();
        async move {
            target_flag.store(true, std::sync::atomic::Ordering::SeqCst);
            StatusCode::OK
        }
    });
    let target_task = tokio::spawn(async move {
        axum::serve(target_listener, target_app).await.unwrap();
    });

    let scim_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let scim_url = format!("http://{}", scim_listener.local_addr().unwrap());
    let redirect_to = format!("{target_url}/steal");
    let scim_app = Router::new().fallback(move || {
        let redirect_to = redirect_to.clone();
        async move { Redirect::temporary(&redirect_to).into_response() }
    });
    let scim_task = tokio::spawn(async move {
        axum::serve(scim_listener, scim_app).await.unwrap();
    });

    let mut client = Client::new(scim_settings(&scim_url), Cancellation::default()).unwrap();
    let error = client.list("/Users", "user", "import").await.unwrap_err();
    assert!(error.to_string().contains("307") || error.to_string().contains("returned"));
    assert!(
        !redirected.load(std::sync::atomic::Ordering::SeqCst),
        "SCIM client must not follow HTTP redirects"
    );

    scim_task.abort();
    target_task.abort();
}

#[test]
fn scim_rejects_dot_segment_and_traversal_remote_ids() {
    for remote_id in ["", ".", "..", "a/b", r"a\b", "troy\x00barnes", "troy\x7f"] {
        assert!(
            scim_resource_path("/Users", remote_id).is_err(),
            "expected remote_id {remote_id:?} to be rejected"
        );
    }
    assert_eq!(
        scim_resource_path("/Users", "troy barnes").unwrap(),
        "/Users/troy%20barnes"
    );
}

#[tokio::test]
async fn scim_list_resources_rejects_negative_counts_and_exceeding_limits() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new().fallback(|| async {
        let mut headers = HeaderMap::new();
        headers.insert("Content-Type", "application/scim+json".parse().unwrap());
        (
            headers,
            axum::Json(json!({
                "totalResults": -1,
                "startIndex": 1,
                "itemsPerPage": 1,
                "Resources": [{"id": "u-1", "userName": "troy"}]
            })),
        )
    });
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let temporary = tempfile::tempdir().unwrap();
    let store = Store::open(&temporary.path().join("state.db")).unwrap();
    let env = store
        .create_environment(EnvironmentInput {
            name: "Greendale".into(),
            settings: SettingsPatch {
                scim_enabled: Some(true),
                scim_base_url: Some(url),
                scim_bearer_token: Some("greendale-secret".into()),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
    let service = Service::new(store);
    let err = service.preview_import(env.id).await.unwrap_err();
    assert!(
        err.to_string().contains("negative counts"),
        "unexpected error: {err}"
    );
    task.abort();
}

#[tokio::test]
async fn scim_import_rejects_invalid_remote_ids() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new().fallback(|req: axum::extract::Request| async move {
        if req.uri().path() == "/Users" {
            axum::Json(json!({
                "totalResults": 1,
                "startIndex": 1,
                "Resources": [{"id": "../evil", "userName": "troy"}]
            }))
        } else {
            axum::Json(json!({"totalResults": 0, "startIndex": 1, "Resources": []}))
        }
    });
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let temporary = tempfile::tempdir().unwrap();
    let store = Store::open(&temporary.path().join("state.db")).unwrap();
    let env = store
        .create_environment(EnvironmentInput {
            name: "Greendale".into(),
            settings: SettingsPatch {
                scim_enabled: Some(true),
                scim_base_url: Some(url),
                scim_bearer_token: Some("greendale-secret".into()),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
    let service = Service::new(store);
    let err = service.preview_import(env.id).await.unwrap_err();
    assert!(
        err.to_string().contains("invalid id"),
        "unexpected error: {err}"
    );
    task.abort();
}

#[test]
fn restore_backup_rejects_cross_environment_sync_maps() {
    let temporary = tempfile::tempdir().unwrap();
    let store = Store::open(&temporary.path().join("state.db")).unwrap();
    let env = store
        .create_environment(EnvironmentInput {
            name: "Greendale A".into(),
            slug: "greendale-a".into(),
            ..Default::default()
        })
        .unwrap();
    let mut backup = store.backup(&env.id).unwrap();
    backup.user_sync.insert(
        "env-b".into(),
        BTreeMap::from([(
            "troy".into(),
            ResourceSyncState {
                remote_id: "forged".into(),
                dirty: true,
                ..Default::default()
            },
        )]),
    );
    let err = store.restore_backup(&env.id, backup).unwrap_err();
    assert!(
        err.to_string().contains("does not belong to environment"),
        "unexpected error: {err}"
    );
}

#[test]
fn validate_restored_backup_rejects_unsafe_values_and_drops_orphan_logs() {
    let bad_scheme = StateBackup {
        version: 1,
        state: BackupState {
            environment: EnvironmentDescriptor {
                id: "env-a".into(),
                name: "Greendale".into(),
                slug: "greendale".into(),
            },
            apps: vec![Environment {
                id: "env-a".into(),
                name: "Greendale".into(),
                slug: "greendale".into(),
                settings: EnvironmentSettings {
                    protocol: "oidc".into(),
                    oidc_redirect_uris: vec!["javascript:alert(1)".into()],
                    ..Default::default()
                },
            }],
            ..Default::default()
        },
        ..Default::default()
    };
    assert!(validate_restored_backup(&mut bad_scheme.clone(), &[]).is_err());

    let bad_slug = StateBackup {
        version: 1,
        state: BackupState {
            environment: EnvironmentDescriptor {
                id: "env-a".into(),
                name: "Greendale".into(),
                slug: "../admin".into(),
            },
            apps: vec![Environment {
                id: "env-a".into(),
                name: "Greendale".into(),
                slug: "../admin".into(),
                settings: EnvironmentSettings {
                    protocol: "oidc".into(),
                    ..Default::default()
                },
            }],
            ..Default::default()
        },
        ..Default::default()
    };
    assert!(validate_restored_backup(&mut bad_slug.clone(), &[]).is_err());

    let bad_pem = StateBackup {
        version: 1,
        state: BackupState {
            environment: EnvironmentDescriptor {
                id: "env-a".into(),
                name: "Greendale".into(),
                slug: "greendale".into(),
            },
            apps: vec![Environment {
                id: "env-a".into(),
                name: "Greendale".into(),
                slug: "greendale".into(),
                settings: EnvironmentSettings {
                    protocol: "oidc".into(),
                    ..Default::default()
                },
            }],
            config: BackupConfig {
                signing_keys: vec![json!({
                    "kid": "k1",
                    "private_key_pem": "not-a-key",
                    "certificate_pem": "not-a-cert",
                })],
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };
    assert!(validate_restored_backup(&mut bad_pem.clone(), &[]).is_err());

    let mut valid = StateBackup {
        version: 1,
        state: BackupState {
            environment: EnvironmentDescriptor {
                id: "env-a".into(),
                name: "Greendale".into(),
                slug: "greendale".into(),
            },
            apps: vec![Environment {
                id: "env-a".into(),
                name: "Greendale".into(),
                slug: "greendale".into(),
                settings: EnvironmentSettings {
                    protocol: "oidc".into(),
                    ..Default::default()
                },
            }],
            users: vec![User {
                id: "troy".into(),
                fields: UserInput {
                    given_name: "Troy".into(),
                    family_name: "Barnes".into(),
                    email: "troy@greendale.edu".into(),
                    username: "troy".into(),
                    active: true,
                    ..Default::default()
                },
                ..Default::default()
            }],
            ..Default::default()
        },
        user_operations: BTreeMap::from([
            (
                "troy".into(),
                vec![OperationLog {
                    kind: "local".into(),
                    summary: "Created".into(),
                    ..Default::default()
                }],
            ),
            (
                "orphan".into(),
                vec![OperationLog {
                    kind: "local".into(),
                    summary: "Stale".into(),
                    ..Default::default()
                }],
            ),
        ]),
        ..Default::default()
    };
    validate_restored_backup(&mut valid, &[]).unwrap();
    assert!(valid.user_operations.contains_key("troy"));
    assert!(!valid.user_operations.contains_key("orphan"));
}

#[test]
fn save_environment_state_allows_default_slug() {
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("state.db");
    {
        let connection = rusqlite::Connection::open(&path).unwrap();
        connection.execute_batch(
            "CREATE TABLE config (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE users (id TEXT PRIMARY KEY, given_name TEXT NOT NULL, family_name TEXT NOT NULL DEFAULT '', email TEXT NOT NULL, username TEXT NOT NULL DEFAULT '', active INTEGER NOT NULL, remote_id TEXT NOT NULL DEFAULT '', dirty INTEGER NOT NULL, deleted INTEGER NOT NULL, last_error TEXT NOT NULL DEFAULT '');
            CREATE TABLE groups (id TEXT PRIMARY KEY, display_name TEXT NOT NULL, remote_id TEXT NOT NULL DEFAULT '', dirty INTEGER NOT NULL, deleted INTEGER NOT NULL, last_error TEXT NOT NULL DEFAULT '');
            PRAGMA user_version = 1;",
        ).unwrap();
    }
    let store = Store::open(&path).unwrap();
    // Create a new environment with slug "default" after env_default has been seeded in `environments`.
    let created = store
        .create_environment(EnvironmentInput {
            name: "Default".into(),
            slug: "default".into(),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(created.slug, "default");
}

#[test]
fn deleting_user_marks_member_groups_dirty() {
    let temporary = tempfile::tempdir().unwrap();
    let store = Store::open(&temporary.path().join("state.db")).unwrap();
    let env = store
        .create_environment(EnvironmentInput {
            name: "Greendale".into(),
            settings: SettingsPatch {
                scim_enabled: Some(true),
                scim_base_url: Some("https://scim.greendale.edu/v2".into()),
                scim_bearer_token: Some("greendale-secret".into()),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
    let troy = store
        .create_user(
            &env.id,
            UserInput {
                given_name: "Troy".into(),
                email: "troy@greendale.edu".into(),
                username: "troy".into(),
                ..Default::default()
            },
        )
        .unwrap();
    let group = store
        .create_group(
            &env.id,
            GroupInput {
                display_name: "Study Group".into(),
                member_ids: vec![troy.id.clone()],
            },
        )
        .unwrap();

    // Clear dirty flags by importing/resetting? Simpler: check via restore_backup to clean initial sync state,
    // then delete Troy and verify group_sync becomes dirty.
    let mut backup = store.backup(&env.id).unwrap();
    backup.user_sync.get_mut(&env.id).unwrap().insert(
        troy.id.clone(),
        ResourceSyncState {
            remote_id: "r-troy".into(),
            dirty: false,
            deleted: false,
            last_error: String::new(),
        },
    );
    backup.group_sync.get_mut(&env.id).unwrap().insert(
        group.id.clone(),
        ResourceSyncState {
            remote_id: "r-study".into(),
            dirty: false,
            deleted: false,
            last_error: String::new(),
        },
    );
    store.restore_backup(&env.id, backup).unwrap();

    store.delete_user(&env.id, &troy.id).unwrap();
    let directory = store.directory(&env.id).unwrap();
    assert!(
        directory.group_sync[&group.id].dirty,
        "group containing deleted user must be marked dirty"
    );
}

#[test]
fn append_traces_skips_empty_resource_id() {
    let mut directory = Directory {
        environment: Environment {
            id: "app-1".into(),
            ..Default::default()
        },
        ..Default::default()
    };
    append_traces(
        &mut directory,
        &[
            Trace {
                resource_type: "user".into(),
                resource_id: "".into(),
                response_body: "huge-collection-listing".into(),
                ..Default::default()
            },
            Trace {
                resource_type: "user".into(),
                resource_id: "troy".into(),
                operation: "create".into(),
                ..Default::default()
            },
        ],
    );
    assert!(!directory.user_operations.contains_key(""));
    assert!(directory.user_operations.contains_key("troy"));
}

#[test]
fn retry_after_huge_values_do_not_overflow() {
    let now = Utc.with_ymd_and_hms(2026, 11, 26, 12, 0, 0).unwrap();
    let formatted = human_retry_after("10000000000", now);
    assert_ne!(formatted, "now");
    assert!(formatted.contains("days"), "got {formatted}");
    let max_formatted = human_retry_after(&i64::MAX.to_string(), now);
    assert_ne!(max_formatted, "in 1 second");
    assert!(max_formatted.contains("days"), "got {max_formatted}");
}

#[test]
fn validate_http_base_url_rejects_force_query_and_bare_fragment() {
    for raw in [
        "https://scim.greendale.edu/v2?",
        "https://scim.greendale.edu/v2#",
        "https://:8080/v2",
    ] {
        assert!(
            validate_http_base_url("SCIM base URL", raw, true).is_err(),
            "expected {raw:?} to be rejected"
        );
        assert!(
            Client::new(scim_settings(raw), Cancellation::default()).is_err(),
            "expected SCIM client to reject {raw:?}"
        );
    }
}

#[test]
fn validate_restored_backup_allows_deleted_or_purged_manager_and_rejects_self_manager() {
    let mut valid_with_missing_manager = StateBackup {
        version: 1,
        state: BackupState {
            users: vec![
                User {
                    id: "dean".into(),
                    fields: UserInput {
                        given_name: "Craig".into(),
                        family_name: "Pelton".into(),
                        email: "dean@greendale.edu".into(),
                        username: "dean".into(),
                        ..Default::default()
                    },
                    deleted: true,
                    ..Default::default()
                },
                User {
                    id: "troy".into(),
                    fields: UserInput {
                        given_name: "Troy".into(),
                        family_name: "Barnes".into(),
                        email: "troy@greendale.edu".into(),
                        username: "troy".into(),
                        manager_id: "dean".into(),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                User {
                    id: "abed".into(),
                    fields: UserInput {
                        given_name: "Abed".into(),
                        family_name: "Nadir".into(),
                        email: "abed@greendale.edu".into(),
                        username: "abed".into(),
                        manager_id: "purged-manager".into(),
                        ..Default::default()
                    },
                    ..Default::default()
                },
            ],
            ..Default::default()
        },
        ..Default::default()
    };
    validate_restored_backup(&mut valid_with_missing_manager, &[]).unwrap();

    let mut self_managed = StateBackup {
        version: 1,
        state: BackupState {
            users: vec![User {
                id: "jeff".into(),
                fields: UserInput {
                    given_name: "Jeff".into(),
                    family_name: "Winger".into(),
                    email: "jeff@greendale.edu".into(),
                    username: "jeff".into(),
                    manager_id: "jeff".into(),
                    ..Default::default()
                },
                ..Default::default()
            }],
            ..Default::default()
        },
        ..Default::default()
    };
    let err = validate_restored_backup(&mut self_managed, &[]).unwrap_err();
    assert!(
        err.to_string().contains("cannot manage themselves"),
        "unexpected error: {err}"
    );
}

#[test]
fn scim_client_append_trace_tracks_bytes_across_ring_eviction() {
    let mut client = Client::new(
        scim_settings("https://scim.greendale.edu/v2"),
        Cancellation::default(),
    )
    .unwrap();
    let small = "a".repeat(64);
    for _ in 0..MAX_SCIM_TRACE_ENTRIES {
        client.append_trace(Trace {
            response_body: small.clone(),
            ..Default::default()
        });
    }
    assert_eq!(client.traces.len(), MAX_SCIM_TRACE_ENTRIES);
    assert_eq!(client.trace_bytes(), MAX_SCIM_TRACE_ENTRIES * small.len());

    let large = "b".repeat(128 << 10);
    for _ in 0..200 {
        client.append_trace(Trace {
            response_body: large.clone(),
            ..Default::default()
        });
    }
    assert_eq!(client.traces.len(), MAX_SCIM_TRACE_ENTRIES);
    assert!(client.trace_bytes() <= MAX_SCIM_TOTAL_TRACE_BYTES);
    let actual: usize = client.traces.iter().map(|tr| tr.response_body.len()).sum();
    assert_eq!(actual, client.trace_bytes());
}

#[test]
fn write_backup_creates_atomic_private_file_and_survives_restore() {
    let temporary = tempfile::tempdir().unwrap();
    let store = Store::open(&temporary.path().join("state.db")).unwrap();
    let env = store
        .create_environment(EnvironmentInput {
            name: "Greendale".into(),
            ..Default::default()
        })
        .unwrap();
    store
        .create_user(
            &env.id,
            UserInput {
                given_name: "Troy".into(),
                family_name: "Barnes".into(),
                email: "troy@greendale.edu".into(),
                ..Default::default()
            },
        )
        .unwrap();
    let backup_path = temporary.path().join("greendale-backup.json");
    store.write_backup(&env.id, &backup_path).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&backup_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
    let parsed: StateBackup =
        serde_json::from_slice(&std::fs::read(&backup_path).unwrap()).unwrap();
    store.restore_backup(&env.id, parsed).unwrap();
    assert_eq!(store.directory(&env.id).unwrap().users.len(), 1);
    let _ = Error::Lock;
}

#[test]
fn validate_restored_backup_rejects_mismatched_signing_key_and_cert() {
    let temp_a = tempfile::tempdir().unwrap();
    let temp_b = tempfile::tempdir().unwrap();
    let store_a = Store::open(&temp_a.path().join("a.db")).unwrap();
    let store_b = Store::open(&temp_b.path().join("b.db")).unwrap();
    let key_a = store_a.shared_signing_key().unwrap();
    let key_b = store_b.shared_signing_key().unwrap();

    let mut mismatched = StateBackup {
        version: 1,
        state: BackupState {
            environment: EnvironmentDescriptor {
                id: "env-a".into(),
                name: "Greendale".into(),
                slug: "greendale".into(),
            },
            apps: vec![Environment {
                id: "env-a".into(),
                name: "Greendale".into(),
                slug: "greendale".into(),
                settings: EnvironmentSettings {
                    protocol: "oidc".into(),
                    ..Default::default()
                },
            }],
            config: BackupConfig {
                signing_private_key_pem: key_a.stored.private_key_pem,
                signing_certificate_pem: key_b.stored.certificate_pem,
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };
    let err = validate_restored_backup(&mut mismatched, &[]).unwrap_err();
    assert!(
        err.to_string().contains("does not match private key"),
        "unexpected error: {err}"
    );
}

#[tokio::test]
async fn scim_create_user_rejects_traversal_remote_id() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new().fallback(|req: axum::extract::Request| async move {
        match (req.method().as_str(), req.uri().path()) {
            ("GET", "/Users") => {
                axum::Json(json!({"totalResults": 0, "startIndex": 1, "Resources": []}))
                    .into_response()
            }
            ("POST", "/Users") => (
                StatusCode::CREATED,
                axum::Json(json!({"id": "../evil", "userName": "troy"})),
            )
                .into_response(),
            _ => StatusCode::NOT_FOUND.into_response(),
        }
    });
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let mut client = Client::new(scim_settings(&url), Cancellation::default()).unwrap();
    let troy = User {
        id: "user_troy".into(),
        fields: UserInput {
            given_name: "Troy".into(),
            family_name: "Barnes".into(),
            email: "troy@greendale.edu".into(),
            username: "troy".into(),
            ..Default::default()
        },
        ..Default::default()
    };
    let err = client
        .create_user(&troy, std::slice::from_ref(&troy), false)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("invalid id"),
        "unexpected error: {err}"
    );
    task.abort();
}

#[test]
fn restored_live_groups_require_existing_non_deleted_members() {
    let mut backup = StateBackup {
        version: 1,
        state: BackupState {
            groups: vec![Group {
                id: "study-group".into(),
                fields: GroupInput {
                    display_name: "Study Group".into(),
                    member_ids: vec!["troy".into()],
                },
                ..Default::default()
            }],
            ..Default::default()
        },
        ..Default::default()
    };
    assert!(matches!(
        validate_restored_backup(&mut backup, &[]),
        Err(Error::Validation(_))
    ));
    backup.state.users.push(User {
        id: "troy".into(),
        deleted: true,
        ..Default::default()
    });
    assert!(matches!(
        validate_restored_backup(&mut backup, &[]),
        Err(Error::Validation(_))
    ));
    backup.state.groups[0].deleted = true;
    validate_restored_backup(&mut backup, &[]).unwrap();
}
