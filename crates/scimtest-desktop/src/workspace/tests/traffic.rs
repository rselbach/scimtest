use std::net::SocketAddr;

use scimtest_core::configuration::SettingsPatch;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{scim::serve, *};

/// The Traffic page of an OIDC environment whose protocol endpoints are served locally.
struct Traffic {
    fixture: Fixture,
    address: SocketAddr,
    slug: String,
}

impl Traffic {
    fn new() -> Self {
        let mut fixture = Fixture::new();
        let id = fixture.state().selected.clone().expect("an environment");
        let environment = fixture
            .store
            .update_environment(
                &id,
                EnvironmentPatch {
                    settings: SettingsPatch {
                        oidc_enabled: Some(true),
                        oidc_client_id: Some("greendale".into()),
                        ..Default::default()
                    },
                    ..Default::default()
                },
            )
            .expect("enable OIDC");
        let (store, identity) = (fixture.store.clone(), fixture.state().identity.clone());
        let address = serve(&fixture, |address| {
            scimtest_core::api::router_with_identity(
                store,
                "greendale-instance".into(),
                address.to_string(),
                identity,
            )
        });
        fixture.click("rail-debug");
        fixture.click("nav-Traffic");
        fixture.wait("the traffic", |state| !state.traffic.refreshing);
        Self {
            fixture,
            address,
            slug: environment.slug,
        }
    }

    fn send(&self, request: String) -> String {
        let address = self.address;
        self.fixture.state().executor.block_on(async move {
            let mut stream = tokio::net::TcpStream::connect(address)
                .await
                .expect("connect to the protocol endpoints");
            stream
                .write_all(request.as_bytes())
                .await
                .expect("send the request");
            let mut response = String::new();
            stream
                .read_to_string(&mut response)
                .await
                .expect("read the response");
            response
        })
    }

    /// Fetches the environment's OIDC discovery document, as a relying party would.
    fn discover(&self) {
        let address = self.address;
        let response = self.send(format!(
            "GET /oidc/{}/.well-known/openid-configuration HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n",
            self.slug
        ));
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    }

    /// Sends an invalid token request to produce an OIDC 400 error exchange.
    fn token_error(&self) {
        let address = self.address;
        let response = self.send(format!(
            "POST /oidc/{}/token HTTP/1.1\r\nHost: {address}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            self.slug
        ));
        assert!(response.starts_with("HTTP/1.1 400"), "{response}");
    }
}

fn menu_item(fixture: &Fixture, label: &str) -> String {
    fixture
        .rt
        .elements()
        .into_iter()
        .find(|element| {
            element.label.as_deref() == Some(label) && element.role.starts_with("menuitem")
        })
        .and_then(|element| element.key)
        .unwrap_or_else(|| panic!("no menu item {label}"))
}

#[test]
fn recording_lists_oidc_exchanges_and_clearing_empties_the_list() {
    let mut traffic = Traffic::new();
    assert!(traffic.fixture.has("traffic-empty"));
    assert!(!traffic.fixture.state().traffic.snapshot.record);
    traffic.discover();
    traffic.fixture.land();
    assert!(
        traffic.fixture.state().traffic.snapshot.entries.is_empty(),
        "nothing is kept until recording starts"
    );
    traffic.fixture.click("record");
    assert_eq!(traffic.fixture.state().message, "Traffic settings updated");
    traffic
        .fixture
        .wait("recording", |state| state.traffic.snapshot.record);
    traffic.discover();
    traffic.fixture.wait("the exchange", |state| {
        state.traffic.snapshot.entries.len() == 1
    });
    assert!(traffic.fixture.has("traffic-entry-0"));
    let transcript = traffic.fixture.text("transcript").expect("a transcript");
    assert!(
        transcript.contains(&format!(
            "GET /oidc/{}/.well-known/openid-configuration",
            traffic.slug
        )),
        "{transcript}"
    );
    traffic.fixture.click("clear-traffic");
    assert_eq!(traffic.fixture.state().message, "Traffic cleared");
    traffic.fixture.wait("the clear", |state| {
        !state.traffic.refreshing && state.traffic.snapshot.entries.is_empty()
    });
    assert!(traffic.fixture.has("traffic-empty"));
}

#[test]
fn user_toggled_open_exchanges_stay_open_as_new_ones_arrive() {
    let mut traffic = Traffic::new();
    traffic.fixture.click("record");
    traffic
        .fixture
        .wait("recording", |state| state.traffic.snapshot.record);
    traffic.discover();
    traffic.discover();
    traffic.fixture.wait("two exchanges", |state| {
        !state.traffic.refreshing && state.traffic.snapshot.entries.len() == 2
    });
    let initial_entries = traffic.fixture.state().traffic.snapshot.parsed_entries();
    assert!(
        traffic
            .fixture
            .state()
            .traffic
            .open_keys
            .contains(&initial_entries[0].key),
        "newest entry starts expanded"
    );
    assert!(
        !traffic
            .fixture
            .state()
            .traffic
            .open_keys
            .contains(&initial_entries[1].key)
    );
    traffic.fixture.click("traffic-entry-0/summary");
    traffic.fixture.click("traffic-entry-1/summary");
    assert!(
        traffic
            .fixture
            .state()
            .traffic
            .open_keys
            .contains(&initial_entries[1].key)
    );
    let kept_raw = initial_entries[1].raw.clone();

    traffic.discover();
    traffic.fixture.wait("a third exchange", |state| {
        !state.traffic.refreshing && state.traffic.snapshot.entries.len() == 3
    });
    let updated_entries = traffic.fixture.state().traffic.snapshot.parsed_entries();
    assert_eq!(updated_entries[2].raw, kept_raw);
    assert!(
        traffic
            .fixture
            .state()
            .traffic
            .open_keys
            .contains(&updated_entries[2].key),
        "newest first pushes entry down while keeping it expanded"
    );
    assert!(
        !traffic
            .fixture
            .state()
            .traffic
            .open_keys
            .contains(&updated_entries[0].key)
    );
}

#[test]
fn raw_secrets_need_recording_first_and_show_warning_when_enabled() {
    let mut traffic = Traffic::new();
    traffic.fixture.click("secrets");
    assert!(!traffic.fixture.state().traffic.snapshot.record_secrets);
    assert!(!traffic.fixture.has("traffic-secrets-warning"));
    traffic.fixture.click("record");
    traffic
        .fixture
        .wait("recording", |state| state.traffic.snapshot.record);
    traffic.fixture.click("secrets");
    traffic.fixture.wait("secret recording", |state| {
        state.traffic.snapshot.record_secrets
    });
    assert!(traffic.fixture.has("traffic-secrets-warning"));
    traffic.fixture.click("record");
    traffic.fixture.wait("recording to stop", |state| {
        !state.traffic.refreshing && !state.traffic.snapshot.record
    });
    assert!(
        !traffic.fixture.state().traffic.snapshot.record_secrets,
        "stopping recording also stops recording secrets"
    );
    assert!(!traffic.fixture.has("traffic-secrets-warning"));
}

#[test]
fn filtering_by_query_and_protocol_filters_entries() {
    let mut traffic = Traffic::new();
    traffic.fixture.click("record");
    traffic
        .fixture
        .wait("recording", |state| state.traffic.snapshot.record);
    traffic.discover();
    traffic.token_error();
    traffic.fixture.wait("two exchanges", |state| {
        !state.traffic.refreshing && state.traffic.snapshot.entries.len() == 2
    });

    traffic.fixture.click("traffic-filter-kind");
    let errors_item = menu_item(&traffic.fixture, "Errors (4xx/5xx)");
    traffic.fixture.click(&errors_item);
    assert!(traffic.fixture.has("traffic-entry-0"));
    assert!(!traffic.fixture.has("traffic-entry-1"));

    traffic.fixture.click("traffic-filter-kind");
    let saml_item = menu_item(&traffic.fixture, "SAML");
    traffic.fixture.click(&saml_item);
    assert!(traffic.fixture.has("traffic-filter-empty"));

    traffic.fixture.click("traffic-filter-kind");
    let all_item = menu_item(&traffic.fixture, "All protocols");
    traffic.fixture.click(&all_item);
    traffic.fixture.click("traffic-filter-query");
    traffic.fixture.type_text("openid-configuration");
    assert!(traffic.fixture.has("traffic-entry-0"));
    assert!(!traffic.fixture.has("traffic-entry-1"));
}

#[test]
fn pause_auto_refresh_freezes_live_updates_until_resumed() {
    let mut traffic = Traffic::new();
    traffic.fixture.click("pause");
    assert!(
        !traffic.fixture.state().traffic.paused,
        "pause requires recording to be on"
    );
    traffic.fixture.click("record");
    traffic
        .fixture
        .wait("recording", |state| state.traffic.snapshot.record);
    traffic.discover();
    traffic.fixture.wait("first exchange", |state| {
        !state.traffic.refreshing && state.traffic.snapshot.entries.len() == 1
    });

    traffic.fixture.click("pause");
    assert!(traffic.fixture.state().traffic.paused);
    traffic.discover();
    traffic.fixture.land();
    assert_eq!(
        traffic.fixture.state().traffic.snapshot.entries.len(),
        1,
        "live updates are paused"
    );

    traffic.fixture.click("pause");
    assert!(!traffic.fixture.state().traffic.paused);
    traffic.fixture.wait("resumed refresh", |state| {
        !state.traffic.refreshing && state.traffic.snapshot.entries.len() == 2
    });
}
