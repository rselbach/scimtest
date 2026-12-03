use scimtest_core::update::{Snapshot, Status};

use super::Fixture;

fn sample_snapshot(status: Status) -> Snapshot {
    Snapshot {
        status,
        current_version: "4.0.1".into(),
        version: "4.1.0".into(),
        notes_url: "https://github.com/rselbach/scimtest/releases/tag/v4.1.0".into(),
        highlights: vec!["Greendale update notes".into()],
        download_url: if matches!(status, Status::Available | Status::Failed) {
            "https://github.com/rselbach/scimtest/releases/download/v4.1.0/scimtest-4.1.0.deb"
                .into()
        } else {
            String::new()
        },
        failure: if status == Status::Failed {
            "Signature check failed".into()
        } else {
            String::new()
        },
    }
}

fn element_path(fixture: &Fixture, key: &str) -> Option<String> {
    fixture
        .rt
        .elements()
        .into_iter()
        .find(|element| element.key.as_deref() == Some(key) && !element.exiting)
        .map(|element| element.path)
}

#[test]
fn idle_hides_sidebar_update_card() {
    let fixture = Fixture::new();
    assert!(!fixture.has("sidebar-update-card"));
    assert!(!fixture.has("desktop-update"));
}

#[test]
fn ready_update_renders_sidebar_card_and_toggles_popover() {
    let mut fixture = Fixture::new();
    fixture.rt.update(|state, _| {
        state
            .updates
            .set_preview_snapshot(sample_snapshot(Status::Ready));
    });
    fixture.settle();

    assert!(fixture.has("sidebar-update-card"));
    assert!(fixture.has("sidebar-update-restart"));
    let trigger_path = element_path(&fixture, "desktop-update").expect("sidebar update trigger");
    assert!(
        trigger_path.contains("sidebar") && !trigger_path.contains("toolbar"),
        "expected desktop-update in sidebar, got {trigger_path}"
    );

    fixture.click("desktop-update");
    assert!(fixture.state().update_popover_open);
    assert!(fixture.has("update-popover-body"));
    assert!(fixture.has("update-restart"));
    assert!(fixture.has("update-later"));

    fixture.click("update-later");
    assert!(!fixture.state().update_popover_open);
    assert!(!fixture.has("update-popover-body"));

    fixture.click("desktop-update");
    assert!(fixture.state().update_popover_open);
    fixture.rt.pointer_down(900.0, 200.0);
    fixture.rt.pointer_up(900.0, 200.0);
    fixture.settle();
    assert!(!fixture.state().update_popover_open);
}

#[test]
fn available_and_failed_updates_render_matching_sidebar_actions() {
    let mut fixture = Fixture::new();

    fixture.rt.update(|state, _| {
        state
            .updates
            .set_preview_snapshot(sample_snapshot(Status::Available));
    });
    fixture.settle();
    assert!(fixture.has("sidebar-update-card"));
    assert!(fixture.has("sidebar-update-download"));
    assert!(!fixture.has("sidebar-update-restart"));

    fixture.rt.update(|state, _| {
        state
            .updates
            .set_preview_snapshot(sample_snapshot(Status::Failed));
    });
    fixture.settle();
    assert!(fixture.has("sidebar-update-retry"));
    assert!(!fixture.has("sidebar-update-download"));
    fixture.click("desktop-update");
    let popover_texts: Vec<String> = fixture
        .rt
        .elements()
        .into_iter()
        .filter(|element| !element.exiting && element.path.contains("update-popover-body"))
        .filter_map(|element| element.text)
        .collect();
    assert!(
        popover_texts
            .iter()
            .any(|text| text.contains("Signature check failed")),
        "expected failure message in popover, got {popover_texts:?}"
    );

    fixture.rt.update(|state, _| {
        state.update_popover_open = false;
        state
            .updates
            .set_preview_snapshot(sample_snapshot(Status::Restarting));
    });
    fixture.settle();
    assert!(fixture.has("sidebar-update-card"));
    assert!(!fixture.has("sidebar-update-restart"));
    assert!(!fixture.has("sidebar-update-download"));
    assert!(!fixture.has("sidebar-update-retry"));
}

#[test]
fn account_screen_shows_topbar_update_pill_fallback() {
    let mut fixture = Fixture::new();
    fixture.rt.update(|state, _| {
        state.account_open = true;
        state
            .updates
            .set_preview_snapshot(sample_snapshot(Status::Ready));
    });
    fixture.settle();

    assert!(!fixture.has("sidebar-update-card"));
    let trigger_path = element_path(&fixture, "desktop-update").expect("topbar update pill");
    assert!(
        trigger_path.contains("desktop-auth-topbar"),
        "expected desktop-update in desktop-auth-topbar, got {trigger_path}"
    );

    fixture.click("desktop-update");
    assert!(fixture.state().update_popover_open);
    assert!(fixture.has("update-popover-body"));
}
