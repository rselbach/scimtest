use anyhow::{Context as _, Result, ensure};
use rune::{El, Tx, col, el, icon, row, text};
use rune_kit::{Button, ButtonVariant, Placement, Popover};
use scimtest_core::{
    Store,
    update::{self, Config, Snapshot, Status, Updater},
};
use std::path::Path;

use crate::{
    icons,
    theme::{SEMIBOLD, Ui},
    workspace::{Workspace, view::rule},
};

#[cfg_attr(target_os = "macos", allow(dead_code))]
fn valid_package_kind(raw: &str) -> Option<String> {
    let kind = raw.trim();
    matches!(kind, "deb" | "rpm" | "pkg.tar.zst").then(|| kind.to_owned())
}

#[cfg_attr(target_os = "macos", allow(dead_code))]
fn resolve_linux_package_kind(
    exe: Option<&Path>,
    system_marker: &Path,
    compiled: Option<&str>,
) -> Option<String> {
    let relative_marker = exe
        .and_then(Path::parent)
        .map(|dir| dir.join("../share/scimtest-desktop/package-kind"));
    for path in [relative_marker.as_deref(), Some(system_marker)]
        .into_iter()
        .flatten()
    {
        if let Ok(contents) = std::fs::read_to_string(path)
            && let Some(kind) = valid_package_kind(&contents)
        {
            return Some(kind);
        }
    }
    compiled.and_then(valid_package_kind)
}

#[cfg_attr(target_os = "macos", allow(dead_code))]
fn linux_package_kind() -> Option<String> {
    resolve_linux_package_kind(
        std::env::current_exe().ok().as_deref(),
        Path::new("/usr/share/scimtest-desktop/package-kind"),
        option_env!("SCIMTEST_PACKAGE_KIND"),
    )
}

pub fn new(state_file: &Path) -> Result<Updater> {
    #[cfg(target_os = "macos")]
    let (current, installer, platform) = {
        let (current, installer) = update::MacInstaller::running()?;
        (
            current,
            Some(std::sync::Arc::new(installer) as std::sync::Arc<dyn update::Installer>),
            update::Platform {
                os: "macos".into(),
                arch: "arm64".into(),
                kind: "dmg".into(),
            },
        )
    };
    #[cfg(not(target_os = "macos"))]
    let (current, installer, platform) = {
        let version = option_env!("SCIMTEST_VERSION").unwrap_or("0.0.0");
        let kind = linux_package_kind().context("this build has no Linux package kind")?;
        (
            update::Install {
                version: version.into(),
                build: 0,
                os_version: [0; 3],
            },
            None,
            update::Platform {
                os: std::env::consts::OS.into(),
                arch: if cfg!(target_arch = "aarch64") {
                    "arm64"
                } else {
                    "x86_64"
                }
                .into(),
                kind,
            },
        )
    };
    ensure!(
        update::parse_version(&current.version).is_some()
            && !matches!(current.version.as_str(), "0" | "0.0" | "0.0.0"),
        "development preview builds do not update"
    );
    Updater::new(Config {
        feed_url: update::FEED_URL.into(),
        public_key: update::PUBLIC_KEY.into(),
        current,
        platform,
        state_dir: state_file
            .parent()
            .context("Find state directory")?
            .join("updates"),
        installer,
        client: update::http_client()?,
    })
}

pub struct Controller {
    updater: Option<Updater>,
    snapshot: Snapshot,
    busy: bool,
    store: Store,
}

impl Controller {
    pub fn new(updater: Option<Updater>, store: Store) -> Self {
        Self {
            snapshot: updater.as_ref().map(Updater::snapshot).unwrap_or_default(),
            updater,
            busy: false,
            store,
        }
    }

    pub fn available(&self) -> bool {
        self.updater.is_some()
    }

    pub fn show_pill(&self) -> bool {
        matches!(
            self.snapshot.status,
            Status::Ready | Status::Available | Status::Failed | Status::Restarting
        )
    }

    pub fn menu_label(&self) -> String {
        if self.busy {
            return "Checking for Updates…".into();
        }
        match self.snapshot.status {
            Status::Ready => format!("Restart to Update to {}…", self.snapshot.version),
            Status::Restarting => "Restarting…".into(),
            _ => "Check for Updates…".into(),
        }
    }

    /// Topbar update pill + anchored release-notes popover (`update_control.html`).
    pub fn control(
        &self,
        open: bool,
        busy: bool,
        sync_running: bool,
        app_icon: Option<&rune::Image>,
        ui: &Ui,
        layer: &mut Vec<El>,
    ) -> El {
        let p = ui.p;
        let k = &ui.k;
        let snapshot = &self.snapshot;
        let (pill_label, pill_bg, pill_fg) = match snapshot.status {
            Status::Ready => ("Update ready", p.selected, p.accent),
            Status::Available => ("Update available", p.selected, p.accent),
            Status::Failed => ("Update failed", p.warn_soft, p.warn),
            Status::Restarting => ("Restarting…", p.selected, p.accent),
            Status::Idle => ("Check for updates", p.fill_subtle, p.muted),
        };
        let pill = row()
            .key("desktop-update")
            .role("button")
            .label(pill_label)
            .focusable(true)
            .expanded(open)
            .h(26.0)
            .pl(8.0)
            .pr(10.0)
            .gap(5.0)
            .center_y()
            .radius(13.0)
            .fill(pill_bg)
            .hover(p.fill_subtle)
            .cursor(rune::Cursor::Pointer)
            .child(icon(&icons::UPDATE_ARROW, 15.0).color(pill_fg))
            .child(
                text(pill_label)
                    .font(ui.font(12.0, SEMIBOLD))
                    .color(pill_fg)
                    .a11y_hidden(),
            )
            .on_press(|s: &mut Workspace| {
                s.update_popover_open = !s.update_popover_open;
                s.open_menu = None;
            });

        let title = match snapshot.status {
            Status::Ready => format!("scimtest {} is ready", snapshot.version),
            Status::Available => format!("scimtest {} is available", snapshot.version),
            Status::Restarting => format!("Restarting into scimtest {}…", snapshot.version),
            _ => format!("scimtest {} couldn't be installed", snapshot.version),
        };
        let mut logo = el()
            .key("update-popover-icon")
            .size(36.0, 36.0)
            .radius(8.0)
            .a11y_hidden();
        if let Some(image) = app_icon {
            logo = logo.pixels(image.pixels());
        }
        let mut body = col().key("update-popover-body").w(292.0).gap(12.0).child(
            row().w_full().gap(10.0).center_y().child(logo).child(
                col()
                    .grow(1.0)
                    .min_w(0.0)
                    .gap(2.0)
                    .child(
                        text(title)
                            .font(ui.font(13.5, SEMIBOLD))
                            .color(p.strong)
                            .wrap(),
                    )
                    .child(
                        text(format!("You have {}", snapshot.current_version))
                            .font(ui.font(12.0, 400.0))
                            .color(p.muted),
                    ),
            ),
        );

        if !snapshot.highlights.is_empty() || !snapshot.notes_url.is_empty() {
            let mut notes = col().w_full().gap(6.0);
            if !snapshot.highlights.is_empty() {
                notes = notes.child(
                    text("WHAT'S NEW")
                        .font(ui.font(11.0, SEMIBOLD))
                        .color(p.muted),
                );
                for item in &snapshot.highlights {
                    notes = notes.child(
                        row()
                            .w_full()
                            .gap(6.0)
                            .items_start()
                            .child(text("•").font(ui.font(12.5, 400.0)).color(p.muted))
                            .child(
                                text(item.clone())
                                    .font(ui.font(12.5, 400.0))
                                    .color(p.text)
                                    .grow(1.0)
                                    .min_w(0.0)
                                    .wrap(),
                            ),
                    );
                }
            }
            if !snapshot.notes_url.is_empty() {
                let notes_url = snapshot.notes_url.clone();
                notes = notes.child(
                    row().child(
                        Button::new("Full release notes")
                            .variant(ButtonVariant::Ghost)
                            .on_press_tx(move |s: &mut Workspace, tx: &mut Tx| {
                                s.update_popover_open = false;
                                if let Err(error) = tx.open_url(&notes_url) {
                                    eprintln!("Open release notes: {error}");
                                }
                            })
                            .build(k)
                            .key("update-release-notes"),
                    ),
                );
            }
            body = body.child(rule(p)).child(notes);
        }

        let callout = if snapshot.status == Status::Failed && !snapshot.failure.is_empty() {
            Some((snapshot.failure.clone(), true))
        } else if snapshot.status == Status::Ready && sync_running {
            Some((
                "Finish or cancel the active SCIM sync before restarting.".into(),
                true,
            ))
        } else {
            None
        };
        if let Some((message, warning)) = callout {
            body = body.child(
                el().w_full()
                    .px(10.0)
                    .py(8.0)
                    .radius(7.0)
                    .fill(if warning { p.warn_soft } else { p.soft })
                    .child(
                        text(message)
                            .font(ui.font(12.0, 400.0))
                            .color(if warning { p.warn } else { p.muted })
                            .w_full()
                            .wrap(),
                    ),
            );
        }

        let mut actions = row().w_full().justify_end().gap(6.0).child(
            Button::new("Later")
                .variant(ButtonVariant::Ghost)
                .on_press(|s: &mut Workspace| s.update_popover_open = false)
                .build(k)
                .key("update-later"),
        );
        match snapshot.status {
            Status::Ready => {
                actions = actions.child(
                    Button::new("Restart to Update")
                        .variant(ButtonVariant::Contrast)
                        .disabled(busy || self.busy || sync_running)
                        .on_press(|s: &mut Workspace| {
                            s.update_popover_open = false;
                            s.update_action();
                        })
                        .build(k)
                        .key("update-restart"),
                );
            }
            Status::Available => {
                if !snapshot.download_url.is_empty() {
                    let url = snapshot.download_url.clone();
                    actions = actions.child(
                        Button::new("Download")
                            .variant(ButtonVariant::Contrast)
                            .on_press_tx(move |s: &mut Workspace, tx: &mut Tx| {
                                s.update_popover_open = false;
                                if let Err(error) = tx.open_url(&url) {
                                    eprintln!("Open update download: {error}");
                                }
                            })
                            .build(k)
                            .key("update-download"),
                    );
                }
            }
            Status::Failed => {
                if !snapshot.download_url.is_empty() {
                    let url = snapshot.download_url.clone();
                    actions = actions.child(
                        Button::new("Download")
                            .variant(ButtonVariant::Outline)
                            .on_press_tx(move |s: &mut Workspace, tx: &mut Tx| {
                                s.update_popover_open = false;
                                if let Err(error) = tx.open_url(&url) {
                                    eprintln!("Open update download: {error}");
                                }
                            })
                            .build(k)
                            .key("update-download"),
                    );
                }
                actions = actions.child(
                    Button::new("Try Again")
                        .variant(ButtonVariant::Contrast)
                        .disabled(busy || self.busy)
                        .on_press(|s: &mut Workspace| {
                            s.update_popover_open = false;
                            s.update_action();
                        })
                        .build(k)
                        .key("update-retry"),
                );
            }
            Status::Restarting | Status::Idle => {}
        }
        body = body.child(actions);

        if snapshot.status == Status::Ready {
            body = body.child(
                row().w_full().justify_end().child(
                    text("Not now? It installs the next time you quit.")
                        .font(ui.font(11.5, 400.0))
                        .color(p.muted_2),
                ),
            );
        }

        Popover::new("update-popover")
            .trigger(pill)
            .open(open)
            .placement(Placement::BottomEnd)
            .padding(14.0)
            .gutter(8.0)
            .label("Software update")
            .on_close(|s: &mut Workspace| s.update_popover_open = false)
            .child(body)
            .build(k, layer)
    }
}

impl Workspace {
    /// Follows the updater's state so the toolbar and menu reflect it.
    pub(crate) fn watch_updates(&self) {
        let Some(updater) = &self.updates.updater else {
            return;
        };
        let mut changes = updater.subscribe();
        let lander = self.lander.clone();
        self.spawn_future(async move {
            while changes.changed().await.is_ok() {
                let snapshot = changes.borrow_and_update().clone();
                lander.send(move |view, _| {
                    view.updates.snapshot = snapshot;
                    view.refresh_menus();
                    true
                });
            }
        });
    }

    /// Checks for an update, or restarts into one that is ready.
    pub(crate) fn update_action(&mut self) {
        let controller = &mut self.updates;
        if controller.busy || controller.snapshot.status == Status::Restarting {
            return;
        }
        let Some(updater) = controller.updater.clone() else {
            return;
        };
        let restart = controller.snapshot.status == Status::Ready;
        if restart && let Err(error) = controller.store.check_idle() {
            crate::information::show_message(
                self.shell.as_ref(),
                "Wait before restarting".into(),
                error.to_string(),
            );
            return;
        }
        controller.busy = true;
        self.refresh_menus();
        self.task(
            async move {
                let result = if restart {
                    updater.apply(true).await
                } else {
                    updater.check().await
                };
                (result, updater.snapshot())
            },
            move |view, (result, snapshot), tx| {
                view.updates.busy = false;
                view.updates.snapshot = snapshot;
                if restart && result.is_ok() {
                    tx.quit();
                    return;
                }
                let snapshot = &view.updates.snapshot;
                let (title, message) = match result {
                    Err(error) => ("scimtest could not update".into(), format!("{error:#}")),
                    Ok(()) => match snapshot.status {
                        Status::Ready => (
                            format!("scimtest {} is ready", snapshot.version),
                            "Choose Restart to Update in the scimtest menu or toolbar to finish updating.".into(),
                        ),
                        Status::Available => (
                            format!("scimtest {} is available", snapshot.version),
                            format!(
                                "[Download the new version]({}) and install it with your usual installer.",
                                snapshot.download_url
                            ),
                        ),
                        _ => (
                            "You’re up to date".into(),
                            format!("scimtest {} is the newest version.", snapshot.current_version),
                        ),
                    },
                };
                crate::information::show_message(view.shell.as_ref(), title, message);
                view.refresh_menus();
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::resolve_linux_package_kind;
    use std::path::Path;

    #[test]
    fn resolves_relative_marker_next_to_binary() {
        let dir = tempfile::tempdir().unwrap();
        let bin_dir = dir.path().join("bin");
        let share_dir = dir.path().join("share/scimtest-desktop");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&share_dir).unwrap();
        std::fs::write(share_dir.join("package-kind"), "rpm\n").unwrap();
        let exe = bin_dir.join("scimtest-desktop");
        let missing_system = dir.path().join("missing/package-kind");

        let kind = resolve_linux_package_kind(Some(&exe), &missing_system, Some("deb"));
        assert_eq!(kind.as_deref(), Some("rpm"));
    }

    #[test]
    fn falls_back_to_system_marker_when_relative_is_absent() {
        let dir = tempfile::tempdir().unwrap();
        let bin_dir = dir.path().join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let exe = bin_dir.join("scimtest-desktop");
        let system_marker = dir.path().join("system-package-kind");
        std::fs::write(&system_marker, "  deb \n").unwrap();

        let kind = resolve_linux_package_kind(Some(&exe), &system_marker, Some("rpm"));
        assert_eq!(kind.as_deref(), Some("deb"));
    }

    #[test]
    fn falls_back_to_compiled_env_when_markers_missing() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("bin/scimtest-desktop");
        let system_marker = dir.path().join("missing/package-kind");

        let kind = resolve_linux_package_kind(Some(&exe), &system_marker, Some("pkg.tar.zst"));
        assert_eq!(kind.as_deref(), Some("pkg.tar.zst"));
    }

    #[test]
    fn ignores_invalid_and_whitespace_markers() {
        let dir = tempfile::tempdir().unwrap();
        let bin_dir = dir.path().join("bin");
        let share_dir = dir.path().join("share/scimtest-desktop");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&share_dir).unwrap();
        std::fs::write(share_dir.join("package-kind"), "   \n").unwrap();
        let exe = bin_dir.join("scimtest-desktop");
        let system_marker = dir.path().join("system-package-kind");
        std::fs::write(&system_marker, "appimage\n").unwrap();

        assert_eq!(
            resolve_linux_package_kind(Some(&exe), &system_marker, Some("tar.gz")),
            None
        );
        assert_eq!(
            resolve_linux_package_kind(None, Path::new("/nonexistent/package-kind"), None),
            None
        );
    }

    #[test]
    fn accepts_all_supported_linux_package_kinds() {
        let dir = tempfile::tempdir().unwrap();
        let system_marker = dir.path().join("package-kind");
        for expected in ["deb", "rpm", "pkg.tar.zst"] {
            std::fs::write(&system_marker, format!("{expected}\n")).unwrap();
            assert_eq!(
                resolve_linux_package_kind(None, &system_marker, None).as_deref(),
                Some(expected)
            );
        }
    }
}
