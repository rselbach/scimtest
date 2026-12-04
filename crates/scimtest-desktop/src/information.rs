use rune::{Cx, El, Key, KeyEvent, ScrollSpec, Tx, col, el, row};
use rune_kit::{Button, Markdown, ScrollBar};
use std::path::{Path, PathBuf};

use crate::{
    Shell,
    theme::{SEMIBOLD, Ui},
    workspace::view::rule,
};

/// The window that shows About, release notes and update messages.
#[derive(Default)]
pub struct Information {
    title: String,
    body: String,
}

fn resolve_bundled_notes(exe: Option<&Path>, system_notes: Option<&Path>) -> Option<String> {
    let macos_notes = exe
        .and_then(Path::parent)
        .and_then(Path::parent)
        .map(|dir| dir.join("Resources/ReleaseNotes.md"));
    let linux_notes = exe
        .and_then(Path::parent)
        .map(|dir| dir.join("../share/scimtest-desktop/ReleaseNotes.md"));
    for path in [macos_notes.as_deref(), linux_notes.as_deref(), system_notes]
        .into_iter()
        .flatten()
    {
        if let Ok(text) = std::fs::read_to_string(path)
            && !text.trim().is_empty()
        {
            return Some(text);
        }
    }
    None
}

fn bundled_notes() -> Option<String> {
    #[cfg(target_os = "macos")]
    let system_notes = None;
    #[cfg(not(target_os = "macos"))]
    let system_notes = Some(Path::new("/usr/share/scimtest-desktop/ReleaseNotes.md"));
    resolve_bundled_notes(std::env::current_exe().ok().as_deref(), system_notes)
}

pub fn about() -> (String, String) {
    (
        "About scimtest".into(),
        format!(
            "# scimtest {}\n\nA local identity test environment for OIDC, SAML, and SCIM.\n\n[Documentation](https://github.com/rselbach/scimtest#readme) · [Source and license](https://github.com/rselbach/scimtest)\n\nCopyright Rafael Selbach. Licensed under Apache 2.0.",
            scimtest_core::runtime::version()
        ),
    )
}

pub fn release_notes() -> (String, String) {
    let notes = bundled_notes().unwrap_or_else(|| {
        "# Rust desktop preview\n\nNative tools for OIDC, SAML, SCIM, directory management, traffic inspection, fault injection, and lifecycle scenarios.\n\n[Published release notes](https://github.com/rselbach/scimtest/releases)".into()
    });
    (
        format!(
            "What's New in scimtest {}",
            scimtest_core::runtime::version()
        ),
        notes,
    )
}

/// Shows `title` and its Markdown `message` in the information window.
pub fn show_message(shell: Option<&Shell>, title: String, message: String) {
    let Some(shell) = shell else {
        eprintln!("{title}: {message}");
        return;
    };
    shell
        .information
        .update(move |s: &mut Information, tx: &mut Tx| {
            tx.set_title(title.clone());
            s.title = title;
            s.body = message;
        });
    shell.information_window.open();
}

/// Whether this version's release notes still need showing after an update.
pub fn release_notes_due(state_file: &Path) -> Option<PathBuf> {
    bundled_notes()?;
    let version = scimtest_core::runtime::version();
    let marker = state_file.with_extension("release-notes-version");
    match std::fs::read_to_string(&marker) {
        Ok(presented) if presented.trim() == version => return None,
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            eprintln!("Read release notes version: {error}");
        }
        _ => {}
    }
    Some(marker)
}

pub fn remember_version(path: PathBuf, version: &str) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = options.open(path)?;
    file.write_all(version.as_bytes())?;
    file.sync_all()
}

pub fn on_key(_: &mut Information, event: &KeyEvent, tx: &mut Tx) -> bool {
    if event.key != Key::Escape {
        return false;
    }
    tx.close_window();
    true
}

pub fn view(s: &Information, cx: &mut Cx<Information>) -> El {
    let ui = Ui::new(cx.system_dark());
    let p = ui.p;
    let body = col()
        .key("information")
        .w_full()
        .h_full()
        .fill(p.card)
        .child(
            rune::text(s.title.clone())
                .key("information-title")
                .role("heading")
                .level(1)
                .font(ui.font(17.0, SEMIBOLD))
                .color(p.text)
                .px(24.0)
                .pt(20.0)
                .wrap(),
        )
        .child(
            col()
                .key("information-body")
                .label(s.title.clone())
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .child(
                    el().w_full().padding(24.0).child(
                        Markdown::new(s.body.clone())
                            .selectable(true)
                            .on_link_tx(|_: &mut Information, url: &str, tx: &mut Tx| {
                                if let Err(error) = tx.open_url(url) {
                                    eprintln!("Open {url}: {error}");
                                }
                            })
                            .build(&ui.k),
                    ),
                )
                .scroll_bar(&ui.k),
        )
        .child(rule(p))
        .child(
            row().w_full().padding(16.0).justify_end().child(
                Button::new("Done")
                    .on_press_tx(|_: &mut Information, tx: &mut Tx| tx.close_window())
                    .build(&ui.k)
                    .key("done")
                    .default_button(),
            ),
        );
    rune_kit::root(body, Vec::new())
}

#[cfg(test)]
mod tests {
    use super::resolve_bundled_notes;
    use std::path::Path;

    #[test]
    fn resolves_macos_bundle_release_notes() {
        let dir = tempfile::tempdir().unwrap();
        let exe_dir = dir.path().join("Contents/MacOS");
        let resources_dir = dir.path().join("Contents/Resources");
        std::fs::create_dir_all(&exe_dir).unwrap();
        std::fs::create_dir_all(&resources_dir).unwrap();
        std::fs::write(resources_dir.join("ReleaseNotes.md"), "# macOS notes\n").unwrap();
        let exe = exe_dir.join("scimtest");

        assert_eq!(
            resolve_bundled_notes(Some(&exe), None).as_deref(),
            Some("# macOS notes\n")
        );
    }

    #[test]
    fn resolves_linux_relative_release_notes() {
        let dir = tempfile::tempdir().unwrap();
        let bin_dir = dir.path().join("bin");
        let share_dir = dir.path().join("share/scimtest-desktop");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&share_dir).unwrap();
        std::fs::write(share_dir.join("ReleaseNotes.md"), "# Linux notes\n").unwrap();
        let exe = bin_dir.join("scimtest-desktop");
        let missing_system = dir.path().join("missing/ReleaseNotes.md");

        assert_eq!(
            resolve_bundled_notes(Some(&exe), Some(&missing_system)).as_deref(),
            Some("# Linux notes\n")
        );
    }

    #[test]
    fn falls_back_to_system_release_notes_when_relative_missing() {
        let dir = tempfile::tempdir().unwrap();
        let bin_dir = dir.path().join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let exe = bin_dir.join("scimtest-desktop");
        let system_notes = dir.path().join("system-ReleaseNotes.md");
        std::fs::write(&system_notes, "# System notes\n").unwrap();

        assert_eq!(
            resolve_bundled_notes(Some(&exe), Some(&system_notes)).as_deref(),
            Some("# System notes\n")
        );
    }

    #[test]
    fn ignores_blank_release_notes() {
        let dir = tempfile::tempdir().unwrap();
        let bin_dir = dir.path().join("bin");
        let share_dir = dir.path().join("share/scimtest-desktop");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&share_dir).unwrap();
        std::fs::write(share_dir.join("ReleaseNotes.md"), "   \n\t\n").unwrap();
        let exe = bin_dir.join("scimtest-desktop");
        let system_notes = dir.path().join("system-ReleaseNotes.md");
        std::fs::write(&system_notes, "\n").unwrap();

        assert_eq!(resolve_bundled_notes(Some(&exe), Some(&system_notes)), None);
        assert_eq!(
            resolve_bundled_notes(None, Some(Path::new("/nonexistent/ReleaseNotes.md"))),
            None
        );
    }
}
