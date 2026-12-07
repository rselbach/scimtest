use std::time::Duration;

use rune::{El, FileDialogOptions, FileDialogResult, ScrollSpec, TextEdit, Tx, col, el, row};
use rune_kit::{
    Button, ButtonVariant, CodeEditor, ControlSize, MarkdownStyle, ScrollBar,
    diff::{DiffMode, DiffState, DiffView, FileDiff},
};
use scimtest_core::scim::{PreviewChangeKind, PreviewDiff};
use serde_json::{Value, json};

use super::{
    Workspace, WorkspacePanel,
    scim::ScimConfirm,
    view::{badge_pill, copy_button, font_text, rule, workspace_panel},
};
use crate::theme::{MEDIUM, SEMIBOLD, Ui};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ProtocolDocKind {
    OidcDiscovery,
    OidcJwks,
    SamlMetadata,
}

pub(super) struct ProtocolDocument {
    pub title: String,
    pub subtitle: String,
    pub url: String,
    pub filename: String,
    pub language: &'static str,
    pub content: String,
    pub edit: TextEdit,
}

pub(super) struct ScimDiffState {
    pub diff: PreviewDiff,
    pub selected: Option<usize>,
    pub state: DiffState,
}

impl ScimDiffState {
    pub fn new(diff: PreviewDiff) -> Self {
        let file = FileDiff::from_texts(
            "scim-import.json",
            &diff.before_snapshot,
            &diff.after_snapshot,
        );
        let mut state = DiffState::new(vec![file]);
        state.set_mode(DiffMode::Split);
        Self {
            diff,
            selected: None,
            state,
        }
    }

    pub fn select(&mut self, index: Option<usize>) {
        self.selected = index;
        let mode = self.state.mode();
        let file = match index.and_then(|i| self.diff.items.get(i)) {
            Some(item) => FileDiff::from_texts(
                format!("{}/{}.json", item.resource_type, item.id),
                &item.before,
                &item.after,
            ),
            None => FileDiff::from_texts(
                "scim-import.json",
                &self.diff.before_snapshot,
                &self.diff.after_snapshot,
            ),
        };
        self.state = DiffState::new(vec![file]);
        self.state.set_mode(mode);
    }
}

/// Auto-clearing secret copy button (30-second clipboard TTL via `tx.copy_secret`).
pub(super) fn copy_secret_button(
    key: &'static str,
    label: &'static str,
    secret: String,
    ui: &Ui,
) -> El {
    Button::new(label)
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut Workspace, tx: &mut Tx| {
            let guard = tx.copy_secret(secret.clone(), Duration::from_secs(30));
            s.last_secret_copy = Some(guard);
            s.flash("Copied secret to clipboard (auto-clears in 30s)".into());
        })
        .build(&ui.k)
        .key(key)
}

/// Read-only syntax-highlighted code viewer powered by `rune_kit::CodeEditor`.
pub(super) fn highlighted_code_view(
    key: &'static str,
    edit: &TextEdit,
    language: &'static str,
    max_height: f32,
    ui: &Ui,
) -> El {
    CodeEditor::new(edit)
        .language(language)
        .read_only(true)
        .line_numbers(true)
        .scroll_bar(true)
        .max_height(max_height)
        .on_edit(|s: &mut Workspace| &mut s.scratch)
        .build(&ui.k)
        .key(key)
}

/// Synthesizes a native Mermaid `sequenceDiagram` from captured OIDC/SAML flow events.
pub(super) fn build_flow_mermaid(
    protocol_label: &str,
    env_name: &str,
    flows: &[Value],
) -> Option<String> {
    if flows.is_empty() {
        return None;
    }
    let safe_env: String = env_name
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == ' ' || c == '-' {
                c
            } else {
                ' '
            }
        })
        .collect();
    let mut lines = vec![
        "sequenceDiagram".to_owned(),
        "  autonumber".to_owned(),
        "  participant B as Browser / RP".to_owned(),
        format!("  participant I as scimtest ({})", safe_env.trim()),
    ];
    for entry in flows.iter().take(12).rev() {
        let step = entry["Step"]
            .as_str()
            .or_else(|| entry["step"].as_str())
            .unwrap_or("hop");
        let outcome = entry["Outcome"]
            .as_str()
            .or_else(|| entry["outcome"].as_str())
            .unwrap_or("ok");
        let user = entry["User"]
            .as_str()
            .or_else(|| entry["user"].as_str())
            .unwrap_or_default();
        let clean = |s: &str| s.replace([':', '\n', '\r', ';'], " ");
        let label = if user.is_empty() {
            format!("{} [{}]", clean(step), clean(outcome))
        } else {
            format!("{} ({}) [{}]", clean(step), clean(user), clean(outcome))
        };
        let is_outbound = step.to_ascii_lowercase().contains("logout")
            || step.to_ascii_lowercase().contains("response")
            || step.to_ascii_lowercase().contains("token");
        let arrow = if outcome.eq_ignore_ascii_case("ok") {
            if is_outbound { "I-->>B" } else { "B->>I" }
        } else if is_outbound {
            "I--xB"
        } else {
            "B-xI"
        };
        lines.push(format!("  {arrow}: {protocol_label} {label}"));
    }
    Some(lines.join("\n"))
}

/// Native GPU Mermaid sequence diagram card rendered via `rune_kit::mermaid`.
pub(super) fn flow_sequence_card(
    key: &'static str,
    protocol_label: &str,
    env_name: &str,
    flows: &[Value],
    ui: &Ui,
) -> Option<El> {
    let source = build_flow_mermaid(protocol_label, env_name, flows)?;
    let p = ui.p;
    let k = &ui.k;
    let style = MarkdownStyle::from_kit(k);
    let diagram = rune_kit::mermaid::render(&source, &style)?;
    let svg_source = source.clone();

    let header = row()
        .w_full()
        .gap(8.0)
        .center_y()
        .child(font_text(
            "Flow sequence diagram",
            13.5,
            SEMIBOLD,
            p.strong,
            ui,
        ))
        .child(badge_pill(
            "Mermaid · GPU native",
            p.accent.alpha(0.12),
            p.accent,
            None,
            ui,
        ))
        .child(el().grow(1.0))
        .child(copy_button("copy-flow-mermaid", "Copy Mermaid", source, ui))
        .child(
            Button::new("Save SVG…")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut Workspace, tx: &mut Tx| {
                    let style = MarkdownStyle::from_kit(&Ui::new(false).k);
                    if let Some(svg) = rune_kit::mermaid::svg(&svg_source, &style) {
                        let dialog = FileDialogOptions {
                            title: "Save flow sequence diagram".into(),
                            file_name: Some("scimtest-flow.svg".into()),
                            ..Default::default()
                        }
                        .filter("SVG image", &["svg"]);
                        tx.save_file(
                            dialog,
                            move |s: &mut Workspace, result: FileDialogResult, _: &mut Tx| {
                                match result {
                                    Ok(Some(path)) => match std::fs::write(&path, &svg) {
                                        Ok(()) => {
                                            s.flash(format!("Saved diagram to {}", path.display()))
                                        }
                                        Err(err) => s.fail(format!("Save SVG failed: {err}")),
                                    },
                                    Ok(None) => {}
                                    Err(err) => s.fail(format!("Save dialog failed: {err}")),
                                }
                            },
                        );
                    } else {
                        s.fail("Could not render SVG diagram".into());
                    }
                })
                .build(k)
                .key("save-flow-svg"),
        );

    Some(
        col()
            .key(key)
            .w_full()
            .padding(16.0)
            .gap(12.0)
            .radius(10.0)
            .border(1.0, p.line)
            .fill(p.card)
            .child(header)
            .child(rule(p))
            .child(diagram),
    )
}

impl Workspace {
    pub(super) fn open_protocol_doc(&mut self, kind: ProtocolDocKind) {
        let Some(directory) = self.directory().cloned() else {
            return;
        };
        let env = directory.environment;
        let base = self.effective_base_url();
        let store = self.store.clone();
        let env_id = env.id.clone();

        self.background(
            move || -> Result<ProtocolDocument, scimtest_core::Error> {
                match kind {
                    ProtocolDocKind::OidcDiscovery => {
                        let issuer = format!("{}/oidc/{}", base.trim_end_matches('/'), env.slug);
                        let url = format!("{issuer}/.well-known/openid-configuration");
                        let value = scimtest_core::oidc::discovery(&env, &issuer);
                        let content = serde_json::to_string_pretty(&value)?;
                        Ok(ProtocolDocument {
                            title: format!("OIDC Discovery · {}", env.name),
                            subtitle: url.clone(),
                            url,
                            filename: format!("{}-openid-configuration.json", env.slug),
                            language: "json",
                            edit: TextEdit::new(&content),
                            content,
                        })
                    }
                    ProtocolDocKind::OidcJwks => {
                        let url = format!("{}/oidc/{}/jwks", base.trim_end_matches('/'), env.slug);
                        let keys = store.published_signing_keys_now(&env_id)?;
                        let value = json!({
                            "keys": keys.iter().map(|k| k.jwk()).collect::<Vec<_>>()
                        });
                        let content = serde_json::to_string_pretty(&value)?;
                        Ok(ProtocolDocument {
                            title: format!("OIDC JWKS · {}", env.name),
                            subtitle: url.clone(),
                            url,
                            filename: format!("{}-jwks.json", env.slug),
                            language: "json",
                            edit: TextEdit::new(&content),
                            content,
                        })
                    }
                    ProtocolDocKind::SamlMetadata => {
                        let url =
                            format!("{}/saml/{}/metadata", base.trim_end_matches('/'), env.slug);
                        let content = scimtest_core::saml::metadata(&store, &env, &base)?;
                        Ok(ProtocolDocument {
                            title: format!("SAML Metadata XML · {}", env.name),
                            subtitle: url.clone(),
                            url,
                            filename: format!("{}-idp-metadata.xml", env.slug),
                            language: "xml",
                            edit: TextEdit::new(&content),
                            content,
                        })
                    }
                }
            },
            |view, result| match result {
                Ok(doc) => {
                    view.protocol_doc = Some(doc);
                    view.editor = None;
                    view.editor_dirty = false;
                    view.panel = Some(WorkspacePanel::ProtocolDocument);
                }
                Err(error) => view.fail(error.to_string()),
            },
        );
    }

    pub(super) fn protocol_document_panel(&self, ui: &Ui) -> El {
        let Some(doc) = &self.protocol_doc else {
            return workspace_panel(
                "protocol-doc-panel",
                "Protocol document",
                "",
                None,
                |s| s.close_panel(),
                col().w_full().padding(20.0),
                ui,
            );
        };
        let k = &ui.k;
        let url = doc.url.clone();
        let content = doc.content.clone();
        let content_for_lab = doc.content.clone();
        let content_for_save = doc.content.clone();
        let filename = doc.filename.clone();
        let ext = if doc.language == "xml" { "xml" } else { "json" };

        let actions = row()
            .gap(8.0)
            .center_y()
            .child(copy_button("protocol-doc-copy-url", "Copy URL", url, ui))
            .child(copy_button(
                "protocol-doc-copy-body",
                "Copy document",
                content,
                ui,
            ))
            .child(
                Button::new("Save file…")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |_: &mut Workspace, tx: &mut Tx| {
                        let body = content_for_save.clone();
                        let dialog = FileDialogOptions {
                            title: "Save protocol document".into(),
                            file_name: Some(filename.clone()),
                            ..Default::default()
                        }
                        .filter(ext.to_uppercase(), &[ext]);
                        tx.save_file(
                            dialog,
                            move |s: &mut Workspace, result: FileDialogResult, _: &mut Tx| {
                                match result {
                                    Ok(Some(path)) => match std::fs::write(&path, &body) {
                                        Ok(()) => s.flash(format!("Saved {}", path.display())),
                                        Err(err) => s.fail(format!("Save failed: {err}")),
                                    },
                                    Ok(None) => {}
                                    Err(err) => s.fail(format!("Save dialog failed: {err}")),
                                }
                            },
                        );
                    })
                    .build(k)
                    .key("protocol-doc-save"),
            )
            .child(
                Button::new("Open in Lab")
                    .variant(ButtonVariant::Contrast)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut Workspace| {
                        s.close_panel();
                        s.open_in_lab(content_for_lab.clone());
                    })
                    .build(k)
                    .key("protocol-doc-open-lab"),
            );

        let body = col()
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .padding(20.0)
            .gap(12.0)
            .child(highlighted_code_view(
                "protocol-doc-editor",
                &doc.edit,
                doc.language,
                560.0,
                ui,
            ));

        workspace_panel(
            "protocol-doc-panel",
            doc.title.clone(),
            doc.subtitle.clone(),
            Some(actions),
            |s| s.close_panel(),
            body,
            ui,
        )
    }

    pub(super) fn open_scim_import_diff(&mut self) {
        let Some(id) = self.selected.clone() else {
            return;
        };
        let service = self.scim_service.clone();
        self.background(
            move || service.import_preview_diff(&id),
            |view, result| match result {
                Ok(diff) => {
                    view.scim_diff = Some(ScimDiffState::new(diff));
                    view.editor = None;
                    view.editor_dirty = false;
                    view.panel = Some(WorkspacePanel::ScimImportDiff);
                }
                Err(error) => view.fail(error.to_string()),
            },
        );
    }

    pub(super) fn discard_scim_preview(&mut self) {
        let Some(id) = self.selected.clone() else {
            return;
        };
        let service = self.scim_service.clone();
        self.background(
            move || service.discard_import_preview(&id),
            |view, result| match result {
                Ok(()) => {
                    view.scim_view.preview = None;
                    view.scim_diff = None;
                    if view.panel == Some(WorkspacePanel::ScimImportDiff) {
                        view.close_panel();
                    }
                    view.flash("Import preview discarded".into());
                }
                Err(error) => view.fail(error.to_string()),
            },
        );
    }

    pub(super) fn scim_import_diff_panel(&self, ui: &Ui) -> El {
        let p = ui.p;
        let k = &ui.k;
        let Some(diff_state) = &self.scim_diff else {
            return workspace_panel(
                "scim-import-diff-panel",
                "SCIM Import Preview Diff",
                "No active preview",
                None,
                |s| s.close_panel(),
                col().w_full().padding(20.0),
                ui,
            );
        };
        let view_meta = &diff_state.diff.view;
        let mode = diff_state.state.mode();

        let actions = row()
            .gap(8.0)
            .center_y()
            .child(
                Button::new(if mode == DiffMode::Split {
                    "Unified diff"
                } else {
                    "Split diff"
                })
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(|s: &mut Workspace| {
                    if let Some(d) = &mut s.scim_diff {
                        let next = if d.state.mode() == DiffMode::Split {
                            DiffMode::Unified
                        } else {
                            DiffMode::Split
                        };
                        d.state.set_mode(next);
                    }
                })
                .build(k)
                .key("scim-diff-mode"),
            )
            .child(
                Button::new("Discard preview")
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(|s: &mut Workspace| s.discard_scim_preview())
                    .build(k)
                    .key("scim-diff-discard"),
            )
            .child(
                Button::new(format!(
                    "Apply import (+{} ~{} -{})",
                    view_meta.added, view_meta.updated, view_meta.removed
                ))
                .variant(ButtonVariant::Contrast)
                .control_size(ControlSize::Small)
                .disabled(self.busy)
                .on_press(|s: &mut Workspace| {
                    s.close_panel();
                    s.scim_view.confirm = Some(ScimConfirm::ApplyImport);
                })
                .build(k)
                .key("scim-diff-apply"),
            );

        // Left resource change list
        let mut item_list = col()
            .key("scim-diff-items")
            .w(240.0)
            .h_full()
            .min_h(0.0)
            .gap(4.0)
            .padding(12.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            });
        item_list = item_list.child(
            Button::new(format!("All changes ({})", diff_state.diff.items.len()))
                .variant(if diff_state.selected.is_none() {
                    ButtonVariant::Contrast
                } else {
                    ButtonVariant::Ghost
                })
                .control_size(ControlSize::Small)
                .on_press(|s: &mut Workspace| {
                    if let Some(d) = &mut s.scim_diff {
                        d.select(None);
                    }
                })
                .build(k)
                .key("scim-diff-all"),
        );
        for (idx, item) in diff_state.diff.items.iter().enumerate() {
            let (tag, bg, fg) = match item.change {
                PreviewChangeKind::Added => ("+", p.success_soft, p.success),
                PreviewChangeKind::Updated => ("~", p.warn_soft, p.warn),
                PreviewChangeKind::Removed => ("-", p.danger_soft, p.danger),
            };
            let selected = diff_state.selected == Some(idx);
            item_list = item_list.child(
                row()
                    .key(format!("scim-diff-item-{idx}"))
                    .role("button")
                    .focusable(true)
                    .w_full()
                    .px(8.0)
                    .py(6.0)
                    .gap(6.0)
                    .center_y()
                    .radius(7.0)
                    .fill(if selected {
                        p.accent.alpha(0.12)
                    } else {
                        rune::Color::TRANSPARENT
                    })
                    .hover(p.fill_subtle)
                    .on_press(move |s: &mut Workspace| {
                        if let Some(d) = &mut s.scim_diff {
                            d.select(Some(idx));
                        }
                    })
                    .child(badge_pill(tag, bg, fg, None, ui))
                    .child(
                        font_text(item.label.clone(), 12.0, MEDIUM, p.strong, ui)
                            .grow(1.0)
                            .min_w(0.0)
                            .truncate(),
                    ),
            );
        }

        let diff_pane = col()
            .grow(1.0)
            .min_w(0.0)
            .h_full()
            .min_h(0.0)
            .padding(12.0)
            .child(
                DiffView::new(
                    |s: &Workspace| {
                        &s.scim_diff
                            .as_ref()
                            .expect("scim_diff present while panel open")
                            .state
                    },
                    |s: &mut Workspace| {
                        &mut s
                            .scim_diff
                            .as_mut()
                            .expect("scim_diff present while panel open")
                            .state
                    },
                )
                .key("scim-import-diff-view")
                .build(self, k),
            );

        let body = row()
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .child(item_list.scroll_bar(k))
            .child(el().w(1.0).h_full().fill(p.line))
            .child(diff_pane);

        workspace_panel(
            "scim-import-diff-panel",
            "SCIM Import Preview Diff",
            format!(
                "{} · +{} added · ~{} updated · -{} removed",
                view_meta.status, view_meta.added, view_meta.updated, view_meta.removed
            ),
            Some(actions),
            |s| s.close_panel(),
            body,
            ui,
        )
    }

    pub(super) fn refresh_oidc_diff_state(&mut self) {
        let Some(result) = &self.oidc.result else {
            self.oidc_refresh_diff = None;
            return;
        };
        let (Some(prev), Some(curr)) = (
            result.get("id_token_claims"),
            result.get("refreshed_id_token_claims"),
        ) else {
            self.oidc_refresh_diff = None;
            return;
        };
        if prev.is_null() || curr.is_null() {
            self.oidc_refresh_diff = None;
            return;
        }
        let old = serde_json::to_string_pretty(prev).unwrap_or_default();
        let new = serde_json::to_string_pretty(curr).unwrap_or_default();
        let mut state = DiffState::new(vec![FileDiff::from_texts(
            "id_token_claims.json",
            &old,
            &new,
        )]);
        state.set_mode(DiffMode::Split);
        self.oidc_refresh_diff = Some(state);
    }
}
