use std::path::PathBuf;

use rune::{El, FileDialogOptions, FileDialogResult, ScrollSpec, TextEdit, Tx, col, el, row};
use rune_kit::{
    Button, ButtonVariant, Checkbox, CodeEditor, ControlSize, ScrollBar, TextArea, TextInput,
    diff::{DiffMode, DiffState, DiffView, FileDiff},
};
use scimtest_core::lab::{
    ArtifactKind, CertPreset, DiffOptions, DissectionReport, KeyAlgorithm, LabKey, LabKeyKind,
    MutationMode, MutationRequest, MutationResult, Severity, TrustContext, VerificationState,
    XmlSignBadge, inspect, inspect_bytes, mutate, semantic_diff,
};

use super::{
    Tab, Workspace,
    view::{Choice, badge_pill, copy_button, dropdown, empty_card, font_text, rule},
    workbench::{copy_secret_button, highlighted_code_view},
};
use crate::theme::{BOLD, MEDIUM, SEMIBOLD, Ui};

const MAX_DROP_BYTES: u64 = 16 << 20;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum LabSubtab {
    #[default]
    Decode,
    Diff,
    Mutate,
    Pki,
}

pub(super) struct LabState {
    pub subtab: LabSubtab,
    // Decode & Verify
    pub input: TextEdit,
    pub trust_key_input: TextEdit,
    pub report: Option<DissectionReport>,
    pub primary_edit: TextEdit,
    pub secondary_edit: TextEdit,
    // Semantic Diff
    pub diff_left: TextEdit,
    pub diff_right: TextEdit,
    pub diff_options: DiffOptions,
    pub diff_state: DiffState,
    pub diff_identical: Option<bool>,
    pub diff_kinds: Option<(String, String)>,
    // Mutate & Re-sign
    pub mutate_mode: MutationMode,
    pub mutate_header: TextEdit,
    pub mutate_payload: TextEdit,
    pub mutate_hmac: TextEdit,
    pub mutate_key_id: String,
    pub mutate_result: Option<MutationResult>,
    pub mutate_output_edit: TextEdit,
    // PKI & Keys
    pub keys: Vec<LabKey>,
    pub pki_label: TextEdit,
    pub pki_kind: LabKeyKind,
    pub pki_alg: KeyAlgorithm,
    pub pki_preset: CertPreset,
    pub pki_ca_parent: String,
}

impl Default for LabState {
    fn default() -> Self {
        let mut diff_state = DiffState::default();
        diff_state.set_mode(DiffMode::Split);
        Self {
            subtab: LabSubtab::Decode,
            input: TextEdit::new(""),
            trust_key_input: TextEdit::new(""),
            report: None,
            primary_edit: TextEdit::new(""),
            secondary_edit: TextEdit::new(""),
            diff_left: TextEdit::new(""),
            diff_right: TextEdit::new(""),
            diff_options: DiffOptions::default(),
            diff_state,
            diff_identical: None,
            diff_kinds: None,
            mutate_mode: MutationMode::JwtResignKey,
            mutate_header: TextEdit::new(r#"{"alg": "RS256", "typ": "JWT"}"#),
            mutate_payload: TextEdit::new(
                "{\n  \"iss\": \"http://127.0.0.1:8080/oidc/greendale\",\n  \"sub\": \"user_troy\",\n  \"aud\": \"greendale-client\",\n  \"email\": \"troy@greendale.edu\",\n  \"exp\": 4102444800\n}",
            ),
            mutate_hmac: TextEdit::new(""),
            mutate_key_id: String::new(),
            mutate_result: None,
            mutate_output_edit: TextEdit::new(""),
            keys: Vec::new(),
            pki_label: TextEdit::new("Greendale Local CA"),
            pki_kind: LabKeyKind::RootCa,
            pki_alg: KeyAlgorithm::Rsa2048,
            pki_preset: CertPreset::Standard,
            pki_ca_parent: String::new(),
        }
    }
}

fn mutation_mode_label(mode: MutationMode) -> &'static str {
    match mode {
        MutationMode::JwtResignKey => "JWT · Re-sign with Key",
        MutationMode::JwtAlgNone => "JWT · Unsigned (alg: none)",
        MutationMode::JwtBreakSignature => "JWT · Corrupt Signature",
        MutationMode::JwtHs256Secret => "JWT · Sign with HS256 Secret",
        MutationMode::JwtHs256KeyConfusion => "JWT · HS256 Key Confusion (Cert PEM)",
        MutationMode::SamlResignKey => "SAML · Re-sign XML (RSA)",
        MutationMode::SamlStripSignature => "SAML · Strip <ds:Signature>",
        MutationMode::SamlBreakSignature => "SAML · Corrupt <ds:SignatureValue>",
        MutationMode::SamlNameIdComment => "SAML · Inject NameID XML Comment",
    }
}

const ALL_MUTATION_MODES: &[MutationMode] = &[
    MutationMode::JwtResignKey,
    MutationMode::JwtAlgNone,
    MutationMode::JwtBreakSignature,
    MutationMode::JwtHs256Secret,
    MutationMode::JwtHs256KeyConfusion,
    MutationMode::SamlResignKey,
    MutationMode::SamlStripSignature,
    MutationMode::SamlBreakSignature,
    MutationMode::SamlNameIdComment,
];

impl Workspace {
    pub(super) fn refresh_lab_keys(&mut self) {
        let store = self.store.clone();
        self.background(
            move || store.lab_keys(),
            |view, result| match result {
                Ok(keys) => view.lab.keys = keys,
                Err(error) => view.fail(error.to_string()),
            },
        );
    }

    pub(super) fn open_in_lab(&mut self, raw: String) {
        self.lab.subtab = LabSubtab::Decode;
        self.lab.input = TextEdit::new(&raw);
        self.show_tab(Tab::Lab);
        self.run_lab_inspect();
    }

    pub(super) fn pin_to_lab_diff(&mut self, raw: String, left: bool) {
        if left {
            self.lab.diff_left = TextEdit::new(&raw);
        } else {
            self.lab.diff_right = TextEdit::new(&raw);
        }
        self.lab.subtab = LabSubtab::Diff;
        self.show_tab(Tab::Lab);
        if !self.lab.diff_left.text.trim().is_empty() && !self.lab.diff_right.text.trim().is_empty()
        {
            self.run_lab_diff();
        } else {
            self.flash(if left {
                "Pinned to Left diff slot — pin another artifact to Right".into()
            } else {
                "Pinned to Right diff slot — pin another artifact to Left".into()
            });
        }
    }

    pub(super) fn run_lab_inspect(&mut self) {
        let raw = self.lab.input.text.clone();
        let extra = self.lab.trust_key_input.text.clone();
        let store = self.store.clone();
        self.background(
            move || {
                let trust = TrustContext::from_store(
                    &store,
                    (!extra.trim().is_empty()).then_some(extra.as_str()),
                );
                Ok::<_, scimtest_core::Error>(inspect(&raw, &trust))
            },
            |view, result| match result {
                Ok(report) => {
                    view.lab.primary_edit = TextEdit::new(&report.pretty_primary);
                    view.lab.secondary_edit =
                        TextEdit::new(report.pretty_secondary.as_deref().unwrap_or_default());
                    view.lab.report = Some(report);
                }
                Err(error) => view.fail(error.to_string()),
            },
        );
    }

    pub(super) fn handle_dropped_files(&mut self, paths: &[PathBuf]) {
        let Some(path) = paths.first().cloned() else {
            return;
        };
        let store = self.store.clone();
        let extra = self.lab.trust_key_input.text.clone();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file")
            .to_owned();
        self.background(
            move || {
                let meta = std::fs::metadata(&path)?;
                if meta.len() > MAX_DROP_BYTES {
                    return Err(scimtest_core::Error::Validation(
                        "Dropped file exceeds 16 MiB limit".into(),
                    ));
                }
                let bytes = std::fs::read(&path)?;
                let text = String::from_utf8(bytes.clone()).ok();
                let trust = TrustContext::from_store(
                    &store,
                    (!extra.trim().is_empty()).then_some(extra.as_str()),
                );
                let report = inspect_bytes(&bytes, &trust);
                Ok::<_, scimtest_core::Error>((name, text, report))
            },
            |view, result| match result {
                Ok((name, text, report)) => {
                    if let Some(t) = text {
                        view.lab.input = TextEdit::new(&t);
                    }
                    view.lab.primary_edit = TextEdit::new(&report.pretty_primary);
                    view.lab.secondary_edit =
                        TextEdit::new(report.pretty_secondary.as_deref().unwrap_or_default());
                    let kind = report.artifact.kind_label();
                    view.lab.report = Some(report);
                    view.lab.subtab = LabSubtab::Decode;
                    view.show_tab(Tab::Lab);
                    view.flash(format!("Inspected {name} ({kind}) locally — 0 bytes sent"));
                }
                Err(error) => view.fail(error.to_string()),
            },
        );
    }

    pub(super) fn load_lab_sample_jwt(&mut self) {
        let store = self.store.clone();
        let env_id = self.selected.clone();
        self.background(
            move || {
                let key = match env_id {
                    Some(id) => store.active_signing_key(&id).ok(),
                    None => None,
                };
                let mode = if key.is_some() {
                    MutationMode::JwtResignKey
                } else {
                    MutationMode::JwtHs256Secret
                };
                mutate(
                    MutationRequest {
                        mode,
                        header_json: r#"{"alg":"RS256","typ":"JWT"}"#.into(),
                        payload_text: r#"{"iss":"http://127.0.0.1:8080/oidc/greendale","sub":"user_troy","aud":"greendale-portal","email":"troy@greendale.edu","groups":["Study Group","Air Conditioning Repair Annex"],"iat":1735689600,"exp":4102444800}"#.into(),
                        hmac_secret: "greendale-sample-secret".into(),
                    },
                    key.as_ref(),
                    None,
                )
            },
            |view, result| match result {
                Ok(res) => {
                    view.lab.input = TextEdit::new(&res.output);
                    view.run_lab_inspect();
                }
                Err(error) => view.fail(error.to_string()),
            },
        );
    }

    pub(super) fn load_lab_sample_xsw_saml(&mut self) {
        let store = self.store.clone();
        let env_id = self.selected.clone();
        self.background(
            move || scimtest_core::lab::sample_xsw_saml(&store, env_id.as_deref()),
            |view, result| match result {
                Ok(xml) => {
                    view.lab.input = TextEdit::new(&xml);
                    view.run_lab_inspect();
                }
                Err(error) => view.fail(error.to_string()),
            },
        );
    }

    pub(super) fn clone_report_to_mutator(&mut self) {
        let Some(report) = self.lab.report.clone() else {
            return;
        };
        match &report.artifact {
            ArtifactKind::JwtJws { header, claims, .. } => {
                self.lab.mutate_mode = MutationMode::JwtResignKey;
                self.lab.mutate_header =
                    TextEdit::new(serde_json::to_string_pretty(header).unwrap_or_default());
                self.lab.mutate_payload =
                    TextEdit::new(serde_json::to_string_pretty(claims).unwrap_or_default());
            }
            ArtifactKind::SamlMessage { xml, .. } => {
                self.lab.mutate_mode = MutationMode::SamlResignKey;
                self.lab.mutate_payload = TextEdit::new(xml);
            }
            _ => {
                self.lab.mutate_payload = TextEdit::new(&report.pretty_primary);
            }
        }
        self.lab.subtab = LabSubtab::Mutate;
    }

    pub(super) fn run_lab_diff(&mut self) {
        let result = semantic_diff(
            &self.lab.diff_left.text,
            &self.lab.diff_right.text,
            self.lab.diff_options,
        );
        let mode = self.lab.diff_state.mode();
        let file = FileDiff::from_texts(
            "artifact-diff",
            &result.left_normalized,
            &result.right_normalized,
        );
        self.lab.diff_state = DiffState::new(vec![file]);
        self.lab.diff_state.set_mode(mode);
        self.lab.diff_identical = Some(result.identical);
        self.lab.diff_kinds = Some((result.left_kind, result.right_kind));
    }

    pub(super) fn run_lab_mutate(&mut self) {
        let req = MutationRequest {
            mode: self.lab.mutate_mode,
            header_json: self.lab.mutate_header.text.clone(),
            payload_text: self.lab.mutate_payload.text.clone(),
            hmac_secret: self.lab.mutate_hmac.text.clone(),
        };
        let key_id = self.lab.mutate_key_id.clone();
        let env_id = self.selected.clone();
        let store = self.store.clone();
        self.background(
            move || {
                let lab_key = if !key_id.is_empty() {
                    store.lab_keys()?.into_iter().find(|k| k.id == key_id)
                } else {
                    None
                };
                let env_key = if lab_key.is_none() {
                    env_id
                        .as_deref()
                        .and_then(|id| store.active_signing_key(id).ok())
                } else {
                    None
                };
                mutate(req, env_key.as_ref(), lab_key.as_ref())
            },
            |view, result| match result {
                Ok(res) => {
                    view.lab.mutate_output_edit = TextEdit::new(&res.output);
                    view.flash(res.summary.clone());
                    view.lab.mutate_result = Some(res);
                }
                Err(error) => view.fail(error.to_string()),
            },
        );
    }

    pub(super) fn generate_lab_pki_key(&mut self) {
        let label = self.lab.pki_label.text.clone();
        let kind = self.lab.pki_kind;
        let alg = self.lab.pki_alg;
        let preset = self.lab.pki_preset;
        let parent = (!self.lab.pki_ca_parent.is_empty()).then(|| self.lab.pki_ca_parent.clone());
        let store = self.store.clone();
        self.background(
            move || store.generate_lab_key(&label, kind, alg, preset, parent.as_deref()),
            |view, result| match result {
                Ok(key) => {
                    view.flash(format!("Generated {} ({})", key.label, key.algorithm));
                    view.refresh_lab_keys();
                }
                Err(error) => view.fail(error.to_string()),
            },
        );
    }

    pub(super) fn delete_lab_pki_key(&mut self, id: String) {
        let store = self.store.clone();
        self.background(
            move || store.delete_lab_key(&id),
            |view, result| match result {
                Ok(()) => {
                    view.flash("Deleted Lab key".into());
                    view.refresh_lab_keys();
                }
                Err(error) => view.fail(error.to_string()),
            },
        );
    }

    pub(super) fn install_lab_key_on_active_env(&mut self, key_id: String) {
        let Some(env_id) = self.selected.clone() else {
            self.fail("Select an active environment first".into());
            return;
        };
        let store = self.store.clone();
        self.background(
            move || store.install_lab_key_on_environment(&env_id, &key_id, "24h"),
            |view, result| match result {
                Ok(installed) => {
                    view.flash(format!(
                        "Installed Lab key {} as active signing key (24h grace)",
                        installed.kid
                    ));
                    view.refresh_identity();
                }
                Err(error) => view.fail(error.to_string()),
            },
        );
    }

    pub(super) fn lab_inspector(&self, ui: &Ui, layer: &mut Vec<El>) -> El {
        let p = ui.p;
        let k = &ui.k;

        let subtab_btn = |tab: LabSubtab, label: &'static str, key: &'static str| {
            Button::new(label)
                .variant(if self.lab.subtab == tab {
                    ButtonVariant::Contrast
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Regular)
                .on_press(move |s: &mut Workspace| {
                    s.lab.subtab = tab;
                    if tab == LabSubtab::Pki {
                        s.refresh_lab_keys();
                    }
                })
                .build(k)
                .key(key)
        };

        let subtabs = row()
            .key("lab-subtabs")
            .w_full()
            .gap(8.0)
            .center_y()
            .child(subtab_btn(
                LabSubtab::Decode,
                "Decode & Verify",
                "lab-tab-decode",
            ))
            .child(subtab_btn(LabSubtab::Diff, "Semantic Diff", "lab-tab-diff"))
            .child(subtab_btn(
                LabSubtab::Mutate,
                "Mutate & Re-sign",
                "lab-tab-mutate",
            ))
            .child(subtab_btn(LabSubtab::Pki, "PKI & Keys", "lab-tab-pki"))
            .child(el().grow(1.0))
            .child(badge_pill(
                "Air-gapped · 0 bytes sent",
                p.success_soft,
                p.success,
                Some(p.success.alpha(0.30)),
                ui,
            ));

        let content = match self.lab.subtab {
            LabSubtab::Decode => self.lab_decode_view(ui),
            LabSubtab::Diff => self.lab_diff_view(ui),
            LabSubtab::Mutate => self.lab_mutate_view(ui, layer),
            LabSubtab::Pki => self.lab_pki_view(ui, layer),
        };

        let body = col()
            .key("lab-body")
            .w_full()
            .gap(16.0)
            .pb(24.0)
            .child(subtabs)
            .child(content);

        col()
            .key("lab-scroll")
            .w_full()
            .min_h(0.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(body)
            .scroll_bar(k)
    }

    fn lab_decode_view(&self, ui: &Ui) -> El {
        let p = ui.p;
        let k = &ui.k;

        let input_actions = row()
            .w_full()
            .gap(8.0)
            .flex_wrap()
            .center_y()
            .child(
                Button::new("Inspect")
                    .variant(ButtonVariant::Contrast)
                    .control_size(ControlSize::Regular)
                    .on_press(|s: &mut Workspace| s.run_lab_inspect())
                    .build(k)
                    .key("lab-run-inspect"),
            )
            .child(
                Button::new("Open File…")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Regular)
                    .on_press_tx(|_: &mut Workspace, tx: &mut Tx| {
                        let dialog = FileDialogOptions {
                            title: "Inspect identity artifact locally".into(),
                            ..Default::default()
                        }
                        .filter(
                            "Identity artifacts",
                            &[
                                "jwt", "xml", "pem", "crt", "cer", "der", "json", "har", "txt",
                            ],
                        );
                        tx.open_file(
                            dialog,
                            |s: &mut Workspace, result: FileDialogResult, _: &mut Tx| match result {
                                Ok(Some(path)) => s.handle_dropped_files(&[path]),
                                Ok(None) => {}
                                Err(err) => s.fail(format!("Open dialog failed: {err}")),
                            },
                        );
                    })
                    .build(k)
                    .key("lab-open-file"),
            )
            .child(
                Button::new("Sample JWT")
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(|s: &mut Workspace| s.load_lab_sample_jwt())
                    .build(k)
                    .key("lab-sample-jwt"),
            )
            .child(
                Button::new("Sample XSW SAML")
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(|s: &mut Workspace| s.load_lab_sample_xsw_saml())
                    .build(k)
                    .key("lab-sample-saml"),
            )
            .child(
                Button::new("Clear")
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(|s: &mut Workspace| {
                        s.lab.input = TextEdit::new("");
                        s.lab.report = None;
                    })
                    .build(k)
                    .key("lab-clear"),
            );

        let input_card = col()
            .key("lab-input-card")
            .w_full()
            .padding(16.0)
            .gap(10.0)
            .radius(10.0)
            .border(1.0, p.line)
            .fill(p.card)
            .child(font_text(
                "Paste or drop any JWT, SAML message/metadata, X.509 cert, JWKS, OIDC discovery, SCIM JSON, or HAR file",
                13.0,
                SEMIBOLD,
                p.strong,
                ui,
            ))
            .child(
                TextArea::new(&self.lab.input)
                    .width(None)
                    .label("Artifact input")
                    .placeholder("eyJhbGciOiJSUzI1NiIs...  or  <samlp:Response ...>  or  -----BEGIN CERTIFICATE-----  (or drag & drop a file anywhere)")
                    .auto_grow(3, 5)
                    .on_edit(|s: &mut Workspace| &mut s.lab.input)
                    .build(k)
                    .key("lab-artifact-input"),
            )
            .child(
                TextInput::new(&self.lab.trust_key_input)
                    .width(None)
                    .label("Optional verification key")
                    .placeholder("Optional extra JWKS JSON, X.509 PEM, or HMAC secret (all local env & Lab keys are checked automatically)")
                    .on_edit(|s: &mut Workspace| &mut s.lab.trust_key_input)
                    .build(k)
                    .key("lab-trust-input"),
            )
            .child(input_actions);

        let mut out = col().w_full().gap(14.0).child(input_card);

        let Some(report) = &self.lab.report else {
            return out.child(empty_card(
                "lab-empty",
                "Ready for offline inspection",
                "Drop a file anywhere on this window or paste any token, SAML XML, certificate, or HAR capture above. Nothing leaves 127.0.0.1.",
                None,
                ui,
            ));
        };

        let (v_bg, v_fg, v_label) = match report.verification.state {
            VerificationState::VerifiedTrusted => (p.success_soft, p.success, "Verified (Trusted)"),
            VerificationState::VerifiedEmbeddedOnly => {
                (p.warn_soft, p.warn, "Embedded Cert Only (Untrusted)")
            }
            VerificationState::InvalidSignature => (p.danger_soft, p.danger, "Invalid Signature"),
            VerificationState::Unsigned => (p.danger_soft, p.danger, "Unsigned"),
            VerificationState::UnverifiedNoKey => (p.soft, p.muted, "No Key Loaded"),
            VerificationState::NotApplicable => (p.accent.alpha(0.12), p.accent, "Decoded"),
        };

        let raw_for_left = self.lab.input.text.clone();
        let raw_for_right = self.lab.input.text.clone();
        let mut status_card = col()
            .key("lab-status-card")
            .w_full()
            .padding(16.0)
            .gap(10.0)
            .radius(10.0)
            .border(1.0, p.line)
            .fill(p.card)
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .flex_wrap()
                    .center_y()
                    .child(badge_pill(
                        report.artifact.kind_label(),
                        p.accent.alpha(0.12),
                        p.accent,
                        None,
                        ui,
                    ))
                    .child(badge_pill(v_label, v_bg, v_fg, None, ui))
                    .child(el().grow(1.0))
                    .child(
                        Button::new("Clone to Mutator")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press(|s: &mut Workspace| s.clone_report_to_mutator())
                            .build(k)
                            .key("lab-clone-mutate"),
                    )
                    .child(
                        Button::new("Pin Left Diff")
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut Workspace| {
                                s.pin_to_lab_diff(raw_for_left.clone(), true)
                            })
                            .build(k)
                            .key("lab-pin-left"),
                    )
                    .child(
                        Button::new("Pin Right Diff")
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut Workspace| {
                                s.pin_to_lab_diff(raw_for_right.clone(), false)
                            })
                            .build(k)
                            .key("lab-pin-right"),
                    ),
            )
            .child(font_text(
                report.verification.summary.clone(),
                13.0,
                MEDIUM,
                p.strong,
                ui,
            ));

        if !report.summary_pairs.is_empty() {
            let mut pairs = col().w_full().gap(4.0).pt(4.0);
            for (label, val) in &report.summary_pairs {
                pairs = pairs.child(
                    row()
                        .w_full()
                        .gap(10.0)
                        .child(font_text(label.clone(), 12.0, SEMIBOLD, p.muted, ui).w(130.0))
                        .child(
                            font_text(val.clone(), 12.0, 400.0, p.strong, ui)
                                .grow(1.0)
                                .min_w(0.0)
                                .wrap_anywhere()
                                .selectable(true),
                        ),
                );
            }
            status_card = status_card.child(rule(p)).child(pairs);
        }
        out = out.child(status_card);

        // Expert Info Findings
        if !report.findings.is_empty() {
            let mut fcard = col()
                .key("lab-findings-card")
                .w_full()
                .padding(16.0)
                .gap(8.0)
                .radius(10.0)
                .border(1.0, p.line)
                .fill(p.card)
                .child(font_text(
                    format!("Expert Info Findings ({})", report.findings.len()),
                    13.5,
                    SEMIBOLD,
                    p.strong,
                    ui,
                ));
            for (idx, finding) in report.findings.iter().enumerate() {
                let (bg, fg, sev) = match finding.severity {
                    Severity::Critical => (p.danger_soft, p.danger, "CRITICAL"),
                    Severity::Error => (p.danger_soft, p.danger, "ERROR"),
                    Severity::Warning => (p.warn_soft, p.warn, "WARN"),
                    Severity::Info => (p.accent.alpha(0.12), p.accent, "INFO"),
                };
                fcard = fcard.child(
                    col()
                        .key(format!("lab-finding-{idx}"))
                        .w_full()
                        .padding(10.0)
                        .gap(4.0)
                        .radius(8.0)
                        .fill(bg)
                        .child(
                            row()
                                .w_full()
                                .gap(8.0)
                                .center_y()
                                .child(badge_pill(sev, p.card, fg, None, ui))
                                .child(font_text(finding.title.clone(), 12.5, SEMIBOLD, fg, ui))
                                .child(el().grow(1.0))
                                .child(font_text(
                                    finding.spec_ref.clone(),
                                    11.0,
                                    400.0,
                                    p.muted,
                                    ui,
                                )),
                        )
                        .child(font_text(finding.detail.clone(), 12.0, 400.0, p.text, ui).wrap()),
                );
            }
            out = out.child(fcard);
        }

        // Time Claims Timeline
        if !report.timeline.is_empty() {
            let mut tstrip = row().w_full().gap(10.0).flex_wrap();
            for tc in &report.timeline {
                let (bg, fg) = if tc.ok {
                    (p.success_soft, p.success)
                } else {
                    (p.danger_soft, p.danger)
                };
                tstrip = tstrip.child(
                    col()
                        .padding(10.0)
                        .gap(2.0)
                        .radius(8.0)
                        .border(1.0, p.line)
                        .fill(bg)
                        .child(font_text(tc.name.clone(), 11.5, BOLD, fg, ui))
                        .child(font_text(tc.delta.clone(), 12.5, SEMIBOLD, p.strong, ui))
                        .child(font_text(
                            tc.timestamp.to_rfc3339(),
                            10.5,
                            400.0,
                            p.muted,
                            ui,
                        )),
                );
            }
            out = out.child(tstrip);
        }

        // SAML XML [SIGNED] / [UNSIGNED] / [SIGNATURE] Security Tree
        if !report.xml_nodes.is_empty() {
            let mut xcard = col()
                .key("lab-xml-tree")
                .w_full()
                .padding(16.0)
                .gap(6.0)
                .radius(10.0)
                .border(1.0, p.line)
                .fill(p.card)
                .child(font_text(
                    "XML Signature Coverage Tree (XSW Inspector)",
                    13.5,
                    SEMIBOLD,
                    p.strong,
                    ui,
                ));
            for (idx, node) in report.xml_nodes.iter().take(60).enumerate() {
                let (tag, bg, fg) = match node.badge {
                    XmlSignBadge::Signed => ("SIGNED", p.success_soft, p.success),
                    XmlSignBadge::Unsigned => ("UNSIGNED", p.danger_soft, p.danger),
                    XmlSignBadge::Signature => ("SIG", p.accent.alpha(0.12), p.accent),
                };
                let indent = (node.depth as f32 * 14.0).min(112.0);
                let mut line = row()
                    .key(format!("lab-xml-node-{idx}"))
                    .w_full()
                    .pl(indent)
                    .gap(8.0)
                    .center_y()
                    .child(badge_pill(tag, bg, fg, None, ui))
                    .child(font_text(
                        format!("<{}>", node.name),
                        12.0,
                        SEMIBOLD,
                        p.strong,
                        ui,
                    ));
                if let Some(id) = &node.id_attr {
                    line = line.child(font_text(format!("ID={id}"), 11.5, 400.0, p.accent, ui));
                }
                if !node.preview.is_empty() {
                    line = line.child(
                        font_text(node.preview.clone(), 11.5, 400.0, p.muted, ui)
                            .grow(1.0)
                            .min_w(0.0)
                            .truncate(),
                    );
                }
                xcard = xcard.child(line);
            }
            out = out.child(xcard);
        }

        // HAR Capture Extracted Artifacts
        if let ArtifactKind::HarCapture { items, .. } = &report.artifact
            && !items.is_empty()
        {
            let mut hcard = col()
                .key("lab-har-items")
                .w_full()
                .padding(16.0)
                .gap(8.0)
                .radius(10.0)
                .border(1.0, p.line)
                .fill(p.card)
                .child(font_text(
                    format!("Extracted HAR Identity Artifacts ({})", items.len()),
                    13.5,
                    SEMIBOLD,
                    p.strong,
                    ui,
                ));
            for item in items.iter().take(30) {
                let raw = item.raw_artifact.clone();
                hcard = hcard.child(
                    row()
                        .w_full()
                        .gap(8.0)
                        .center_y()
                        .child(badge_pill(
                            item.protocol.clone(),
                            p.accent.alpha(0.12),
                            p.accent,
                            None,
                            ui,
                        ))
                        .child(font_text(item.label.clone(), 12.0, SEMIBOLD, p.strong, ui))
                        .child(
                            font_text(item.url.clone(), 11.5, 400.0, p.muted, ui)
                                .grow(1.0)
                                .min_w(0.0)
                                .truncate(),
                        )
                        .child(
                            Button::new("Inspect")
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .on_press(move |s: &mut Workspace| s.open_in_lab(raw.clone()))
                                .build(k),
                        ),
                );
            }
            out = out.child(hcard);
        }

        // Syntax-highlighted primary decoded payload
        out = out.child(
            col()
                .key("lab-decoded-primary")
                .w_full()
                .padding(16.0)
                .gap(8.0)
                .radius(10.0)
                .border(1.0, p.line)
                .fill(p.card)
                .child(
                    row()
                        .w_full()
                        .center_y()
                        .child(font_text("Decoded Payload", 13.5, SEMIBOLD, p.strong, ui))
                        .child(el().grow(1.0))
                        .child(copy_button(
                            "lab-copy-primary",
                            "Copy decoded",
                            report.pretty_primary.clone(),
                            ui,
                        )),
                )
                .child(highlighted_code_view(
                    "lab-primary-code",
                    &self.lab.primary_edit,
                    report.language,
                    400.0,
                    ui,
                )),
        );

        if let Some(secondary) = &report.pretty_secondary
            && !secondary.is_empty()
        {
            out = out.child(
                col()
                    .key("lab-decoded-secondary")
                    .w_full()
                    .padding(16.0)
                    .gap(8.0)
                    .radius(10.0)
                    .border(1.0, p.line)
                    .fill(p.card)
                    .child(
                        row()
                            .w_full()
                            .center_y()
                            .child(font_text(
                                if report.decrypted_xml.is_some() {
                                    "Decrypted SAML Assertion"
                                } else {
                                    "Header / Raw PEM"
                                },
                                13.5,
                                SEMIBOLD,
                                p.strong,
                                ui,
                            ))
                            .child(el().grow(1.0))
                            .child(copy_button(
                                "lab-copy-secondary",
                                "Copy",
                                secondary.clone(),
                                ui,
                            )),
                    )
                    .child(highlighted_code_view(
                        "lab-secondary-code",
                        &self.lab.secondary_edit,
                        report.language,
                        260.0,
                        ui,
                    )),
            );
        }

        out
    }

    fn lab_diff_view(&self, ui: &Ui) -> El {
        let p = ui.p;
        let k = &ui.k;
        let opts = self.lab.diff_options;
        let mode = self.lab.diff_state.mode();

        let controls = col()
            .key("lab-diff-controls")
            .w_full()
            .padding(16.0)
            .gap(12.0)
            .radius(10.0)
            .border(1.0, p.line)
            .fill(p.card)
            .child(
                row()
                    .w_full()
                    .gap(12.0)
                    .child(
                        col()
                            .grow(1.0)
                            .min_w(0.0)
                            .gap(4.0)
                            .child(font_text("Left artifact (Baseline)", 12.0, SEMIBOLD, p.strong, ui))
                            .child(
                                TextArea::new(&self.lab.diff_left)
                                    .width(None)
                                    .label("Left diff input")
                                    .placeholder("Paste JWT, SAML XML/Base64, Discovery JSON, or Metadata XML…")
                                    .auto_grow(3, 5)
                                    .on_edit(|s: &mut Workspace| &mut s.lab.diff_left)
                                    .build(k)
                                    .key("lab-diff-left"),
                            ),
                    )
                    .child(
                        col()
                            .grow(1.0)
                            .min_w(0.0)
                            .gap(4.0)
                            .child(font_text("Right artifact (Comparison)", 12.0, SEMIBOLD, p.strong, ui))
                            .child(
                                TextArea::new(&self.lab.diff_right)
                                    .width(None)
                                    .label("Right diff input")
                                    .placeholder("Paste second artifact to compare…")
                                    .auto_grow(3, 5)
                                    .on_edit(|s: &mut Workspace| &mut s.lab.diff_right)
                                    .build(k)
                                    .key("lab-diff-right"),
                            ),
                    ),
            )
            .child(
                row()
                    .w_full()
                    .gap(14.0)
                    .flex_wrap()
                    .center_y()
                    .child(
                        Checkbox::new(opts.ignore_timestamps_and_ids)
                            .label("Ignore timestamps & IDs")
                            .on_toggle(|s: &mut Workspace| {
                                s.lab.diff_options.ignore_timestamps_and_ids =
                                    !s.lab.diff_options.ignore_timestamps_and_ids;
                                s.run_lab_diff();
                            })
                            .build(k)
                            .key("lab-diff-norm-ts"),
                    )
                    .child(
                        Checkbox::new(opts.ignore_signatures)
                            .label("Ignore signatures")
                            .on_toggle(|s: &mut Workspace| {
                                s.lab.diff_options.ignore_signatures =
                                    !s.lab.diff_options.ignore_signatures;
                                s.run_lab_diff();
                            })
                            .build(k)
                            .key("lab-diff-norm-sig"),
                    )
                    .child(
                        Checkbox::new(opts.canonicalize_order)
                            .label("Canonicalize key order")
                            .on_toggle(|s: &mut Workspace| {
                                s.lab.diff_options.canonicalize_order =
                                    !s.lab.diff_options.canonicalize_order;
                                s.run_lab_diff();
                            })
                            .build(k)
                            .key("lab-diff-norm-order"),
                    )
                    .child(el().grow(1.0))
                    .child(
                        Button::new(if mode == DiffMode::Split {
                            "Unified"
                        } else {
                            "Split"
                        })
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(|s: &mut Workspace| {
                            let next = if s.lab.diff_state.mode() == DiffMode::Split {
                                DiffMode::Unified
                            } else {
                                DiffMode::Split
                            };
                            s.lab.diff_state.set_mode(next);
                        })
                        .build(k)
                        .key("lab-diff-mode"),
                    )
                    .child(
                        Button::new("Compare")
                            .variant(ButtonVariant::Contrast)
                            .control_size(ControlSize::Regular)
                            .on_press(|s: &mut Workspace| s.run_lab_diff())
                            .build(k)
                            .key("lab-diff-run"),
                    ),
            );

        let mut out = col().w_full().gap(14.0).child(controls);

        if let Some(identical) = self.lab.diff_identical {
            let banner = if identical {
                badge_pill(
                    "Semantically identical after normalization",
                    p.success_soft,
                    p.success,
                    None,
                    ui,
                )
            } else {
                badge_pill("Differences found", p.warn_soft, p.warn, None, ui)
            };
            let mut summary = row().w_full().gap(8.0).center_y().child(banner);
            if let Some((lk, rk)) = &self.lab.diff_kinds {
                summary = summary.child(font_text(
                    format!("{lk} vs {rk}"),
                    12.0,
                    MEDIUM,
                    p.muted,
                    ui,
                ));
            }
            out = out.child(summary).child(
                col()
                    .w_full()
                    .h(420.0)
                    .radius(10.0)
                    .border(1.0, p.line)
                    .fill(p.card)
                    .child(
                        DiffView::new(
                            |s: &Workspace| &s.lab.diff_state,
                            |s: &mut Workspace| &mut s.lab.diff_state,
                        )
                        .key("lab-semantic-diff-view")
                        .build(self, k),
                    ),
            );
        }

        out
    }

    fn lab_mutate_view(&self, ui: &Ui, layer: &mut Vec<El>) -> El {
        let p = ui.p;
        let k = &ui.k;
        let is_jwt = matches!(
            self.lab.mutate_mode,
            MutationMode::JwtResignKey
                | MutationMode::JwtAlgNone
                | MutationMode::JwtBreakSignature
                | MutationMode::JwtHs256Secret
                | MutationMode::JwtHs256KeyConfusion
        );

        let mode_choices: Vec<Choice> = ALL_MUTATION_MODES
            .iter()
            .copied()
            .map(|m| {
                Choice::new(mutation_mode_label(m), move |s: &mut Workspace| {
                    s.lab.mutate_mode = m;
                })
                .checked(self.lab.mutate_mode == m)
            })
            .collect();

        let mut key_choices = vec![
            Choice::new("Active Environment Signing Key", |s: &mut Workspace| {
                s.lab.mutate_key_id.clear();
            })
            .checked(self.lab.mutate_key_id.is_empty()),
        ];
        let mut selected_key_label = "Active Environment Signing Key".to_owned();
        for key in &self.lab.keys {
            let kid = key.id.clone();
            let label = format!("Lab: {} ({})", key.label, key.algorithm);
            if self.lab.mutate_key_id == kid {
                selected_key_label = label.clone();
            }
            key_choices.push(
                Choice::new(label, move |s: &mut Workspace| {
                    s.lab.mutate_key_id = kid.clone();
                })
                .checked(self.lab.mutate_key_id == key.id),
            );
        }

        let mut card = col()
            .key("lab-mutate-card")
            .w_full()
            .padding(16.0)
            .gap(12.0)
            .radius(10.0)
            .border(1.0, p.line)
            .fill(p.card)
            .child(
                row()
                    .w_full()
                    .gap(10.0)
                    .flex_wrap()
                    .center_y()
                    .child(dropdown(
                        self,
                        "lab-mutate-mode",
                        mutation_mode_label(self.lab.mutate_mode),
                        Some(260.0),
                        false,
                        mode_choices,
                        ui,
                        layer,
                    ))
                    .child(dropdown(
                        self,
                        "lab-mutate-key",
                        selected_key_label,
                        Some(240.0),
                        false,
                        key_choices,
                        ui,
                        layer,
                    ))
                    .child(
                        Button::new("Generate Artifact")
                            .variant(ButtonVariant::Contrast)
                            .control_size(ControlSize::Regular)
                            .on_press(|s: &mut Workspace| s.run_lab_mutate())
                            .build(k)
                            .key("lab-mutate-run"),
                    ),
            );

        if self.lab.mutate_mode == MutationMode::JwtHs256Secret {
            card = card.child(
                TextInput::new(&self.lab.mutate_hmac)
                    .width(None)
                    .label("HMAC secret")
                    .placeholder("Shared HS256 secret")
                    .on_edit(|s: &mut Workspace| &mut s.lab.mutate_hmac)
                    .build(k)
                    .key("lab-mutate-hmac"),
            );
        }

        if is_jwt {
            card = card
                .child(font_text("JWT Header JSON", 12.0, SEMIBOLD, p.strong, ui))
                .child(
                    CodeEditor::new(&self.lab.mutate_header)
                        .language("json")
                        .rows(3)
                        .max_height(110.0)
                        .scroll_bar(true)
                        .on_edit(|s: &mut Workspace| &mut s.lab.mutate_header)
                        .build(k)
                        .key("lab-mutate-header"),
                );
        }

        card = card
            .child(font_text(
                if is_jwt {
                    "JWT Claims JSON"
                } else {
                    "SAML XML Payload"
                },
                12.0,
                SEMIBOLD,
                p.strong,
                ui,
            ))
            .child(
                CodeEditor::new(&self.lab.mutate_payload)
                    .language(if is_jwt { "json" } else { "xml" })
                    .rows(10)
                    .max_height(260.0)
                    .scroll_bar(true)
                    .on_edit(|s: &mut Workspace| &mut s.lab.mutate_payload)
                    .build(k)
                    .key("lab-mutate-payload"),
            );

        let mut out = col().w_full().gap(14.0).child(card);

        if let Some(res) = &self.lab.mutate_result {
            let output_for_inspect = res.output.clone();
            let mut actions = row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(font_text(res.summary.clone(), 13.0, SEMIBOLD, p.strong, ui))
                .child(el().grow(1.0))
                .child(copy_secret_button(
                    "lab-mutate-copy",
                    "Copy Output (30s)",
                    res.output.clone(),
                    ui,
                ))
                .child(
                    Button::new("Inspect Output")
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut Workspace| {
                            s.open_in_lab(output_for_inspect.clone())
                        })
                        .build(k)
                        .key("lab-mutate-inspect"),
                );
            if let Some(b64) = &res.base64_output {
                actions = actions.child(copy_button(
                    "lab-mutate-copy-b64",
                    "Copy Base64",
                    b64.clone(),
                    ui,
                ));
            }
            out = out.child(
                col()
                    .key("lab-mutate-output")
                    .w_full()
                    .padding(16.0)
                    .gap(10.0)
                    .radius(10.0)
                    .border(1.0, p.line)
                    .fill(p.card)
                    .child(actions)
                    .child(highlighted_code_view(
                        "lab-mutate-output-code",
                        &self.lab.mutate_output_edit,
                        if is_jwt { "text" } else { "xml" },
                        240.0,
                        ui,
                    )),
            );
        }

        out
    }

    fn lab_pki_view(&self, ui: &Ui, layer: &mut Vec<El>) -> El {
        let p = ui.p;
        let k = &ui.k;

        let kind_label = match self.lab.pki_kind {
            LabKeyKind::RootCa => "Root CA",
            LabKeyKind::SigningLeaf => "Signing Leaf",
            LabKeyKind::MtlsClient => "mTLS Client",
        };
        let kind_choices = [
            (LabKeyKind::RootCa, "Root CA"),
            (LabKeyKind::SigningLeaf, "Signing Leaf"),
            (LabKeyKind::MtlsClient, "mTLS Client"),
        ]
        .into_iter()
        .map(|(kind, label)| {
            Choice::new(label, move |s: &mut Workspace| s.lab.pki_kind = kind)
                .checked(self.lab.pki_kind == kind)
        })
        .collect();

        let alg_choices = [
            (KeyAlgorithm::Rsa2048, "RSA-2048 (RS256)"),
            (KeyAlgorithm::Ed25519, "Ed25519 (EdDSA)"),
        ]
        .into_iter()
        .map(|(alg, label)| {
            Choice::new(label, move |s: &mut Workspace| s.lab.pki_alg = alg)
                .checked(self.lab.pki_alg == alg)
        })
        .collect();

        let preset_choices = CertPreset::ALL
            .iter()
            .copied()
            .map(|preset| {
                Choice::new(preset.label(), move |s: &mut Workspace| {
                    s.lab.pki_preset = preset;
                })
                .checked(self.lab.pki_preset == preset)
            })
            .collect();

        let mut ca_choices = vec![
            Choice::new("Self-signed (no parent CA)", |s: &mut Workspace| {
                s.lab.pki_ca_parent.clear();
            })
            .checked(self.lab.pki_ca_parent.is_empty()),
        ];
        let mut ca_label = "Self-signed".to_owned();
        for key in self.lab.keys.iter().filter(|k| k.kind == "root_ca") {
            let cid = key.id.clone();
            let label = format!("Signed by {}", key.label);
            if self.lab.pki_ca_parent == cid {
                ca_label = label.clone();
            }
            ca_choices.push(
                Choice::new(label, move |s: &mut Workspace| {
                    s.lab.pki_ca_parent = cid.clone();
                })
                .checked(self.lab.pki_ca_parent == key.id),
            );
        }

        let generator = col()
            .key("lab-pki-generator")
            .w_full()
            .padding(16.0)
            .gap(10.0)
            .radius(10.0)
            .border(1.0, p.line)
            .fill(p.card)
            .child(font_text(
                "Local PKI & Negative Certificate Factory (never mutates OS trust store)",
                13.5,
                SEMIBOLD,
                p.strong,
                ui,
            ))
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .flex_wrap()
                    .center_y()
                    .child(
                        TextInput::new(&self.lab.pki_label)
                            .label("Key label")
                            .placeholder("Certificate Common Name / label")
                            .width(Some(210.0))
                            .on_edit(|s: &mut Workspace| &mut s.lab.pki_label)
                            .build(k)
                            .key("lab-pki-label"),
                    )
                    .child(dropdown(
                        self,
                        "lab-pki-kind",
                        kind_label,
                        Some(130.0),
                        false,
                        kind_choices,
                        ui,
                        layer,
                    ))
                    .child(dropdown(
                        self,
                        "lab-pki-alg",
                        match self.lab.pki_alg {
                            KeyAlgorithm::Rsa2048 => "RSA-2048 (RS256)",
                            KeyAlgorithm::Ed25519 => "Ed25519 (EdDSA)",
                        },
                        Some(182.0),
                        false,
                        alg_choices,
                        ui,
                        layer,
                    ))
                    .child(dropdown(
                        self,
                        "lab-pki-preset",
                        self.lab.pki_preset.label(),
                        Some(195.0),
                        false,
                        preset_choices,
                        ui,
                        layer,
                    ))
                    .child(dropdown(
                        self,
                        "lab-pki-parent",
                        ca_label,
                        Some(175.0),
                        false,
                        ca_choices,
                        ui,
                        layer,
                    ))
                    .child(
                        Button::new("Generate Key")
                            .variant(ButtonVariant::Contrast)
                            .control_size(ControlSize::Regular)
                            .on_press(|s: &mut Workspace| s.generate_lab_pki_key())
                            .build(k)
                            .key("lab-pki-generate"),
                    ),
            );

        let mut out = col().w_full().gap(14.0).child(generator);

        if self.lab.keys.is_empty() {
            return out.child(empty_card(
                "lab-pki-empty",
                "No Lab keys stored yet",
                "Generate a local Root CA, RSA/Ed25519 signing leaf, mTLS client cert, or intentionally broken cert preset above. Keys are stored in SQLite v9.",
                None,
                ui,
            ));
        }

        for key in &self.lab.keys {
            let view = key.view();
            let cert_for_inspect = key.certificate_pem.clone();
            let id_for_install = key.id.clone();
            let id_for_delete = key.id.clone();
            let mut actions = row()
                .w_full()
                .gap(6.0)
                .flex_wrap()
                .center_y()
                .child(
                    Button::new("Inspect Cert")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut Workspace| s.open_in_lab(cert_for_inspect.clone()))
                        .build(k),
                )
                .child(copy_button(
                    "lab-key-copy-cert",
                    "Copy Cert PEM",
                    key.certificate_pem.clone(),
                    ui,
                ))
                .child(copy_secret_button(
                    "lab-key-copy-priv",
                    "Copy Private Key (30s)",
                    key.private_key_pem.clone(),
                    ui,
                ))
                .child(copy_button(
                    "lab-key-copy-jwk",
                    "Copy JWK",
                    view.jwk_json.clone(),
                    ui,
                ))
                .child(copy_button(
                    "lab-key-copy-saml",
                    "Copy KeyDescriptor",
                    view.saml_key_descriptor.clone(),
                    ui,
                ));

            if key.algorithm == "RS256" && self.selected.is_some() {
                actions = actions.child(
                    Button::new("Install on Active Env")
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut Workspace| {
                            s.install_lab_key_on_active_env(id_for_install.clone())
                        })
                        .build(k),
                );
            }

            actions = actions.child(
                Button::new("Delete")
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut Workspace| s.delete_lab_pki_key(id_for_delete.clone()))
                    .build(k),
            );

            let mut card = col()
                .key(format!("lab-key-{}", key.id))
                .w_full()
                .padding(14.0)
                .gap(8.0)
                .radius(10.0)
                .border(1.0, p.line)
                .fill(p.card)
                .child(
                    row()
                        .w_full()
                        .gap(8.0)
                        .center_y()
                        .child(font_text(key.label.clone(), 13.5, SEMIBOLD, p.strong, ui))
                        .child(badge_pill(
                            key.algorithm.clone(),
                            p.accent.alpha(0.12),
                            p.accent,
                            None,
                            ui,
                        ))
                        .child(badge_pill(key.kind.clone(), p.soft, p.muted, None, ui))
                        .child(badge_pill(key.preset.clone(), p.soft, p.muted, None, ui))
                        .child(el().grow(1.0))
                        .child(font_text(key.created_at.clone(), 11.5, 400.0, p.muted, ui)),
                );

            if let Some(info) = &view.cert_info {
                card = card.child(font_text(
                    format!(
                        "Subject: {} · Valid: {} → {} · x5t#S256: {}",
                        info.subject, info.not_before, info.not_after, info.x5t_s256
                    ),
                    11.5,
                    400.0,
                    if info.expired || info.not_yet_valid {
                        p.danger
                    } else {
                        p.muted
                    },
                    ui,
                ));
            }
            card = card.child(actions);
            out = out.child(card);
        }

        out
    }
}
