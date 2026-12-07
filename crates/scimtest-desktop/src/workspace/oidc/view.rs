use rune::{Color, Cursor, El, ScrollSpec, TextEdit, Tx, col, el, icon, row, text as label_text};
use rune_kit::{Button, ButtonVariant, Checkbox, ControlSize, ScrollBar, TextInput};
use serde_json::Value;

use super::super::{
    Tab, Workspace, WorkspacePanel,
    view::{Choice, dropdown, empty, empty_card, font_text, rule, workspace_panel},
    workbench::{ProtocolDocKind, flow_sequence_card},
};
use crate::{
    icons,
    theme::{BOLD, MEDIUM, SEMIBOLD, Ui},
};

const FAULTS: [&str; 7] = [
    "Healthy sign-in",
    "Expired ID token",
    "Broken signature",
    "Missing email",
    "Wrong audience",
    "Unsigned token",
    "Token endpoint error",
];

const GRACE_PERIODS: [(&str, &str); 3] = [
    ("24h", "24 hours"),
    ("1h", "1 hour"),
    ("0s", "No grace period"),
];

const CERT_VALIDITIES: [(&str, &str); 5] = [
    ("standard", "Valid for 10 years"),
    ("expired", "Expired yesterday"),
    ("not_yet_valid", "Not valid until next year"),
    ("no_expiration", "No expiration"),
    ("zero_time", "No expiration (Go zero time)"),
];

impl Workspace {
    pub(in crate::workspace) fn oidc_inspector(&self, ui: &Ui, layer: &mut Vec<El>) -> El {
        let mut body = col().w_full().gap(16.0).pb(8.0);
        if let Some(latest) = self.oidc.inspections.first() {
            body = body.child(self.latest_oidc_flow_card(latest, ui));
            if self.oidc.inspections.len() > 1 {
                body = body.child(self.previous_oidc_flows_card(ui));
            }
        } else {
            body = body.child(self.oidc_empty_card(ui));
        }

        if !self.oidc.sessions.is_empty() {
            body = body.child(self.idp_sessions_card(ui));
        }
        if !self.oidc.holders.is_empty() {
            body = body.child(self.active_tokens_card(ui));
        }

        body = body.child(self.signing_keys_card(ui, layer));

        if let Some(dir) = self.directory()
            && let Some(seq) = flow_sequence_card(
                "oidc-sequence",
                "OIDC",
                &dir.environment.name,
                &self.oidc.flows,
                ui,
            )
        {
            body = body.child(seq);
        }

        if let Some(activity) = self.recent_activity_card(ui) {
            body = body.child(activity);
        }

        col()
            .key("oidc-scroll")
            .w_full()
            .min_h(0.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(body)
            .scroll_bar(&ui.k)
    }

    fn oidc_empty_card(&self, ui: &Ui) -> El {
        let k = &ui.k;
        let mut actions = row().gap(8.0).center_y().child(
            Button::new("Test with built-in RP")
                .variant(ButtonVariant::Contrast)
                .control_size(ControlSize::Regular)
                .disabled(self.busy || self.selected.is_none())
                .on_press(|s: &mut Workspace| s.run_oidc())
                .build(k)
                .key("empty-run-oidc"),
        );
        if self.directory().is_some() {
            actions = actions
                .child(
                    Button::new("Discovery JSON")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Regular)
                        .on_press(|s: &mut Workspace| {
                            s.open_protocol_doc(ProtocolDocKind::OidcDiscovery)
                        })
                        .build(k)
                        .key("oidc-discovery-json"),
                )
                .child(
                    Button::new("JWKS")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Regular)
                        .on_press(|s: &mut Workspace| {
                            s.open_protocol_doc(ProtocolDocKind::OidcJwks)
                        })
                        .build(k)
                        .key("oidc-jwks-json"),
                );
        }
        empty_card(
            "oidc-empty",
            "No OIDC flow recorded",
            "Run an OIDC sign-in for this environment, then return here to inspect the latest flow.",
            Some(actions),
            ui,
        )
    }

    fn latest_oidc_flow_card(&self, entry: &Value, ui: &Ui) -> El {
        let p = ui.p;
        let stage = text(entry, "Stage");
        let faults = text(entry, "Faults");
        let mut rows = vec![
            ("Updated", text(entry, "UpdatedAt"), false, None),
            ("Client ID", text(entry, "ClientID"), true, None),
            ("User", text(entry, "User"), false, None),
            ("Redirect URI", text(entry, "RedirectURI"), true, None),
            ("Scope", text(entry, "Scope"), true, None),
            (
                "PKCE",
                if entry["PKCE"].as_bool() == Some(true) {
                    "Used".into()
                } else {
                    "Not used".into()
                },
                false,
                None,
            ),
        ];
        if !faults.is_empty() {
            rows.push(("Faults applied", faults.clone(), false, Some(p.danger)));
        }

        let mut card = inspector_section("oidc-latest-flow", &stage, ui)
            .child(font_text(stage.clone(), 18.0, BOLD, p.strong, ui).key("flow-stage"))
            .child(details_grid(rows, ui));

        if !faults.is_empty() {
            card = card.child(
                font_text(
                    format!("Faults applied: {faults}"),
                    12.5,
                    MEDIUM,
                    p.danger,
                    ui,
                )
                .key("faults")
                .wrap(),
            );
        }

        let header = text(entry, "IDTokenHeader");
        if !header.is_empty() {
            card = card.child(payload_section(
                "copy-latest-jwt-header",
                "latest-jwt-header",
                "JWT header",
                "JWT header copied",
                header,
                ui,
            ));
        }

        let claims = text(entry, "Claims");
        if !claims.is_empty() {
            card = card.child(payload_section(
                "copy-latest-claims",
                "latest-claims",
                "Decoded ID token claims",
                "ID token claims copied",
                claims,
                ui,
            ));
        }

        let raw = text(entry, "IDToken");
        if !raw.is_empty() {
            let raw_for_lab = raw.clone();
            let raw_for_diff = raw.clone();
            card = card
                .child(
                    row()
                        .gap(8.0)
                        .center_y()
                        .child(
                            Button::new("Open in Lab")
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .on_press(move |s: &mut Workspace| {
                                    s.open_in_lab(raw_for_lab.clone())
                                })
                                .build(&ui.k)
                                .key("oidc-open-in-lab"),
                        )
                        .child(
                            Button::new("Pin to Diff")
                                .variant(ButtonVariant::Ghost)
                                .control_size(ControlSize::Small)
                                .on_press(move |s: &mut Workspace| {
                                    s.pin_to_lab_diff(raw_for_diff.clone(), true)
                                })
                                .build(&ui.k)
                                .key("oidc-pin-diff"),
                        ),
                )
                .child(payload_section(
                    "copy-latest-raw-id-token",
                    "latest-raw-id-token",
                    "Raw ID token",
                    "Raw ID token copied",
                    raw,
                    ui,
                ));
        }

        card
    }

    fn previous_oidc_flows_card(&self, ui: &Ui) -> El {
        let p = ui.p;
        let mut card = inspector_section("oidc-previous-flows", "Previous flows", ui)
            .child(font_text("Previous flows", 16.0, BOLD, p.strong, ui));

        for (index, entry) in self.oidc.inspections.iter().enumerate().skip(1) {
            let open = self.oidc.expanded_inspections.contains(&index);
            let faults = text(entry, "Faults");
            let summary = format!(
                "{} — {} — {}{}",
                text(entry, "UpdatedAt"),
                text(entry, "Stage"),
                text(entry, "User"),
                if faults.is_empty() {
                    String::new()
                } else {
                    format!(" · Faults: {faults}")
                }
            );
            let mut item = col().w_full().gap(10.0).child(disclosure_summary(
                format!("oidc-inspection-{index}"),
                summary,
                open,
                move |s: &mut Workspace| {
                    if !s.oidc.expanded_inspections.remove(&index) {
                        s.oidc.expanded_inspections.insert(index);
                    }
                },
                ui,
            ));
            if open {
                let mut rows = vec![
                    ("Client ID", text(entry, "ClientID"), true, None),
                    ("Redirect URI", text(entry, "RedirectURI"), true, None),
                    ("Scope", text(entry, "Scope"), true, None),
                    (
                        "PKCE",
                        if entry["PKCE"].as_bool() == Some(true) {
                            "Used".into()
                        } else {
                            "Not used".into()
                        },
                        false,
                        None,
                    ),
                ];
                if !faults.is_empty() {
                    rows.push(("Faults applied", faults, false, Some(p.danger)));
                }
                item = item.child(
                    col()
                        .w_full()
                        .pl(20.0)
                        .gap(10.0)
                        .child(details_grid(rows, ui)),
                );
                let claims = text(entry, "Claims");
                if !claims.is_empty() {
                    item = item.child(col().w_full().pl(20.0).child(payload_section(
                        format!("copy-flow-claims-{index}"),
                        format!("flow-claims-{index}"),
                        "Decoded ID token claims",
                        "Flow claims copied",
                        claims,
                        ui,
                    )));
                }
            }
            card = card.child(rule(p)).child(item);
        }

        card
    }

    fn idp_sessions_card(&self, ui: &Ui) -> El {
        let p = ui.p;
        let k = &ui.k;
        let backchannel = self
            .directory()
            .map(|directory| {
                directory
                    .environment
                    .settings
                    .oidc_backchannel_logout_uri
                    .trim()
                    .to_owned()
            })
            .unwrap_or_default();
        let mut hint = String::from(
            "Each browser that signs in to this environment over OIDC or SAML gets one session, and ID tokens carry its ID as sid. Ending a session signs that browser out: the chooser stops offering Reuse session and prompt=none returns login_required. Tokens already issued stay valid. Sessions are kept in memory, so restarting scimtest ends them.",
        );
        if !backchannel.is_empty() {
            hint.push_str(&format!(
                " Ending a session that issued ID tokens also POSTs a logout token to {backchannel}; Recent activity shows the app's response."
            ));
        }

        let mut table = col()
            .w_full()
            .child(table_header(
                &[
                    ("User", None),
                    ("Session ID (sid)", None),
                    ("Signed in", None),
                    ("Protocols", Some(120.0)),
                    ("", Some(115.0)),
                ],
                ui,
            ))
            .child(rule(p));

        for (index, session) in self.oidc.sessions.iter().enumerate() {
            let id = text(session, "session_id");
            let name = text(session, "user");
            let signed_in = format!(
                "{} · {}",
                text(session, "signed_in_at"),
                text(session, "authn_strength")
            );
            let protocols = join_strings(&session["protocols"]);
            let action = Button::new("End session")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(self.busy)
                .on_press(move |s: &mut Workspace| {
                    let id = id.clone();
                    s.identity_command(move |identity, environment| {
                        Ok(format!(
                            "Ended {} sessions",
                            identity.end_sessions(&environment, &id)?
                        ))
                    });
                })
                .build(k)
                .key(format!("end-session-{index}"))
                .label(format!("End {name}'s session"));

            let row_el = row()
                .key(format!("browser-session-{index}"))
                .role("group")
                .label(format!("{name}: {signed_in}"))
                .w_full()
                .px(10.0)
                .py(8.0)
                .gap(12.0)
                .center_y()
                .child(table_cell(name, false, None, p.text, ui))
                .child(table_cell(
                    text(session, "session_id"),
                    true,
                    None,
                    p.text,
                    ui,
                ))
                .child(table_cell(signed_in, false, None, p.text, ui))
                .child(table_cell(protocols, false, Some(120.0), p.muted, ui))
                .child(row().w(115.0).justify_end().child(action));

            table = table.child(row_el).child(rule(p));
        }

        inspector_section("oidc-idp-sessions", "IdP sessions", ui)
            .child(card_heading("IdP sessions", Some(hint), ui))
            .child(table)
            .child(
                row().w_full().child(
                    Button::new("End all sessions")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Regular)
                        .disabled(self.busy)
                        .on_press(|s: &mut Workspace| {
                            s.identity_command(|identity, id| {
                                Ok(format!(
                                    "Ended {} sessions",
                                    identity.end_sessions(&id, "")?
                                ))
                            })
                        })
                        .build(k)
                        .key("oidc-end-all"),
                ),
            )
    }

    fn active_tokens_card(&self, ui: &Ui) -> El {
        let p = ui.p;
        let k = &ui.k;
        let mut table = col()
            .w_full()
            .child(table_header(
                &[
                    ("User", None),
                    ("Refresh tokens", Some(120.0)),
                    ("Access tokens", Some(120.0)),
                    ("", Some(90.0)),
                ],
                ui,
            ))
            .child(rule(p));

        for (index, holder) in self.oidc.holders.iter().enumerate() {
            let user_id = text(holder, "user_id");
            let name = text(holder, "user");
            let refresh_count = holder["refresh_tokens"].to_string();
            let access_count = holder["access_tokens"].to_string();
            let action = Button::new("Revoke")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(self.busy)
                .on_press(move |s: &mut Workspace| {
                    let user_id = user_id.clone();
                    s.identity_command(move |identity, id| {
                        Ok(format!(
                            "Revoked {} tokens",
                            identity.revoke_tokens(&id, &user_id)?
                        ))
                    });
                })
                .build(k)
                .key(format!("revoke-user-{index}"))
                .label(format!("Revoke tokens for {name}"));

            let row_el = row()
                .key(format!("token-holder-{index}"))
                .role("group")
                .label(format!(
                    "{name}: {access_count} access tokens, {refresh_count} refresh tokens"
                ))
                .w_full()
                .px(10.0)
                .py(8.0)
                .gap(12.0)
                .center_y()
                .child(table_cell(name, false, None, p.text, ui))
                .child(table_cell(refresh_count, false, Some(120.0), p.text, ui))
                .child(table_cell(access_count, false, Some(120.0), p.text, ui))
                .child(row().w(90.0).justify_end().child(action));

            table = table.child(row_el).child(rule(p));
        }

        inspector_section("oidc-active-tokens", "Active tokens", ui)
            .child(card_heading(
                "Active tokens",
                Some("Revoking makes the next refresh fail with invalid_grant and userinfo fail with invalid_token, as if an administrator ended the grant.".into()),
                ui,
            ))
            .child(table)
            .child(
                row().w_full().child(
                    Button::new("Revoke all")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Regular)
                        .disabled(self.busy)
                        .on_press(|s: &mut Workspace| {
                            s.identity_command(|identity, id| {
                                Ok(format!(
                                    "Revoked {} tokens",
                                    identity.revoke_tokens(&id, "")?
                                ))
                            })
                        })
                        .build(k)
                        .key("oidc-revoke-all"),
                ),
            )
    }

    pub(in crate::workspace) fn signing_keys_card(&self, ui: &Ui, layer: &mut Vec<El>) -> El {
        let p = ui.p;
        let k = &ui.k;
        let mut table = col()
            .w_full()
            .child(table_header(
                &[
                    ("Key ID", Some(160.0)),
                    ("Status", None),
                    ("Created", Some(150.0)),
                    ("Certificate valid", None),
                    ("Copy", Some(140.0)),
                ],
                ui,
            ))
            .child(rule(p));

        for (index, key) in self.oidc.keys.iter().enumerate() {
            let status = if key.active {
                "Signing".into()
            } else {
                format!(
                    "Retired, published until {}",
                    key.published_until.as_deref().unwrap_or_default()
                )
            };
            let created = key
                .created_at
                .as_deref()
                .unwrap_or("Shared default key")
                .to_owned();
            let valid = format!("{} to {}", key.not_before, key.not_after);

            let mut copy_actions = row().w(140.0).gap(6.0).center_y().justify_end().child(
                Button::new("Key ID")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx({
                        let kid = key.kid.clone();
                        move |s: &mut Workspace, tx: &mut Tx| {
                            tx.copy(kid.clone());
                            s.message = "Key ID copied".into();
                            s.failed = false;
                        }
                    })
                    .build(k)
                    .key(format!("copy-key-id-{index}"))
                    .label(format!("Copy key ID {}", key.kid)),
            );
            if !key.certificate_pem.is_empty() {
                let pem = key.certificate_pem.clone();
                copy_actions = copy_actions.child(
                    Button::new("Cert PEM")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut Workspace, tx: &mut Tx| {
                            tx.copy(pem.clone());
                            s.message = "Certificate PEM copied".into();
                            s.failed = false;
                        })
                        .build(k)
                        .key(format!("copy-certificate-{index}"))
                        .label(format!("Copy certificate PEM for {}", key.kid)),
                );
            }

            let row_el = row()
                .key(key.kid.clone())
                .role("group")
                .label(format!("Signing key {}: {status}. Valid {valid}", key.kid))
                .w_full()
                .px(10.0)
                .py(8.0)
                .gap(12.0)
                .center_y()
                .child(table_cell(key.kid.clone(), true, Some(160.0), p.text, ui))
                .child(table_cell(status, false, None, p.text, ui))
                .child(table_cell(
                    created,
                    key.created_at.is_some(),
                    Some(150.0),
                    p.text,
                    ui,
                ))
                .child(table_cell(valid, true, None, p.muted, ui))
                .child(copy_actions);

            table = table.child(row_el).child(rule(p));
        }

        let grace_value = if self.oidc.rotate_grace.is_empty() {
            "24h"
        } else {
            self.oidc.rotate_grace
        };
        let grace_label = GRACE_PERIODS
            .iter()
            .find(|(value, _)| *value == grace_value)
            .map(|(_, label)| *label)
            .unwrap_or("24 hours");
        let grace_choices = GRACE_PERIODS
            .iter()
            .map(|(value, label)| {
                let value = *value;
                Choice::new(*label, move |s: &mut Workspace| s.oidc.rotate_grace = value)
                    .checked(grace_value == value)
            })
            .collect();

        let validity_value = if self.oidc.rotate_validity.is_empty() {
            "standard"
        } else {
            self.oidc.rotate_validity
        };
        let validity_label = CERT_VALIDITIES
            .iter()
            .find(|(value, _)| *value == validity_value)
            .map(|(_, label)| *label)
            .unwrap_or("Valid for 10 years");
        let validity_choices = CERT_VALIDITIES
            .iter()
            .map(|(value, label)| {
                let value = *value;
                Choice::new(*label, move |s: &mut Workspace| {
                    s.oidc.rotate_validity = value
                })
                .checked(validity_value == value)
            })
            .collect();

        let rotate_form = row()
            .w_full()
            .gap(12.0)
            .items_end()
            .flex_wrap()
            .child(
                col()
                    .gap(5.0)
                    .child(font_text(
                        "Keep the old key published for",
                        12.0,
                        SEMIBOLD,
                        p.muted,
                        ui,
                    ))
                    .child(dropdown(
                        self,
                        "rotate-grace",
                        grace_label,
                        Some(180.0),
                        self.busy,
                        grace_choices,
                        ui,
                        layer,
                    )),
            )
            .child(
                col()
                    .gap(5.0)
                    .child(font_text("New certificate", 12.0, SEMIBOLD, p.muted, ui))
                    .child(dropdown(
                        self,
                        "rotate-validity",
                        validity_label,
                        Some(240.0),
                        self.busy,
                        validity_choices,
                        ui,
                        layer,
                    )),
            )
            .child(
                Button::new("Rotate signing key")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Large)
                    .disabled(self.busy || self.selected.is_none())
                    .on_press(move |s: &mut Workspace| {
                        let store = s.store.clone();
                        let grace = grace_value;
                        let validity = validity_value;
                        s.identity_command(move |_, id| {
                            store.rotate_signing_key(
                                &id,
                                scimtest_core::signing::parse_grace(grace)?,
                                scimtest_core::signing::CertificateValidity::parse(validity)?,
                            )?;
                            Ok("Signing key rotated".into())
                        });
                    })
                    .build(k)
                    .key("rotate-key"),
            );

        inspector_section("signing-keys", "Signing keys", ui)
            .child(card_heading(
                "Signing keys",
                Some("The JWKS and SAML metadata publish these keys. Rotating signs new tokens and assertions with a new key and keeps the old key published for the grace period, so you can test how your app refetches keys and replaces a pinned certificate. An expired, not-yet-valid, or no-expiration certificate tests whether your app checks certificate dates; the new key still signs correctly. No expiration uses 9999-12-31, the RFC 5280 value; Go zero time uses 0001-01-01, what a Go issuer that never sets the date produces.".into()),
                ui,
            ))
            .child(table)
            .child(rotate_form)
    }

    pub(in crate::workspace) fn recent_activity_card(&self, ui: &Ui) -> Option<El> {
        if self.oidc.flows.is_empty() {
            return None;
        }
        let p = ui.p;
        let hint = format!(
            "Every flow hop for this environment, including failures. Newest first; the last {} entries are kept. Select an entry to show its full detail.",
            self.oidc.flows.len()
        );
        let mut table = col()
            .w_full()
            .child(table_header(
                &[
                    ("Time", Some(170.0)),
                    ("Step", Some(130.0)),
                    ("Outcome", Some(75.0)),
                    ("User", Some(140.0)),
                    ("Detail", None),
                ],
                ui,
            ))
            .child(rule(p));

        for (index, event) in self.oidc.flows.iter().enumerate() {
            let failed = event["Outcome"] != "ok";
            let open = self.oidc.expanded_flows.contains(&index);
            let time = text(event, "Time");
            let step = format!("{} {}", text(event, "Protocol"), text(event, "Stage"));
            let outcome = if failed { "Failed" } else { "OK" };
            let user = text(event, "User");
            let detail = text(event, "Detail");
            let row_bg = if failed {
                p.danger_soft
            } else {
                Color::TRANSPARENT
            };

            let summary_row = row()
                .key(format!("oidc-flow-{index}"))
                .role("button")
                .label(format!("{step} for {user}: {outcome}. {time}. {detail}"))
                .expanded(open)
                .focusable(true)
                .w_full()
                .px(10.0)
                .py(7.0)
                .gap(12.0)
                .center_y()
                .fill(row_bg)
                .hover(p.hover_row)
                .cursor(Cursor::Pointer)
                .on_press(move |s: &mut Workspace| {
                    if !s.oidc.expanded_flows.remove(&index) {
                        s.oidc.expanded_flows.insert(index);
                    }
                })
                .child(table_cell(time, true, Some(170.0), p.text, ui))
                .child(table_cell(step, true, Some(130.0), p.text, ui))
                .child(
                    font_text(
                        outcome,
                        12.5,
                        if failed { SEMIBOLD } else { 400.0 },
                        if failed { p.danger } else { p.success },
                        ui,
                    )
                    .w(75.0),
                )
                .child(table_cell(user, false, Some(140.0), p.text, ui))
                .child(
                    row()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(8.0)
                        .center_y()
                        .child(
                            font_text(detail.clone(), 12.5, 400.0, p.text, ui)
                                .grow(1.0)
                                .min_w(0.0)
                                .truncate(),
                        )
                        .child(
                            icon(
                                if open {
                                    &icons::CHEVRON_DOWN
                                } else {
                                    &icons::CHEVRON_RIGHT
                                },
                                12.0,
                            )
                            .color(p.muted),
                        ),
                );

            table = table.child(summary_row);
            if open {
                table = table.child(
                    row()
                        .key(format!("oidc-flow-detail-{index}"))
                        .w_full()
                        .px(10.0)
                        .py(10.0)
                        .fill(row_bg)
                        .child(font_text(detail, 12.5, 400.0, p.text, ui).w_full().wrap()),
                );
            }
            table = table.child(rule(p));
        }

        Some(
            inspector_section("recent-activity", "Recent activity", ui)
                .child(card_heading("Recent activity", Some(hint), ui))
                .child(table),
        )
    }

    /// In-shell OIDC Playground panel (`WorkspacePanel::OidcPlayground`).
    pub(crate) fn oidc_playground_panel(&self, ui: &Ui, layer: &mut Vec<El>) -> El {
        let p = ui.p;
        let k = &ui.k;
        let env_name = self
            .directory()
            .map(|directory| directory.environment.name.clone())
            .unwrap_or_else(|| "Environment".into());
        let lede = format!("{env_name} — built-in relying party");

        let header_actions = row()
            .gap(8.0)
            .center_y()
            .child(
                Button::new("Run again")
                    .variant(ButtonVariant::Contrast)
                    .control_size(ControlSize::Regular)
                    .disabled(self.busy || self.selected.is_none())
                    .on_press(|s: &mut Workspace| s.run_oidc())
                    .build(k)
                    .key("playground-run-again"),
            )
            .child(
                Button::new("Flow inspector")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Regular)
                    .disabled(self.busy)
                    .on_press(|s: &mut Workspace| s.close_panel())
                    .build(k)
                    .key("playground-flow-inspector"),
            )
            .child(
                Button::new("Fault Injection")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Regular)
                    .disabled(self.busy)
                    .on_press(|s: &mut Workspace| s.show_tab(Tab::Resilience))
                    .build(k)
                    .key("playground-fault-injection"),
            )
            .child(
                Button::new("Traffic")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Regular)
                    .disabled(self.busy)
                    .on_press(|s: &mut Workspace| s.show_tab(Tab::Traffic))
                    .build(k)
                    .key("playground-traffic"),
            );

        let mut content = col()
            .w_full()
            .gap(16.0)
            .padding(20.0)
            .child(self.playground_controls_card(ui, layer));

        if let Some(result) = &self.oidc.result {
            content = self.append_playground_results(content, result, ui);
        } else {
            content = content.child(
                inspector_section("playground-waiting", "Playground results", ui).child(empty(
                    "Choose an account and click Run sign-in to exercise the authorization code, token, and userinfo endpoints.",
                    ui,
                )),
            );
        }

        let scroll = col()
            .key("oidc-playground-scroll")
            .w_full()
            .shrink()
            .min_h(0.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(content)
            .scroll_bar(k);

        workspace_panel(
            "oidc-playground-panel",
            "OIDC playground",
            lede,
            Some(header_actions),
            |s| s.close_panel(),
            scroll.fill(p.canvas),
            ui,
        )
    }

    fn playground_controls_card(&self, ui: &Ui, layer: &mut Vec<El>) -> El {
        let p = ui.p;
        let k = &ui.k;
        let identifier_mode = self
            .directory()
            .is_some_and(|directory| directory.environment.settings.chooser_mode == "identifier");
        let users = self.active_users();
        let selected_user = users
            .iter()
            .find(|user| self.oidc.user == user.id)
            .or_else(|| users.first());
        let user_label = selected_user
            .map(|user| format!("{} {}", user.fields.given_name, user.fields.family_name))
            .unwrap_or_else(|| "Choose account".into());
        let selected_id = selected_user
            .map(|user| user.id.clone())
            .unwrap_or_default();
        let accounts = users
            .iter()
            .map(|user| {
                let id = user.id.clone();
                Choice::new(
                    format!(
                        "{} {} · {}",
                        user.fields.given_name, user.fields.family_name, user.fields.email
                    ),
                    move |s: &mut Workspace| s.oidc.user = id.clone(),
                )
                .checked(user.id == selected_id)
            })
            .collect();

        let faults = FAULTS
            .into_iter()
            .map(|label| {
                let value = if label == "Healthy sign-in" {
                    ""
                } else {
                    label
                };
                Choice::new(label, move |s: &mut Workspace| s.oidc.fault = value)
                    .checked(self.oidc.fault == value)
            })
            .collect();

        let account_control = if identifier_mode {
            col()
                .gap(5.0)
                .w(240.0)
                .child(font_text("Login identifier", 12.0, SEMIBOLD, p.muted, ui))
                .child(
                    TextInput::new(&self.oidc.login_identifier)
                        .label("Login identifier")
                        .placeholder("Email or username")
                        .width(None)
                        .on_edit(login_identifier_edit)
                        .build(k)
                        .key("oidc-login-identifier"),
                )
        } else {
            col()
                .gap(5.0)
                .child(font_text("User", 12.0, SEMIBOLD, p.muted, ui))
                .child(dropdown(
                    self,
                    "oidc-account",
                    user_label,
                    Some(220.0),
                    self.busy,
                    accounts,
                    ui,
                    layer,
                ))
        };

        let controls = row()
            .w_full()
            .gap(12.0)
            .items_end()
            .flex_wrap()
            .child(account_control)
            .child(
                col()
                    .gap(5.0)
                    .child(font_text("Method", 12.0, SEMIBOLD, p.muted, ui))
                    .child(
                        Button::new(if self.oidc.mfa {
                            "Password + MFA"
                        } else {
                            "Password"
                        })
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Large)
                        .disabled(self.busy)
                        .on_press(|s: &mut Workspace| s.oidc.mfa = !s.oidc.mfa)
                        .build(k)
                        .key("oidc-method"),
                    ),
            )
            .child(
                col()
                    .gap(5.0)
                    .child(font_text("Fault", 12.0, SEMIBOLD, p.muted, ui))
                    .child(dropdown(
                        self,
                        "oidc-fault",
                        if self.oidc.fault.is_empty() {
                            "Healthy sign-in"
                        } else {
                            self.oidc.fault
                        },
                        Some(190.0),
                        self.busy,
                        faults,
                        ui,
                        layer,
                    )),
            )
            .child(
                row().pb(6.0).child(
                    Checkbox::new(self.oidc.refresh)
                        .label("offline_access / refresh")
                        .disabled(self.busy)
                        .on_toggle(|s: &mut Workspace| s.oidc.refresh = !s.oidc.refresh)
                        .build(k)
                        .key("oidc-refresh-toggle"),
                ),
            )
            .child(
                Button::new(if self.busy {
                    "Running…"
                } else {
                    "Run sign-in"
                })
                .variant(ButtonVariant::Contrast)
                .control_size(ControlSize::Large)
                .disabled(self.busy || self.selected.is_none())
                .on_press(|s: &mut Workspace| s.run_oidc())
                .build(k)
                .key("playground-run-sign-in"),
            );

        inspector_section("playground-controls", "Sign-in options", ui)
            .child(font_text("Sign-in options", 15.0, SEMIBOLD, p.strong, ui))
            .child(controls)
    }

    fn append_playground_results(&self, mut content: El, result: &Value, ui: &Ui) -> El {
        let p = ui.p;
        let k = &ui.k;

        if let Some(error) = result.get("error").and_then(Value::as_str) {
            let actions = row()
                .gap(8.0)
                .child(
                    Button::new("Set up OIDC")
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Regular)
                        .on_press(|s: &mut Workspace| {
                            s.open_panel(WorkspacePanel::EnvironmentSetup)
                        })
                        .build(k)
                        .key("playground-setup-oidc"),
                )
                .child(
                    Button::new("Flow inspector")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Regular)
                        .on_press(|s: &mut Workspace| s.close_panel())
                        .build(k)
                        .key("playground-error-inspector"),
                );
            content = content.child(empty_card(
                "playground-error",
                "Flow did not complete",
                error,
                Some(actions),
                ui,
            ));
        }

        let refreshed = result.get("refresh_status").is_some();
        if refreshed {
            let scope = result["refresh_scope"]
                .as_str()
                .filter(|s| !s.is_empty())
                .unwrap_or("original grant");
            content = content.child(
                inspector_section("playground-refresh-request", "Refresh request", ui)
                    .child(font_text("Refresh request", 16.0, BOLD, p.strong, ui))
                    .child(details_grid(
                        vec![
                            ("Grant type", "refresh_token".into(), true, None),
                            ("Scope", scope.into(), true, None),
                        ],
                        ui,
                    )),
            );
        } else if result.get("code").is_some() {
            let echoed = if text(result, "state").is_empty() {
                "No"
            } else {
                "Yes"
            };
            content = content.child(
                inspector_section("playground-auth-response", "Authorization response", ui)
                    .child(font_text(
                        "Authorization response",
                        16.0,
                        BOLD,
                        p.strong,
                        ui,
                    ))
                    .child(details_grid(
                        vec![
                            ("Code", text(result, "code"), true, None),
                            ("State echoed", echoed.into(), false, None),
                        ],
                        ui,
                    )),
            );
        }

        let (token_status, token_body) = if refreshed {
            (&result["refresh_status"], &result["refresh"])
        } else {
            (&result["token_status"], &result["token"])
        };
        if !token_body.is_null() {
            let pretty = pretty_json(token_body);
            let copy_val = pretty.clone();
            content = content.child(
                inspector_section("playground-token-response", "Token response", ui)
                    .child(
                        row()
                            .w_full()
                            .gap(12.0)
                            .center_y()
                            .child(
                                row()
                                    .grow(1.0)
                                    .min_w(0.0)
                                    .gap(8.0)
                                    .center_y()
                                    .child(font_text("Token response", 16.0, BOLD, p.strong, ui))
                                    .child(font_text(
                                        format!("HTTP {token_status}"),
                                        12.5,
                                        400.0,
                                        p.muted,
                                        ui,
                                    )),
                            )
                            .child(copy_outline_button(
                                "copy-playground-token",
                                "Token response copied",
                                copy_val,
                                ui,
                            )),
                    )
                    .child(payload_box("playground-token-body", pretty, ui)),
            );
        }

        let id_claims = if refreshed && result.get("refreshed_id_token_claims").is_some() {
            &result["refreshed_id_token_claims"]
        } else {
            &result["id_token_claims"]
        };
        if !id_claims.is_null() {
            let raw_id_token = if refreshed {
                result["refresh"]["id_token"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| result["token"]["id_token"].as_str().unwrap_or_default())
            } else {
                result["token"]["id_token"].as_str().unwrap_or_default()
            };
            let mut id_card = inspector_section("playground-id-token", "Decoded ID token", ui)
                .child(font_text("Decoded ID token", 16.0, BOLD, p.strong, ui));
            if self.oidc_refresh_diff.is_some() {
                id_card = id_card.child(
                    col()
                        .key("playground-refresh-diff")
                        .w_full()
                        .h(260.0)
                        .radius(8.0)
                        .border(1.0, p.line)
                        .fill(p.card)
                        .child(
                            rune_kit::diff::DiffView::new(
                                |s: &Workspace| {
                                    s.oidc_refresh_diff
                                        .as_ref()
                                        .expect("oidc_refresh_diff present")
                                },
                                |s: &mut Workspace| {
                                    s.oidc_refresh_diff
                                        .as_mut()
                                        .expect("oidc_refresh_diff present")
                                },
                            )
                            .key("playground-refresh-diff-view")
                            .build(self, &ui.k),
                        ),
                );
            }
            if !result["id_token_header"].is_null() {
                id_card = id_card.child(payload_section(
                    "copy-playground-id-header",
                    "playground-id-header",
                    "Header",
                    "ID token header copied",
                    pretty_json(&result["id_token_header"]),
                    ui,
                ));
            }
            id_card = id_card.child(payload_section(
                "copy-playground-id-claims",
                "playground-id-claims",
                "Claims",
                "ID token claims copied",
                pretty_json(id_claims),
                ui,
            ));
            if let Some(previous) = result
                .get("previous_id_token_claims")
                .filter(|v| !v.is_null())
            {
                id_card = id_card.child(disclosure_summary(
                    "toggle-previous-claims",
                    "Claims before this refresh",
                    self.oidc.previous_claims_open,
                    |s: &mut Workspace| s.oidc.previous_claims_open = !s.oidc.previous_claims_open,
                    ui,
                ));
                if self.oidc.previous_claims_open {
                    id_card = id_card.child(payload_box(
                        "previous-id-token-claims",
                        pretty_json(previous),
                        ui,
                    ));
                }
            }
            if !raw_id_token.is_empty() {
                id_card = id_card.child(payload_section(
                    "copy-playground-id-raw",
                    "playground-id-raw",
                    "Raw (compact)",
                    "Raw ID token copied",
                    raw_id_token.to_owned(),
                    ui,
                ));
            }
            content = content.child(id_card);
        }

        if let Some(access_claims) = result.get("access_token_claims").filter(|v| !v.is_null()) {
            let mut at_card =
                inspector_section("playground-access-token", "Decoded access token", ui)
                    .child(font_text("Decoded access token", 16.0, BOLD, p.strong, ui));
            if !result["access_token_header"].is_null() {
                at_card = at_card.child(payload_section(
                    "copy-playground-at-header",
                    "playground-at-header",
                    "Header",
                    "Access token header copied",
                    pretty_json(&result["access_token_header"]),
                    ui,
                ));
            }
            at_card = at_card.child(payload_section(
                "copy-playground-at-claims",
                "playground-at-claims",
                "Claims",
                "Access token claims copied",
                pretty_json(access_claims),
                ui,
            ));
            content = content.child(at_card);
        }

        if let Some(userinfo) = result.get("userinfo").filter(|v| !v.is_null()) {
            let pretty = pretty_json(userinfo);
            let copy_val = pretty.clone();
            content = content.child(
                inspector_section("playground-userinfo", "Userinfo", ui)
                    .child(
                        row()
                            .w_full()
                            .gap(12.0)
                            .center_y()
                            .child(
                                font_text("Userinfo", 16.0, BOLD, p.strong, ui)
                                    .grow(1.0)
                                    .min_w(0.0),
                            )
                            .child(copy_outline_button(
                                "copy-playground-userinfo",
                                "Userinfo copied",
                                copy_val,
                                ui,
                            )),
                    )
                    .child(payload_box("playground-userinfo-body", pretty, ui)),
            );
        }

        if result.get("token").is_some_and(|v| !v.is_null()) && result.get("error").is_none() {
            content = content.child(
                inspector_section("playground-refresh-tokens", "Refresh tokens", ui)
                    .child(card_heading(
                        "Refresh tokens",
                        Some("Redeems the refresh token above. The response carries a replacement, and the old token stops working. Leave scope empty to keep the original grant, or name a subset to narrow it.".into()),
                        ui,
                    ))
                    .child(
                        row()
                            .w_full()
                            .gap(12.0)
                            .items_end()
                            .child(
                                col()
                                    .grow(1.0)
                                    .min_w(0.0)
                                    .gap(5.0)
                                    .child(font_text("Scope", 12.0, SEMIBOLD, p.muted, ui))
                                    .child(
                                        TextInput::new(&self.oidc.refresh_scope)
                                            .label("Scope")
                                            .placeholder("openid email")
                                            .width(None)
                                            .on_edit(refresh_scope_edit)
                                            .build(k)
                                            .key("refresh-scope-input"),
                                    ),
                            )
                            .child(
                                Button::new("Refresh tokens")
                                    .variant(ButtonVariant::Contrast)
                                    .control_size(ControlSize::Large)
                                    .disabled(self.busy || self.selected.is_none())
                                    .on_press(|s: &mut Workspace| s.run_oidc_refresh())
                                    .build(k)
                                    .key("playground-refresh-tokens-btn"),
                            ),
                    ),
            );
        }

        content
    }

    /// The selected environment's active users, the accounts a sign-in can run as.
    pub(in crate::workspace) fn active_users(&self) -> Vec<scimtest_core::model::User> {
        self.directory()
            .map(|directory| {
                directory
                    .projected_users()
                    .into_iter()
                    .filter(|user| user.fields.active && !user.deleted)
                    .collect()
            })
            .unwrap_or_default()
    }
}

fn login_identifier_edit(s: &mut Workspace) -> &mut TextEdit {
    &mut s.oidc.login_identifier
}

fn refresh_scope_edit(s: &mut Workspace) -> &mut TextEdit {
    &mut s.oidc.refresh_scope
}

fn pretty_json(value: &Value) -> String {
    serde_json::to_string_pretty(value).unwrap_or_default()
}

pub(in crate::workspace) fn join_strings(value: &Value) -> String {
    value
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default()
}

/// The string field `name` of `value`, or nothing.
pub(in crate::workspace) fn text(value: &Value, name: &str) -> String {
    value[name].as_str().unwrap_or_default().into()
}

/// Opens `url` in the browser, reporting a link Rune refuses.
pub(in crate::workspace) fn open(s: &mut Workspace, tx: &mut Tx, url: &str) {
    if let Err(error) = tx.open_url(url) {
        s.fail(error.to_string());
    }
}

pub(in crate::workspace) fn inspector_section(
    key: impl Into<String>,
    label: impl Into<String>,
    ui: &Ui,
) -> El {
    let p = ui.p;
    col()
        .key(key.into())
        .role("group")
        .label(label.into())
        .w_full()
        .gap(12.0)
        .padding(20.0)
        .radius(11.0)
        .continuous_corners()
        .border(1.0, p.line)
        .fill(p.card)
        .shadow(
            1.0,
            3.0,
            Color::BLACK.alpha(if ui.dark { 0.22 } else { 0.05 }),
        )
}

pub(in crate::workspace) fn card_heading(title: &str, hint: Option<String>, ui: &Ui) -> El {
    let p = ui.p;
    let mut heading = col()
        .w_full()
        .gap(6.0)
        .child(font_text(title, 16.0, BOLD, p.strong, ui));
    if let Some(hint) = hint {
        heading = heading.child(font_text(hint, 13.0, 400.0, p.muted, ui).wrap());
    }
    heading
}

pub(in crate::workspace) fn details_grid(
    rows: Vec<(&str, String, bool, Option<Color>)>,
    ui: &Ui,
) -> El {
    let p = ui.p;
    let mut grid = col().w_full().gap(10.0);
    for (label, value, mono, color) in rows {
        let value_style = if mono {
            ui.mono(12.5, 400.0)
        } else {
            ui.font(13.0, 400.0)
        };
        grid = grid.child(
            row()
                .w_full()
                .gap(12.0)
                .items_start()
                .child(font_text(label, 13.0, SEMIBOLD, p.muted, ui).w(120.0))
                .child(
                    label_text(value)
                        .font(value_style)
                        .color(color.unwrap_or(p.text))
                        .grow(1.0)
                        .min_w(0.0)
                        .wrap_anywhere(),
                ),
        );
    }
    grid
}

pub(in crate::workspace) fn copy_outline_button(
    key: impl Into<String>,
    toast: &'static str,
    value: String,
    ui: &Ui,
) -> El {
    Button::new("Copy")
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut Workspace, tx: &mut Tx| {
            tx.copy(value.clone());
            s.message = toast.into();
            s.failed = false;
        })
        .build(&ui.k)
        .key(key.into())
}

pub(in crate::workspace) fn payload_box(key: impl Into<String>, payload: String, ui: &Ui) -> El {
    let p = ui.p;
    el().key(key.into())
        .w_full()
        .padding(14.0)
        .radius(7.0)
        .border(1.0, p.line)
        .fill(p.code_bg)
        .child(
            label_text(payload)
                .key("payload")
                .font(ui.mono(12.0, 400.0).lh(18.0))
                .color(p.code_text)
                .selectable(true)
                .w_full()
                .wrap_anywhere(),
        )
}

pub(in crate::workspace) fn payload_section(
    copy_key: impl Into<String>,
    box_key: impl Into<String>,
    title: &str,
    toast: &'static str,
    payload: String,
    ui: &Ui,
) -> El {
    let p = ui.p;
    let copy_value = payload.clone();
    col()
        .key(title.to_owned())
        .role("group")
        .label(title.to_owned())
        .w_full()
        .gap(8.0)
        .pt(4.0)
        .child(
            row()
                .w_full()
                .gap(10.0)
                .center_y()
                .child(
                    font_text(title, 14.0, SEMIBOLD, p.strong, ui)
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(copy_outline_button(copy_key, toast, copy_value, ui)),
        )
        .child(payload_box(box_key, payload, ui))
}

pub(in crate::workspace) fn disclosure_summary(
    key: impl Into<String>,
    summary: impl Into<String>,
    open: bool,
    on_toggle: impl Fn(&mut Workspace) + 'static,
    ui: &Ui,
) -> El {
    let p = ui.p;
    let summary = summary.into();
    row()
        .key(key.into())
        .role("button")
        .label(summary.clone())
        .expanded(open)
        .focusable(true)
        .w_full()
        .gap(8.0)
        .py(4.0)
        .center_y()
        .cursor(Cursor::Pointer)
        .hover(p.hover_row)
        .on_press(on_toggle)
        .child(
            icon(
                if open {
                    &icons::CHEVRON_DOWN
                } else {
                    &icons::CHEVRON_RIGHT
                },
                12.0,
            )
            .color(p.accent),
        )
        .child(
            font_text(summary, 13.0, MEDIUM, p.text, ui)
                .grow(1.0)
                .min_w(0.0)
                .wrap(),
        )
}

pub(in crate::workspace) fn table_header(columns: &[(&str, Option<f32>)], ui: &Ui) -> El {
    let mut header = row().w_full().px(10.0).py(6.0).gap(12.0).center_y();
    for (label, width) in columns {
        let cell = font_text(*label, 12.0, SEMIBOLD, ui.p.muted, ui);
        header = header.child(match width {
            Some(width) => cell.w(*width),
            None => cell.grow(1.0).min_w(0.0),
        });
    }
    header
}

pub(in crate::workspace) fn table_cell(
    value: impl Into<String>,
    mono: bool,
    width: Option<f32>,
    color: Color,
    ui: &Ui,
) -> El {
    let style = if mono {
        ui.mono(12.0, 400.0)
    } else {
        ui.font(12.5, 400.0)
    };
    let cell = label_text(value.into())
        .font(style)
        .color(color)
        .wrap_anywhere();
    match width {
        Some(width) => cell.w(width),
        None => cell.grow(1.0).min_w(0.0),
    }
}
