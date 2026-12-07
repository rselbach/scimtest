use rune::{El, ScrollSpec, Tx, col, row};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar};
use serde_json::Value;

use super::{
    super::{
        Workspace,
        oidc::view::{
            card_heading, details_grid, disclosure_summary, inspector_section, join_strings, open,
            payload_section, table_cell, table_header, text,
        },
        view::{Choice, copy_button, dropdown, empty_card, font_text, rule},
        workbench::{ProtocolDocKind, flow_sequence_card},
    },
    fault,
};
use crate::theme::{BOLD, MEDIUM, SEMIBOLD, Ui};

const FAULTS: [&str; 13] = [
    "Healthy sign-in",
    "Expired assertion",
    "Broken signature",
    "Authentication failed",
    "Wrong issuer",
    "Wrong audience",
    "Wrong destination",
    "Wrong recipient",
    "Mismatched request",
    "Replayed assertion",
    "Assertion wrapping",
    "Response wrapping",
    "NameID comment",
];

impl Workspace {
    pub(in crate::workspace) fn saml_inspector(&self, ui: &Ui, layer: &mut Vec<El>) -> El {
        let mut body = col()
            .w_full()
            .gap(16.0)
            .pb(8.0)
            .child(self.saml_controls_card(ui, layer));

        if let Some(latest) = self.saml.inspections.first() {
            body = body.child(self.latest_saml_response_card(latest, ui));
            if self.saml.inspections.len() > 1 {
                body = body.child(self.previous_saml_responses_card(ui));
            }
        } else {
            body = body.child(self.saml_empty_card(ui));
        }

        if let Some(sessions) = self.saml_sessions_card(ui, layer) {
            body = body.child(sessions);
        }
        if !self.saml.logouts.is_empty() {
            body = body.child(self.saml_logouts_card(ui));
        }

        body = body.child(self.signing_keys_card(ui, layer));

        if let Some(dir) = self.directory()
            && let Some(seq) = flow_sequence_card(
                "saml-sequence",
                "SAML",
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
            .key("saml-scroll")
            .w_full()
            .min_h(0.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(body)
            .scroll_bar(&ui.k)
    }

    fn saml_controls_card(&self, ui: &Ui, layer: &mut Vec<El>) -> El {
        let p = ui.p;
        let k = &ui.k;
        let users = self.active_users();
        let user = users
            .iter()
            .find(|user| user.id == self.saml.user)
            .or_else(|| users.first());
        let label = user
            .map(|user| format!("{} {}", user.fields.given_name, user.fields.family_name))
            .unwrap_or_else(|| "Choose account".into());
        let selected = user.map(|user| user.id.clone()).unwrap_or_default();
        let accounts = users
            .iter()
            .map(|user| {
                let id = user.id.clone();
                Choice::new(
                    format!(
                        "{} {} · {}",
                        user.fields.given_name, user.fields.family_name, user.fields.email
                    ),
                    move |s: &mut Workspace| s.saml.user = id.clone(),
                )
                .checked(user.id == selected)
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
                Choice::new(label, move |s: &mut Workspace| s.saml.fault = value)
                    .checked(self.saml.fault == value)
            })
            .collect();
        let selected_fault = fault(self.saml.fault);

        let mut controls = row()
            .w_full()
            .gap(8.0)
            .center_y()
            .flex_wrap()
            .child(dropdown(
                self,
                "saml-account",
                label,
                Some(200.0),
                self.busy,
                accounts,
                ui,
                layer,
            ))
            .child(dropdown(
                self,
                "saml-fault",
                if self.saml.fault.is_empty() {
                    "Healthy sign-in"
                } else {
                    self.saml.fault
                },
                Some(190.0),
                self.busy,
                faults,
                ui,
                layer,
            ))
            .child(
                Button::new(if self.saml.mfa {
                    "Password + MFA"
                } else {
                    "Password"
                })
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Large)
                .disabled(self.busy)
                .on_press(|s: &mut Workspace| s.saml.mfa = !s.saml.mfa)
                .build(k)
                .key("saml-strength"),
            )
            .child(
                Button::new("Arm fault")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Large)
                    .disabled(self.busy || selected_fault.is_none())
                    .on_press(move |s: &mut Workspace| {
                        if let Some(faults) = selected_fault.clone() {
                            s.identity_command(move |identity, id| {
                                identity.arm_faults(&id, faults)?;
                                Ok("Fault armed for the next sign-in".into())
                            });
                        }
                    })
                    .build(k)
                    .key("saml-arm-fault"),
            );

        if let Some(directory) = self.directory() {
            let base = self.effective_base_url();
            let metadata = format!("{base}/saml/{}/metadata", directory.environment.slug);
            let sign_in = format!("{base}/saml/{}/sso", directory.environment.slug);
            controls = controls
                .child(copy_button(
                    "copy-saml-metadata",
                    "Copy metadata URL",
                    metadata.clone(),
                    ui,
                ))
                .child(
                    Button::new("Metadata XML")
                        .variant(ButtonVariant::Ghost)
                        .on_press(|s: &mut Workspace| {
                            s.open_protocol_doc(ProtocolDocKind::SamlMetadata)
                        })
                        .build(k)
                        .key("saml-metadata-link"),
                )
                .child(
                    Button::new("Test sign-in")
                        .variant(ButtonVariant::Ghost)
                        .on_press_tx(move |s: &mut Workspace, tx: &mut Tx| open(s, tx, &sign_in))
                        .build(k)
                        .key("saml-controls-open-sign-in"),
                );
        }

        inspector_section("saml-controls", "SAML sign-in options", ui)
            .padding(14.0)
            .child(font_text("Sign-in options", 13.0, SEMIBOLD, p.strong, ui))
            .child(controls)
    }

    fn saml_empty_card(&self, ui: &Ui) -> El {
        let k = &ui.k;
        let mut actions = row().gap(8.0).center_y();
        if let Some(directory) = self.directory() {
            let base = self.effective_base_url();
            let sign_in = format!("{base}/saml/{}/sso", directory.environment.slug);
            actions = actions
                .child(
                    Button::new("Test sign-in")
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Regular)
                        .on_press_tx(move |s: &mut Workspace, tx: &mut Tx| open(s, tx, &sign_in))
                        .build(k)
                        .key("saml-open-sign-in"),
                )
                .child(
                    Button::new("Metadata XML")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Regular)
                        .on_press(|s: &mut Workspace| {
                            s.open_protocol_doc(ProtocolDocKind::SamlMetadata)
                        })
                        .build(k)
                        .key("saml-download-metadata"),
                );
        } else {
            actions = actions.child(
                Button::new("Test sign-in")
                    .variant(ButtonVariant::Contrast)
                    .control_size(ControlSize::Regular)
                    .disabled(true)
                    .build(k)
                    .key("saml-open-sign-in"),
            );
        }
        empty_card(
            "saml-empty",
            "No SAML response recorded",
            "Run a SAML sign-in for this environment, then return here to inspect the latest signed response.",
            Some(actions),
            ui,
        )
    }

    fn latest_saml_response_card(&self, entry: &Value, ui: &Ui) -> El {
        let p = ui.p;
        let in_response_to = text(entry, "InResponseTo");
        let faults = text(entry, "Faults");
        let mut rows = vec![
            ("Updated", text(entry, "UpdatedAt"), false, None),
            ("User", text(entry, "User"), false, None),
            ("ACS URL", text(entry, "ACSURL"), true, None),
            (
                "InResponseTo",
                if in_response_to.is_empty() {
                    "Unsolicited".into()
                } else {
                    in_response_to
                },
                true,
                None,
            ),
        ];
        if !faults.is_empty() {
            rows.push(("Faults applied", faults.clone(), false, Some(p.danger)));
        }

        let mut card = inspector_section("saml-response-0", "Latest signed response", ui)
            .child(font_text(
                "Latest signed response",
                18.0,
                BOLD,
                p.strong,
                ui,
            ))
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

        let raw_xml = text(entry, "ResponseXML");
        let xml = format_xml(&raw_xml);
        if !raw_xml.is_empty() {
            let xml_for_lab = raw_xml.clone();
            let xml_for_diff = raw_xml.clone();
            card = card.child(
                row()
                    .gap(8.0)
                    .center_y()
                    .child(
                        Button::new("Open in Lab")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut Workspace| s.open_in_lab(xml_for_lab.clone()))
                            .build(&ui.k)
                            .key("saml-open-in-lab"),
                    )
                    .child(
                        Button::new("Pin to Diff")
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut Workspace| {
                                s.pin_to_lab_diff(xml_for_diff.clone(), true)
                            })
                            .build(&ui.k)
                            .key("saml-pin-diff"),
                    ),
            );
        }
        card = card.child(payload_section(
            "copy-saml-xml-0",
            "saml-xml-0",
            "Decoded SAML response",
            "SAML response XML copied",
            xml,
            ui,
        ));

        let plaintext = text(entry, "PlaintextAssertionXML");
        if !plaintext.is_empty() {
            card = card.child(payload_section(
                "copy-plaintext-assertion-0",
                "saml-plaintext-0",
                "Assertion before encryption",
                "Plaintext assertion XML copied",
                format_xml(&plaintext),
                ui,
            ));
        }

        let encoded = text(entry, "EncodedResponse");
        if !encoded.is_empty() {
            card = card.child(payload_section(
                "copy-saml-base64-0",
                "saml-base64-0",
                "Encoded SAMLResponse (base64, as posted)",
                "Encoded SAMLResponse copied",
                encoded,
                ui,
            ));
        }

        card
    }

    fn previous_saml_responses_card(&self, ui: &Ui) -> El {
        let p = ui.p;
        let mut card = inspector_section("saml-previous-responses", "Previous responses", ui)
            .child(font_text("Previous responses", 16.0, BOLD, p.strong, ui));

        for (index, entry) in self.saml.inspections.iter().enumerate().skip(1) {
            let open = self.saml.expanded_inspections.contains(&index);
            let faults = text(entry, "Faults");
            let summary = format!(
                "{} — {} — {}{}",
                text(entry, "UpdatedAt"),
                text(entry, "User"),
                text(entry, "ACSURL"),
                if faults.is_empty() {
                    String::new()
                } else {
                    format!(" · Faults: {faults}")
                }
            );
            let mut item = col().w_full().gap(10.0).child(disclosure_summary(
                format!("saml-response-{index}"),
                summary,
                open,
                move |s: &mut Workspace| {
                    if !s.saml.expanded_inspections.remove(&index) {
                        s.saml.expanded_inspections.insert(index);
                    }
                },
                ui,
            ));
            if open {
                let xml = format_xml(&text(entry, "ResponseXML"));
                item = item.child(col().w_full().pl(20.0).child(payload_section(
                    format!("copy-saml-xml-{index}"),
                    format!("saml-xml-{index}"),
                    "Decoded SAML response",
                    "SAML response XML copied",
                    xml,
                    ui,
                )));
            }
            card = card.child(rule(p)).child(item);
        }

        card
    }

    fn saml_sessions_card(&self, ui: &Ui, layer: &mut Vec<El>) -> Option<El> {
        let sessions = self
            .oidc
            .sessions
            .iter()
            .filter(|session| session.get("saml_session_index").is_some())
            .collect::<Vec<_>>();
        if sessions.is_empty() {
            return None;
        }
        let p = ui.p;
        let k = &ui.k;
        let slo_missing = self.directory().is_none_or(|directory| {
            directory
                .environment
                .settings
                .saml_slo_url
                .trim()
                .is_empty()
        });
        let mut hint = String::from(
            "Sessions in this environment that signed in over SAML. Assertions carry each session's SessionIndex, and an SP-initiated LogoutRequest to the Single Logout URL ends the session it names. Send LogoutRequest ends the session here, then sends a signed LogoutRequest to the SP through this browser; the SP's LogoutResponse comes back to scimtest.",
        );
        if slo_missing {
            hint.push_str(" Set the environment's Single Logout URL to send LogoutRequests.");
        }

        let mut table = col()
            .w_full()
            .child(table_header(
                &[
                    ("User", None),
                    ("NameID", None),
                    ("SessionIndex", None),
                    ("Signed in", None),
                    ("Protocols", Some(95.0)),
                    ("", Some(330.0)),
                ],
                ui,
            ))
            .child(rule(p));

        for (index, session) in sessions.iter().enumerate() {
            let session_id = text(session, "session_id");
            let user = text(session, "user");
            let name_id = text(session, "saml_name_id");
            let session_index = text(session, "saml_session_index");
            let signed_in = format!(
                "{} · {}",
                text(session, "signed_in_at"),
                text(session, "authn_strength")
            );
            let protocols = join_strings(&session["protocols"]);
            let selected_binding = self
                .saml
                .logout_bindings
                .get(&session_id)
                .copied()
                .unwrap_or("redirect");
            let binding_label = if selected_binding == "post" {
                "HTTP-POST"
            } else {
                "HTTP-Redirect"
            };
            let binding_choices = [("redirect", "HTTP-Redirect"), ("post", "HTTP-POST")]
                .into_iter()
                .map(|(value, label)| {
                    let key_id = session_id.clone();
                    Choice::new(label, move |s: &mut Workspace| {
                        s.saml.logout_bindings.insert(key_id.clone(), value);
                    })
                    .checked(selected_binding == value)
                })
                .collect();

            let send_id = session_id.clone();
            let end_id = session_id.clone();
            let actions = row()
                .w(330.0)
                .gap(6.0)
                .center_y()
                .justify_end()
                .child(dropdown(
                    self,
                    &format!("saml-logout-binding-{index}"),
                    binding_label,
                    Some(126.0),
                    self.busy || slo_missing,
                    binding_choices,
                    ui,
                    layer,
                ))
                .child(
                    Button::new("Send LogoutRequest")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(self.busy || slo_missing)
                        .on_press(move |s: &mut Workspace| {
                            s.saml_browser_logout(send_id.clone(), selected_binding);
                        })
                        .build(k)
                        .key(format!("saml-logout-send-{index}"))
                        .label(format!("Send LogoutRequest for {user}'s session")),
                )
                .child(
                    Button::new("End")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .disabled(self.busy)
                        .on_press(move |s: &mut Workspace| {
                            let end_id = end_id.clone();
                            s.identity_command(move |identity, environment| {
                                Ok(format!(
                                    "Ended {} sessions",
                                    identity.end_sessions(&environment, &end_id)?
                                ))
                            });
                        })
                        .build(k)
                        .key(format!("saml-end-session-{index}"))
                        .label(format!("End session locally for {user}")),
                );

            let row_el = row()
                .key(format!("saml-session-{index}"))
                .role("group")
                .label(format!(
                    "SAML session for {user}: {signed_in}. Name ID {name_id}. Session index {session_index}"
                ))
                .w_full()
                .px(10.0)
                .py(8.0)
                .gap(12.0)
                .center_y()
                .child(table_cell(user, false, None, p.text, ui))
                .child(table_cell(name_id, true, None, p.text, ui))
                .child(table_cell(session_index, true, None, p.text, ui))
                .child(table_cell(signed_in, false, None, p.text, ui))
                .child(table_cell(protocols, false, Some(95.0), p.muted, ui))
                .child(actions);

            table = table.child(row_el).child(rule(p));
        }

        Some(
            inspector_section("saml-idp-sessions", "IdP sessions", ui)
                .child(card_heading("IdP sessions", Some(hint), ui))
                .child(table),
        )
    }

    fn saml_logouts_card(&self, ui: &Ui) -> El {
        let p = ui.p;
        let mut table = col()
            .w_full()
            .child(table_header(
                &[
                    ("Sent", Some(170.0)),
                    ("User", Some(140.0)),
                    ("Binding", Some(110.0)),
                    ("Request ID", Some(180.0)),
                    ("Result", None),
                ],
                ui,
            ))
            .child(rule(p));

        for (index, entry) in self.saml.logouts.iter().enumerate() {
            let outcome = text(entry, "outcome");
            let detail = text(entry, "detail");
            let (result_text, result_color) = match outcome.as_str() {
                "pending" => ("Waiting for the SP's LogoutResponse".to_owned(), p.muted),
                "ok" => (detail.clone(), p.text),
                _ => (format!("Failed: {detail}"), p.danger),
            };
            let row_el = row()
                .key(format!("saml-logout-{index}"))
                .role("group")
                .label(format!(
                    "Logout for {} via {}: {}. {}",
                    text(entry, "user"),
                    text(entry, "binding"),
                    outcome,
                    result_text
                ))
                .w_full()
                .px(10.0)
                .py(8.0)
                .gap(12.0)
                .center_y()
                .child(table_cell(
                    text(entry, "sent_at"),
                    true,
                    Some(170.0),
                    p.text,
                    ui,
                ))
                .child(table_cell(
                    text(entry, "user"),
                    false,
                    Some(140.0),
                    p.text,
                    ui,
                ))
                .child(table_cell(
                    text(entry, "binding"),
                    false,
                    Some(110.0),
                    p.text,
                    ui,
                ))
                .child(table_cell(
                    text(entry, "request_id"),
                    true,
                    Some(180.0),
                    p.text,
                    ui,
                ))
                .child(table_cell(result_text, false, None, result_color, ui));

            table = table.child(row_el).child(rule(p));
        }

        inspector_section("saml-logout-requests", "Single Logout requests", ui)
            .child(card_heading(
                "Single Logout requests",
                Some("LogoutRequests scimtest sent, newest first, and how the SP answered.".into()),
                ui,
            ))
            .child(table)
    }
}

fn format_xml(xml: &str) -> String {
    xml.replace("><", ">\n<")
}
