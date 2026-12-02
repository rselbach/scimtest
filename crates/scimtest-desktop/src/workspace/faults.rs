use std::collections::BTreeSet;

use rune::{El, TextEdit, Tx, col, el, row};
use rune_kit::{Button, ButtonVariant, Checkbox, ControlSize, TextInput};
use scimtest_core::{Error, oidc::Faults};

use super::{
    Editor, Workspace,
    editor::two_columns,
    view::{Choice, caption, dropdown, font_text, inline_error},
};
use crate::theme::{SEMIBOLD, Ui};

pub(super) const TAMPER: &[(&str, &str, &str)] = &[
    ("wrong_issuer", "Wrong issuer", "both"),
    ("wrong_audience", "Wrong audience", "both"),
    ("unknown_kid", "Unknown signing key ID", "oidc"),
    ("alg_none", "Unsigned ID token (alg none)", "oidc"),
    ("nonce_mismatch", "Nonce mismatch", "oidc"),
    ("wrong_destination", "Wrong destination", "saml"),
    ("wrong_recipient", "Wrong recipient", "saml"),
    ("in_response_to_mismatch", "InResponseTo mismatch", "saml"),
    ("replayed_assertion", "Replayed assertion ID", "saml"),
    (
        "xsw_assertion",
        "Signature wrapping (signed assertion)",
        "saml",
    ),
    (
        "xsw_response",
        "Signature wrapping (signed response)",
        "saml",
    ),
    ("nameid_comment", "NameID comment injection", "saml"),
    (
        "logout_alg_none",
        "Logout token: unsigned (alg none)",
        "oidc",
    ),
    (
        "logout_wrong_audience",
        "Logout token: wrong audience",
        "oidc",
    ),
    (
        "logout_missing_events",
        "Logout token: missing events",
        "oidc",
    ),
    ("logout_repeated_jti", "Logout token: repeated jti", "oidc"),
];

pub(crate) struct Form {
    fields: [TextEdit; 5],
    break_signature: bool,
    status: &'static str,
    tamper: BTreeSet<String>,
    oidc: bool,
    saml: bool,
}

impl Default for Form {
    fn default() -> Self {
        Self {
            fields: std::array::from_fn(|_| TextEdit::new("")),
            break_signature: false,
            status: "",
            tamper: BTreeSet::new(),
            oidc: false,
            saml: false,
        }
    }
}

#[derive(Clone, Copy)]
enum Target {
    Modal,
    Inline,
}

impl Target {
    fn prefix(self) -> &'static str {
        match self {
            Self::Modal => "fault",
            Self::Inline => "inline-fault",
        }
    }
}

fn fault_field(s: &mut Workspace, target: Target, index: usize) -> &mut TextEdit {
    match target {
        Target::Modal => match &mut s.editor {
            Some(Editor::Faults(form)) => &mut form.fields[index],
            _ => &mut s.scratch,
        },
        Target::Inline => &mut s.resilience.custom_faults.fields[index],
    }
}

fn update_form(s: &mut Workspace, target: Target, update: impl FnOnce(&mut Form)) {
    match target {
        Target::Modal => {
            if let Some(Editor::Faults(form)) = &mut s.editor {
                update(form);
                s.editor_dirty = true;
            }
        }
        Target::Inline => {
            update(&mut s.resilience.custom_faults);
            s.resilience.fault_error = None;
        }
    }
}

fn status_label(status: &str) -> &str {
    if status.is_empty() { "Success" } else { status }
}

impl Form {
    pub fn values(&self) -> Result<Faults, Error> {
        let values = self.fields.each_ref().map(|field| field.text.clone());
        let faults = Faults {
            id_token_ttl: Some(values[0].clone()),
            assertion_ttl: Some(values[1].clone()),
            clock_skew: Some(values[2].clone()),
            drop_claims: vec![values[3].clone()],
            token_error: values[4].clone(),
            break_signature: self.break_signature,
            saml_status: self.status.into(),
            tamper: self.tamper.iter().cloned().collect(),
        }
        .normalized()?;
        if !faults.active() {
            return Err(Error::Validation("Choose at least one fault".into()));
        }
        Ok(faults)
    }

    pub fn fields(&self, workspace: &Workspace, ui: &Ui, layer: &mut Vec<El>) -> El {
        self.render_fields(
            workspace,
            Target::Modal,
            self.oidc,
            self.saml,
            None,
            ui,
            layer,
        )
    }

    pub(super) fn inline_fields(
        &self,
        workspace: &Workspace,
        oidc: bool,
        saml: bool,
        error: Option<&str>,
        ui: &Ui,
        layer: &mut Vec<El>,
    ) -> El {
        self.render_fields(workspace, Target::Inline, oidc, saml, error, ui, layer)
    }

    #[allow(clippy::too_many_arguments)]
    fn render_fields(
        &self,
        workspace: &Workspace,
        target: Target,
        oidc: bool,
        saml: bool,
        error: Option<&str>,
        ui: &Ui,
        layer: &mut Vec<El>,
    ) -> El {
        let p = ui.p;
        let busy = workspace.busy;
        let prefix = target.prefix();
        let input =
            |index: usize, label: &'static str, placeholder: &'static str, hint: &'static str| {
                let mut column = col()
                    .key(format!("{prefix}-field-{index}"))
                    .grow(1.0)
                    .min_w(0.0)
                    .gap(6.0)
                    .child(font_text(label, 12.0, SEMIBOLD, p.strong, ui).a11y_hidden())
                    .child(
                        TextInput::new(&self.fields[index])
                            .label(label)
                            .placeholder(placeholder)
                            .width(None)
                            .on_edit(move |s: &mut Workspace| fault_field(s, target, index))
                            .on_change(move |s: &mut Workspace, _: &mut Tx| match target {
                                Target::Modal => s.editor_dirty = true,
                                Target::Inline => s.resilience.fault_error = None,
                            })
                            .build(&ui.k)
                            .key("input"),
                    );
                if !hint.is_empty() {
                    column = column.child(caption(hint, ui).w_full().wrap());
                }
                column
            };

        let mut body = col()
            .key(match target {
                Target::Modal => "faults-form",
                Target::Inline => "inline-faults-form",
            })
            .w_full()
            .gap(14.0)
            .child(
                font_text(
                    "Arm one-shot clock skew, claim, signature, or error faults for the next sign-in, wherever it starts — including SP-initiated flows. They apply to one flow and disarm automatically. Explicit fault_* URL parameters still override them. Logout token faults wait for the next back-channel logout instead, and apply to one logout token.",
                    12.5,
                    400.0,
                    p.muted,
                    ui,
                )
                .w_full()
                .wrap(),
            );

        if let Some(message) = error {
            body = body.child(inline_error(
                "custom-faults-error",
                "Cannot arm custom fault",
                &[message.to_owned()],
                ui,
            ));
        }

        let clock_skew = input(2, "Clock skew", "10m", "Offsets iat/exp and SAML instants");
        if oidc {
            body = body
                .child(two_columns(
                    input(
                        0,
                        "ID token TTL",
                        "-1m",
                        "Negative issues an already-expired token",
                    ),
                    clock_skew,
                ))
                .child(two_columns(
                    input(3, "Drop claims", "email,groups", ""),
                    input(4, "Token endpoint error", "invalid_grant", ""),
                ));
        } else {
            body = body.child(clock_skew);
        }

        if saml {
            let status = status_label(self.status);
            let choices = ["", "Responder", "AuthnFailed"]
                .into_iter()
                .map(|choice| {
                    Choice::new(status_label(choice), move |s: &mut Workspace| {
                        update_form(s, target, |form| form.status = choice);
                    })
                    .checked(choice == self.status)
                })
                .collect();
            let saml_status_field = col()
                .grow(1.0)
                .min_w(0.0)
                .gap(6.0)
                .child(font_text("SAML status", 12.0, SEMIBOLD, p.strong, ui).a11y_hidden())
                .child(
                    dropdown(
                        workspace,
                        &format!("{prefix}-saml-status"),
                        status,
                        None,
                        busy,
                        choices,
                        ui,
                        layer,
                    )
                    .label(format!("SAML status: {status}")),
                );
            body = body.child(two_columns(
                saml_status_field,
                input(
                    1,
                    "Assertion TTL",
                    "-10m",
                    "Negative issues an already-expired assertion",
                ),
            ));
        }

        body = body.child(
            col()
                .w_full()
                .gap(6.0)
                .child(font_text("Signature", 12.0, SEMIBOLD, p.strong, ui).a11y_hidden())
                .child(row().w_full().child(pill_checkbox(
                    format!("{prefix}-break-signature"),
                    "Corrupt the token signature or every SAML signature",
                    self.break_signature,
                    busy,
                    move |s: &mut Workspace| {
                        update_form(s, target, |form| {
                            form.break_signature = !form.break_signature;
                        });
                    },
                    ui,
                ))),
        );

        let mut tamper_group = row().w_full().flex_wrap().gap(8.0);
        for &(id, label, protocol) in TAMPER {
            if (protocol == "oidc" && !oidc) || (protocol == "saml" && !saml) {
                continue;
            }
            let key = match target {
                Target::Modal => id.to_owned(),
                Target::Inline => format!("inline-tamper-{id}"),
            };
            tamper_group = tamper_group.child(pill_checkbox(
                key,
                label,
                self.tamper.contains(id),
                busy,
                move |s: &mut Workspace| {
                    update_form(s, target, |form| {
                        if !form.tamper.remove(id) {
                            form.tamper.insert(id.into());
                        }
                    });
                },
                ui,
            ));
        }
        body = body.child(
            col()
                .w_full()
                .gap(6.0)
                .child(font_text("Tamper", 12.0, SEMIBOLD, p.strong, ui))
                .child(tamper_group),
        );

        if matches!(target, Target::Inline) {
            body = body
                .child(
                    row().w_full().child(
                        Button::new("Arm for next flow")
                            .variant(ButtonVariant::Contrast)
                            .control_size(ControlSize::Large)
                            .disabled(busy)
                            .on_press(|s: &mut Workspace| s.arm_inline_faults())
                            .build(&ui.k)
                            .key("arm-custom-faults"),
                    ),
                )
                .child(
                    font_text(
                        "The same effects are available as one-shot fault_* URL parameters on a Test sign-in URL, e.g. fault_break_signature=1 or fault_tamper=wrong_issuer,alg_none. Invalid values are reported in Recent activity instead of being silently ignored.",
                        12.0,
                        400.0,
                        p.muted,
                        ui,
                    )
                    .w_full()
                    .wrap(),
                );
        }

        body
    }
}

pub(super) fn pill_checkbox(
    key: impl Into<String>,
    label: &str,
    checked: bool,
    disabled: bool,
    on_toggle: impl Fn(&mut Workspace) + 'static,
    ui: &Ui,
) -> El {
    let p = ui.p;
    el().px(10.0)
        .py(7.0)
        .radius(7.0)
        .border(1.0, p.line)
        .fill(p.soft)
        .child(
            Checkbox::new(checked)
                .label(label)
                .disabled(disabled)
                .on_toggle(on_toggle)
                .build(&ui.k)
                .key(key.into()),
        )
}

impl Workspace {
    pub(super) fn edit_faults(&mut self) {
        let Some(directory) = self.directory() else {
            return;
        };
        let oidc = directory.environment.settings.supports_oidc();
        let saml = directory.environment.settings.supports_saml();
        let faults = &self.resilience.manual;
        let mut fields = [
            faults.id_token_ttl.clone().unwrap_or_default(),
            faults.assertion_ttl.clone().unwrap_or_default(),
            faults.clock_skew.clone().unwrap_or_default(),
            faults.drop_claims.join(", "),
            faults.token_error.clone(),
        ]
        .map(|value| TextEdit::new(&value));
        let first = match (oidc, saml) {
            (true, _) => 0,
            (_, true) => 1,
            _ => 2,
        };
        fields[first].focused = true;
        let form = Form {
            fields,
            oidc,
            saml,
            break_signature: faults.break_signature,
            status: match faults.saml_status.as_str() {
                "Responder" => "Responder",
                "AuthnFailed" => "AuthnFailed",
                _ => "",
            },
            tamper: faults.tamper.iter().cloned().collect(),
        };
        self.open_editor(Editor::Faults(Box::new(form)));
        self.failed = false;
    }

    pub(super) fn arm_inline_faults(&mut self) {
        let faults = match self.resilience.custom_faults.values() {
            Ok(faults) => faults,
            Err(error) => {
                let message = error.to_string();
                self.resilience.fault_error = Some(message.clone());
                self.disclosures.insert("custom-fault-disclosure");
                self.fail(message);
                return;
            }
        };
        self.resilience.fault_error = None;
        self.disclosures.insert("custom-fault-disclosure");
        self.identity_command(move |identity, id| {
            identity.arm_faults(&id, faults)?;
            Ok("Custom faults armed for the next matching flow".into())
        });
    }
}
