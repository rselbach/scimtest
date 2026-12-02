use std::collections::{BTreeMap, BTreeSet};

use rune::{Color, Cursor, El, ScrollSpec, TextEdit, TextStyle, Tx, col, el, row};
use rune_kit::{
    Button, ButtonVariant, Checkbox, ControlSize, IconButton, IconButtonVariant, Switch, TextArea,
    TextInput,
};
use scimtest_core::{
    Error,
    configuration::{EnvironmentSettings, SettingsPatch, validate_http_url},
    model::Environment,
    scim::{Cancellation, Client},
    slugify,
};
use serde_json::{Value, json};

use super::{
    Editor, Workspace,
    connection::Export,
    editor::two_columns,
    view::{Choice, caption, disclosure_section, dropdown, font_text, status_pill},
};
use crate::{
    icons,
    theme::{MEDIUM, SEMIBOLD, Ui},
};

#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) enum Section {
    General,
    Oidc,
    Saml,
    Scim,
    Review,
}

impl Section {
    /// The wizard steps, in order.
    pub(super) const STEPS: [(Section, &'static str); 5] = [
        (Section::General, "Environment"),
        (Section::Oidc, "OIDC"),
        (Section::Saml, "SAML"),
        (Section::Scim, "SCIM"),
        (Section::Review, "Review"),
    ];

    pub(super) fn index(self) -> usize {
        Self::STEPS
            .iter()
            .position(|(section, _)| *section == self)
            .unwrap_or_default()
    }
}

#[derive(Clone, Copy)]
enum Kind {
    Text,
    Secret,
    Lines,
    Choice(&'static [(&'static str, &'static str)]),
    Number,
}

struct TextField {
    key: &'static str,
    label: &'static str,
    kind: Kind,
}

const TEXT_FIELDS: &[TextField] = &[
    TextField {
        key: "chooser_mode",
        label: "Sign-in chooser privacy",
        kind: Kind::Choice(&[
            ("list", "Show active users"),
            ("identifier", "Ask for username or email"),
        ]),
    },
    TextField {
        key: "persona",
        label: "Provider persona",
        kind: Kind::Choice(&[
            ("generic", "Generic"),
            ("entra", "Microsoft Entra ID"),
            ("okta", "Okta"),
            ("google", "Google"),
        ]),
    },
    TextField {
        key: "groups_overage_threshold",
        label: "Entra ID groups overage threshold",
        kind: Kind::Number,
    },
    TextField {
        key: "oidc_client_id",
        label: "Client ID",
        kind: Kind::Text,
    },
    TextField {
        key: "oidc_client_secret",
        label: "Client secret",
        kind: Kind::Secret,
    },
    TextField {
        key: "oidc_redirect_uris",
        label: "Redirect URIs",
        kind: Kind::Lines,
    },
    TextField {
        key: "oidc_access_token_audience",
        label: "Access token audience",
        kind: Kind::Text,
    },
    TextField {
        key: "oidc_backchannel_logout_uri",
        label: "Back-channel logout URI",
        kind: Kind::Text,
    },
    TextField {
        key: "oidc_claim_mappings.name",
        label: "Full name",
        kind: Kind::Text,
    },
    TextField {
        key: "oidc_claim_mappings.given_name",
        label: "Given name",
        kind: Kind::Text,
    },
    TextField {
        key: "oidc_claim_mappings.family_name",
        label: "Family name",
        kind: Kind::Text,
    },
    TextField {
        key: "oidc_claim_mappings.username",
        label: "Username",
        kind: Kind::Text,
    },
    TextField {
        key: "oidc_claim_mappings.email",
        label: "Email",
        kind: Kind::Text,
    },
    TextField {
        key: "oidc_claim_mappings.groups",
        label: "Groups",
        kind: Kind::Text,
    },
    TextField {
        key: "saml_entity_id",
        label: "SP entity ID",
        kind: Kind::Text,
    },
    TextField {
        key: "saml_acs_url",
        label: "ACS URL",
        kind: Kind::Text,
    },
    TextField {
        key: "saml_slo_url",
        label: "Single Logout URL",
        kind: Kind::Text,
    },
    TextField {
        key: "saml_audience",
        label: "Audience",
        kind: Kind::Text,
    },
    TextField {
        key: "saml_name_id_field",
        label: "NameID field",
        kind: Kind::Choice(&[
            ("email", "Email"),
            ("username", "Username"),
            ("firstName", "First name"),
            ("lastName", "Last name"),
        ]),
    },
    TextField {
        key: "saml_attribute_mappings.email",
        label: "Email attribute assertion name",
        kind: Kind::Text,
    },
    TextField {
        key: "saml_signing_mode",
        label: "Signed parts",
        kind: Kind::Choice(&[
            ("assertion", "Assertion"),
            ("response", "Response"),
            ("both", "Response and assertion"),
        ]),
    },
    TextField {
        key: "saml_request_certificate_pem",
        label: "SP request-signing certificate",
        kind: Kind::Lines,
    },
    TextField {
        key: "saml_encryption_certificate_pem",
        label: "SP encryption certificate",
        kind: Kind::Lines,
    },
    TextField {
        key: "saml_encryption_algorithm",
        label: "Assertion encryption algorithm",
        kind: Kind::Choice(&[
            ("aes128-gcm", "AES-128-GCM"),
            ("aes192-gcm", "AES-192-GCM"),
            ("aes256-gcm", "AES-256-GCM"),
        ]),
    },
    TextField {
        key: "saml_attribute_mappings.given_name",
        label: "Given name",
        kind: Kind::Text,
    },
    TextField {
        key: "saml_attribute_mappings.family_name",
        label: "Family name",
        kind: Kind::Text,
    },
    TextField {
        key: "saml_attribute_mappings.username",
        label: "Username",
        kind: Kind::Text,
    },
    TextField {
        key: "saml_attribute_mappings.groups",
        label: "Groups",
        kind: Kind::Text,
    },
    TextField {
        key: "scim_base_url",
        label: "SCIM base URL",
        kind: Kind::Text,
    },
    TextField {
        key: "scim_bearer_token",
        label: "Bearer token",
        kind: Kind::Secret,
    },
];

/// Boolean settings. Each key is an option stored in `toggles`.
const TOGGLE_KEYS: &[&str] = &[
    "include_groups_claim",
    "oidc_enabled",
    "oidc_public_client",
    "allow_any_oidc_redirect",
    "oidc_jwt_access_tokens",
    "oidc_backchannel_logout_session_required",
    "regenerate_oidc_secret",
    "saml_enabled",
    "scim_enabled",
    "scim_auto_open_trace",
];

/// The field's help text, shown beneath its control.
fn hint(key: &str) -> &'static str {
    match key {
        "chooser_mode" => {
            "Ask for username or email prevents the sign-in page from listing directory users."
        }
        "persona" => {
            "Shapes OIDC claims like the real provider. Entra ID also changes SCIM requests."
        }
        "groups_overage_threshold" => {
            "Above this many groups, Entra ID tokens point to an overage endpoint instead of listing groups."
        }
        "oidc_client_id" => "Use this same value in your app's OIDC configuration.",
        "oidc_redirect_uris" => {
            "Where scimtest may send the browser after sign-in. Enter one absolute HTTP(S) URI per line."
        }
        "oidc_backchannel_logout_uri" => {
            "When an IdP session ends, scimtest POSTs a signed logout token here. It must be reachable from this machine."
        }
        "oidc_access_token_audience" => {
            "The aud claim of JWT access tokens. Use the identifier your API expects."
        }
        "saml_entity_id" => "The unique SAML identifier configured by your app.",
        "saml_acs_url" => "Where scimtest should post the signed SAML response after sign-in.",
        "saml_slo_url" => {
            "Where scimtest sends LogoutRequest and LogoutResponse messages. Leave empty if your app has no Single Logout."
        }
        "saml_audience" => "Optional override for the SAML AudienceRestriction value.",
        "saml_name_id_field" => "NameID format is inferred from this value.",
        "saml_signing_mode" => {
            "Choose what the SP requires. With encryption, the assertion is signed before it is encrypted and the Response after."
        }
        "saml_request_certificate_pem" => {
            "When present, scimtest requires signed AuthnRequests and checks Redirect query signatures and POST XML signatures. Leave empty to accept unsigned requests. SHA-1 is rejected."
        }
        "saml_encryption_certificate_pem" => {
            "Paste one RSA X.509 certificate in PEM format. When present, scimtest encrypts the signed assertion to this key. Leave empty to post plaintext assertions."
        }
        "saml_encryption_algorithm" => "Used when an SP encryption certificate is present.",
        "saml_attribute_mappings.email" => "Use the value expected by the relying party.",
        "scim_base_url" => {
            "The SCIM endpoint provided by the app you are testing, usually ending in /scim/v2."
        }
        "scim_bearer_token" => {
            "The credential scimtest should use when calling the app's SCIM API."
        }
        _ => "",
    }
}

fn placeholder(key: &str) -> &'static str {
    match key {
        "groups_overage_threshold" => "200",
        "oidc_redirect_uris" => "http://localhost:3000/callback",
        "oidc_backchannel_logout_uri" => "http://localhost:3000/backchannel-logout",
        "oidc_access_token_audience" => "Defaults to the client ID",
        "saml_acs_url" => "http://localhost:3000/saml/acs",
        "saml_slo_url" => "http://localhost:3000/saml/slo",
        "saml_audience" => "Defaults to the SP entity ID",
        "saml_request_certificate_pem" | "saml_encryption_certificate_pem" => {
            "-----BEGIN CERTIFICATE-----\nMIIC...\n-----END CERTIFICATE-----"
        }
        "scim_base_url" => "https://service.example/scim/v2",
        _ => "",
    }
}

/// The checkbox help text, shown beneath its label.
fn toggle_hint(key: &str, tunnel_connected: bool) -> &'static str {
    match key {
        "allow_any_oidc_redirect" if tunnel_connected => {
            "Ignored on the public tunnel while connected; register exact redirect URIs instead."
        }
        "allow_any_oidc_redirect" => "Unsafe when the IDP is reachable publicly.",
        "oidc_jwt_access_tokens" => {
            "APIs can validate them locally against the JWKS. Off issues opaque tokens."
        }
        _ => "",
    }
}

struct ProtocolState {
    enabled: bool,
    configured: bool,
    status_label: &'static str,
    detail: String,
}

fn is_http_url(value: &str) -> bool {
    let Some(rest) = value
        .strip_prefix("http://")
        .or_else(|| value.strip_prefix("https://"))
    else {
        return false;
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    !host.is_empty() && !value.contains('#') && !value.chars().any(char::is_whitespace)
}

pub(crate) struct EnvironmentForm {
    pub(super) section: Section,
    text: BTreeMap<&'static str, TextEdit>,
    pub(super) toggles: BTreeMap<&'static str, bool>,
    /// Secret fields showing their value.
    revealed: BTreeSet<&'static str>,
    /// The base URL the app under test reaches scimtest's identity provider at.
    base: String,
    /// The saved environment's active SAML signing certificate.
    certificate: Option<String>,
    /// Whether the endpoint name still tracks the environment name automatically.
    auto_slug: bool,
    /// Whether an existing environment is being edited.
    editing: bool,
    /// Whether a SCIM connection test is in flight from the wizard.
    scim_testing: bool,
    /// Result of the latest SCIM connection test `(ok, message)`.
    scim_test_status: Option<(bool, String)>,
    /// Discovered SCIM capabilities `(patch_supported, filter_supported)`.
    scim_capabilities: Option<(bool, bool)>,
}

/// The open environment editor's settings form.
fn form(s: &mut Workspace) -> Option<&mut EnvironmentForm> {
    match &mut s.editor {
        Some(Editor::Environment { settings, .. }) => Some(settings),
        _ => None,
    }
}

fn setting<'a>(s: &'a mut Workspace, key: &'static str) -> &'a mut TextEdit {
    match &mut s.editor {
        Some(Editor::Environment { settings, .. }) => match settings.text.get_mut(key) {
            Some(edit) => edit,
            None => &mut s.scratch,
        },
        _ => &mut s.scratch,
    }
}

fn environment_name(s: &mut Workspace) -> &mut TextEdit {
    match &mut s.editor {
        Some(Editor::Environment { name, .. }) => name,
        _ => &mut s.scratch,
    }
}

fn environment_slug(s: &mut Workspace) -> &mut TextEdit {
    match &mut s.editor {
        Some(Editor::Environment { slug, .. }) => slug,
        _ => &mut s.scratch,
    }
}

fn flip(s: &mut Workspace, key: &'static str) {
    if let Some(settings) = form(s) {
        let on = settings.toggle(key);
        settings.toggles.insert(key, !on);
        s.editor_dirty = true;
    }
}

impl EnvironmentForm {
    pub fn new(
        environment: Option<&Environment>,
        base: String,
        certificate: Option<String>,
    ) -> Result<Self, Error> {
        let settings = environment
            .map(|environment| environment.settings.clone())
            .unwrap_or_default();
        let values = serde_json::to_value(&settings)?;
        let mut text = BTreeMap::new();
        for field in TEXT_FIELDS {
            let value = match field.key.split_once('.') {
                Some((parent, name)) => &values[parent][name],
                None => &values[field.key],
            };
            let mut value = match value {
                Value::String(value) => value.clone(),
                Value::Number(value) => value.to_string(),
                Value::Array(values) => values
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join("\n"),
                _ => String::new(),
            };
            if value.is_empty() {
                value = match field.key {
                    "saml_encryption_algorithm" => "aes256-gcm",
                    "saml_signing_mode" => "assertion",
                    _ => "",
                }
                .into();
            }
            let edit = TextEdit::new(value);
            let edit = match field.kind {
                Kind::Secret => edit.secure(),
                _ => edit,
            };
            text.insert(field.key, edit);
        }
        let mut toggles = TOGGLE_KEYS
            .iter()
            .map(|key| (*key, values[*key].as_bool().unwrap_or(false)))
            .collect::<BTreeMap<_, _>>();
        toggles.insert("oidc_enabled", settings.supports_oidc());
        toggles.insert("saml_enabled", settings.supports_saml());
        toggles.insert(
            "scim_enabled",
            settings.scim_enabled
                || !settings.scim_base_url.is_empty()
                || !settings.scim_bearer_token.is_empty(),
        );
        Ok(Self {
            section: Section::General,
            text,
            toggles,
            revealed: BTreeSet::new(),
            base: base.trim_end_matches('/').to_owned(),
            certificate,
            auto_slug: environment.is_none(),
            editing: environment.is_some(),
            scim_testing: false,
            scim_test_status: None,
            scim_capabilities: settings.scim_capabilities_known.then_some((
                settings.scim_patch_supported,
                settings.scim_filter_supported,
            )),
        })
    }

    pub fn patch(&self) -> Result<SettingsPatch, Error> {
        let mut values = json!({});
        for (key, enabled) in &self.toggles {
            values[*key] = json!(enabled);
        }
        for field in TEXT_FIELDS {
            let value = self.value(field.key);
            let value = match field.kind {
                Kind::Number if value.trim().is_empty() => json!(0),
                Kind::Number => {
                    json!(value.trim().parse::<i64>().map_err(|_| Error::Validation(
                        "groups overage threshold must be a whole number".into()
                    ))?)
                }
                Kind::Lines if field.key == "oidc_redirect_uris" => json!(
                    value
                        .lines()
                        .map(str::trim)
                        .filter(|line| !line.is_empty())
                        .collect::<Vec<_>>()
                ),
                _ => json!(value),
            };
            match field.key.split_once('.') {
                Some((parent, name)) => values[parent][name] = value,
                None => values[field.key] = value,
            }
        }
        Ok(serde_json::from_value(values)?)
    }

    /// The wizard's step bar and the current step's content.
    pub fn body(
        &self,
        workspace: &Workspace,
        name: &TextEdit,
        slug: &TextEdit,
        id: Option<&str>,
        ui: &Ui,
        layer: &mut Vec<El>,
    ) -> El {
        let body = col()
            .key("environment-form")
            .w_full()
            .gap(20.0)
            .child(self.steps(ui));
        match self.section {
            Section::General => body.child(self.general(workspace, name, slug, ui, layer)),
            Section::Oidc => body
                .child(self.oidc(workspace, &endpoint(name, slug), ui, layer))
                .child(self.oidc_setup(workspace, &endpoint(name, slug), id, ui)),
            Section::Saml => body
                .child(self.saml(workspace, ui, layer))
                .child(self.saml_setup(workspace, &endpoint(name, slug), id, ui)),
            Section::Scim => body.child(self.scim(workspace, ui, layer)),
            Section::Review => body.child(self.review(workspace, name, slug, id, ui)),
        }
    }

    /// Previous and next buttons for moving through the wizard.
    pub fn nav(&self, _workspace: &Workspace, ui: &Ui) -> El {
        let index = self.section.index();
        let last = Section::STEPS.len() - 1;
        let mut nav = row().key("wizard-nav").gap(8.0).center_y();
        if index > 0 {
            nav = nav.child(
                Button::new("Previous")
                    .variant(ButtonVariant::Outline)
                    .on_press(move |s: &mut Workspace| s.set_environment_step(index - 1))
                    .build(&ui.k)
                    .key("wizard-previous"),
            );
        }
        if index < last {
            nav = nav.child(
                Button::new("Next")
                    .variant(ButtonVariant::Outline)
                    .on_press(move |s: &mut Workspace| s.set_environment_step(index + 1))
                    .build(&ui.k)
                    .key("wizard-next"),
            );
        }
        nav
    }

    fn steps(&self, ui: &Ui) -> El {
        let p = ui.p;
        let mut bar = row()
            .key("wizard-steps")
            .w_full()
            .flex_wrap()
            .gap(4.0)
            .padding(4.0)
            .radius(8.0)
            .border(1.0, p.line)
            .fill(p.soft);
        for (index, (section, label)) in Section::STEPS.into_iter().enumerate() {
            let current = self.section == section;
            let state = match section {
                Section::Oidc => Some(self.oidc_state()),
                Section::Saml => Some(self.saml_state()),
                Section::Scim => Some(self.scim_state()),
                _ => None,
            };
            let badge_fill = if current {
                Color::WHITE.alpha(0.25)
            } else {
                p.fill_subtle
            };
            let badge_fg = if current { Color::WHITE } else { p.muted };
            let mut tab = row()
                .key(format!("step-{index}"))
                .role("tab")
                .label(format!("Step {}: {label}", index + 1))
                .checked(current)
                .focusable(true)
                .cursor(Cursor::Pointer)
                .px(12.0)
                .py(6.0)
                .gap(7.0)
                .center_y()
                .radius(6.0)
                .fill(if current {
                    p.accent
                } else {
                    Color::TRANSPARENT
                })
                .child(
                    el().size(18.0, 18.0)
                        .radius(9.0)
                        .center()
                        .fill(badge_fill)
                        .a11y_hidden()
                        .child(font_text(
                            (index + 1).to_string(),
                            11.0,
                            SEMIBOLD,
                            badge_fg,
                            ui,
                        )),
                )
                .child(
                    font_text(
                        label,
                        12.5,
                        if current { SEMIBOLD } else { MEDIUM },
                        if current { Color::WHITE } else { p.text },
                        ui,
                    )
                    .a11y_hidden(),
                );
            if let Some(state) = state
                && state.enabled
            {
                let (glyph, color) = if state.configured {
                    ("✓", if current { Color::WHITE } else { p.success })
                } else {
                    ("!", if current { Color::WHITE } else { p.warn })
                };
                tab = tab.child(font_text(glyph, 12.5, SEMIBOLD, color, ui).a11y_hidden());
            }
            if !current {
                tab = tab.hover(p.fill_subtle);
            }
            bar = bar.child(tab.on_press(move |s: &mut Workspace| s.set_environment_step(index)));
        }
        bar
    }

    fn general(
        &self,
        workspace: &Workspace,
        name: &TextEdit,
        slug: &TextEdit,
        ui: &Ui,
        layer: &mut Vec<El>,
    ) -> El {
        let mut content = col()
            .key("environment-general")
            .w_full()
            .gap(16.0)
            .child(section_title(
                "Environment",
                "Name this test environment and choose the shared sign-in behavior.",
                ui,
            ))
            .child(two_columns(
                plain_input(
                    "environment-name",
                    "Environment name",
                    "Use the name of the app or integration you are testing.",
                    "",
                    name,
                    environment_name,
                    |s: &mut Workspace, _: &mut Tx| {
                        if let Some(Editor::Environment {
                            name,
                            slug,
                            settings,
                            ..
                        }) = &mut s.editor
                        {
                            s.editor_dirty = true;
                            if settings.auto_slug {
                                slug.text = slugify(&name.text);
                            }
                        }
                    },
                    ui,
                ),
                plain_input(
                    "environment-slug",
                    "Endpoint name",
                    "Generated from the name and used in OIDC and SAML URLs.",
                    "my-app",
                    slug,
                    environment_slug,
                    |s: &mut Workspace, _: &mut Tx| {
                        if let Some(Editor::Environment {
                            name,
                            slug,
                            settings,
                            ..
                        }) = &mut s.editor
                        {
                            s.editor_dirty = true;
                            if !settings.editing {
                                settings.auto_slug = slug.text.trim().is_empty();
                                if settings.auto_slug {
                                    slug.text = slugify(&name.text);
                                }
                            }
                        }
                    },
                    ui,
                ),
            ))
            .child(self.field(workspace, "chooser_mode", false, "", ui, layer));

        let persona = self.field(workspace, "persona", false, "", ui, layer);
        let right = if self.value("persona") == "entra" {
            self.field(workspace, "groups_overage_threshold", false, "", ui, layer)
        } else {
            el().grow(1.0).min_w(0.0)
        };
        content = content.child(two_columns(persona, right));

        content.child(
            col()
                .w_full()
                .gap(8.0)
                .child(font_text(
                    "Groups in sign-in responses",
                    12.0,
                    SEMIBOLD,
                    ui.p.text,
                    ui,
                ))
                .child(
                    row()
                        .w_full()
                        .padding(12.0)
                        .radius(6.0)
                        .border(1.0, ui.p.line)
                        .fill(ui.p.soft)
                        .child(
                            Checkbox::new(self.toggle("include_groups_claim"))
                                .label("Include groups in OIDC claims and SAML attributes")
                                .disabled(workspace.busy)
                                .on_toggle(|s: &mut Workspace| flip(s, "include_groups_claim"))
                                .build(&ui.k)
                                .key("include_groups_claim"),
                        ),
                ),
        )
    }

    fn oidc(&self, workspace: &Workspace, slug: &str, ui: &Ui, layer: &mut Vec<El>) -> El {
        let enabled = self.toggle("oidc_enabled");
        let disabled = workspace.busy || !enabled;
        let state = self.oidc_state();
        let public_client = self.toggle("oidc_public_client");
        let tunnel_connected = workspace.tunnel_snapshot.connected;

        let mut fields = col()
            .w_full()
            .gap(16.0)
            .dim(if enabled { 1.0 } else { 0.58 })
            .child(two_columns(
                self.field(workspace, "oidc_client_id", disabled, slug, ui, layer),
                self.field(
                    workspace,
                    "oidc_client_secret",
                    disabled || public_client,
                    if self.editing && !self.value("oidc_client_secret").is_empty() {
                        "Leave blank to keep existing"
                    } else {
                        "Leave blank to generate on save"
                    },
                    ui,
                    layer,
                ),
            ))
            .child(self.labeled_toggle_row(
                "Client type",
                "oidc_public_client",
                "Public client (no client secret)",
                disabled,
                false,
                ui,
            ));

        if self.editing && !public_client {
            fields = fields.child(self.toggle_row(
                "regenerate_oidc_secret",
                "Generate a new client secret",
                disabled,
                tunnel_connected,
                ui,
            ));
        }

        fields = fields
            .child(self.field(workspace, "oidc_redirect_uris", disabled, "", ui, layer))
            .child(self.labeled_toggle_row(
                "Unsafe redirect testing",
                "allow_any_oidc_redirect",
                "Allow arbitrary redirect URIs",
                disabled || tunnel_connected,
                tunnel_connected,
                ui,
            ))
            .child(self.field(
                workspace,
                "oidc_backchannel_logout_uri",
                disabled,
                "",
                ui,
                layer,
            ))
            .child(self.labeled_toggle_row(
                "Logout token session",
                "oidc_backchannel_logout_session_required",
                "Session required (send sid with sub)",
                disabled,
                tunnel_connected,
                ui,
            ))
            .child(self.labeled_toggle_row(
                "Access tokens",
                "oidc_jwt_access_tokens",
                "Issue JWT access tokens (RFC 9068)",
                disabled,
                tunnel_connected,
                ui,
            ))
            .child(self.field(
                workspace,
                "oidc_access_token_audience",
                disabled,
                "",
                ui,
                layer,
            ));

        let claims_body = col()
            .key("oidc-claims-fields")
            .w_full()
            .gap(16.0)
            .pl(12.0)
            .child(self.field_pair(
                workspace,
                "oidc_claim_mappings.name",
                "oidc_claim_mappings.username",
                disabled,
                ui,
                layer,
            ))
            .child(self.field_pair(
                workspace,
                "oidc_claim_mappings.given_name",
                "oidc_claim_mappings.family_name",
                disabled,
                ui,
                layer,
            ))
            .child(self.field_pair(
                workspace,
                "oidc_claim_mappings.email",
                "oidc_claim_mappings.groups",
                disabled,
                ui,
                layer,
            ));
        fields = fields.child(disclosure_section(
            "oidc-claims",
            "OIDC claim mappings",
            workspace.disclosures.contains("oidc-claims"),
            Some(claims_body),
            ui,
        ));

        col()
            .key("environment-oidc")
            .w_full()
            .gap(16.0)
            .child(self.section_header(
                "OIDC",
                "Sign users in to your app with OpenID Connect.",
                "oidc_enabled",
                &state,
                workspace.busy,
                ui,
            ))
            .child(fields)
    }

    fn saml(&self, workspace: &Workspace, ui: &Ui, layer: &mut Vec<El>) -> El {
        let enabled = self.toggle("saml_enabled");
        let disabled = workspace.busy || !enabled;
        let state = self.saml_state();

        let signing_body = col()
            .key("saml-signing-fields")
            .w_full()
            .gap(16.0)
            .pl(12.0)
            .child(self.field(workspace, "saml_signing_mode", disabled, "", ui, layer))
            .child(self.field(
                workspace,
                "saml_request_certificate_pem",
                disabled,
                "",
                ui,
                layer,
            ))
            .child(self.field(
                workspace,
                "saml_encryption_certificate_pem",
                disabled,
                "",
                ui,
                layer,
            ))
            .child(self.field(
                workspace,
                "saml_encryption_algorithm",
                disabled,
                "",
                ui,
                layer,
            ));

        let mappings_body = col()
            .key("saml-mappings-fields")
            .w_full()
            .gap(16.0)
            .pl(12.0)
            .child(self.field(
                workspace,
                "saml_attribute_mappings.email",
                disabled,
                "",
                ui,
                layer,
            ))
            .child(self.field_pair(
                workspace,
                "saml_attribute_mappings.username",
                "saml_attribute_mappings.given_name",
                disabled,
                ui,
                layer,
            ))
            .child(self.field_pair(
                workspace,
                "saml_attribute_mappings.family_name",
                "saml_attribute_mappings.groups",
                disabled,
                ui,
                layer,
            ));

        let fields = col()
            .w_full()
            .gap(16.0)
            .dim(if enabled { 1.0 } else { 0.58 })
            .child(self.field_pair(
                workspace,
                "saml_entity_id",
                "saml_acs_url",
                disabled,
                ui,
                layer,
            ))
            .child(self.field_pair(
                workspace,
                "saml_slo_url",
                "saml_audience",
                disabled,
                ui,
                layer,
            ))
            .child(self.field(workspace, "saml_name_id_field", disabled, "", ui, layer))
            .child(disclosure_section(
                "saml-signing",
                "Signing and Encryption",
                workspace.disclosures.contains("saml-signing"),
                Some(signing_body),
                ui,
            ))
            .child(disclosure_section(
                "saml-mappings",
                "SAML attribute mappings",
                workspace.disclosures.contains("saml-mappings"),
                Some(mappings_body),
                ui,
            ));

        col()
            .key("environment-saml")
            .w_full()
            .gap(16.0)
            .child(self.section_header(
                "SAML",
                "Configure scimtest as the identity provider for your service provider.",
                "saml_enabled",
                &state,
                workspace.busy,
                ui,
            ))
            .child(fields)
    }

    fn scim(&self, workspace: &Workspace, ui: &Ui, layer: &mut Vec<El>) -> El {
        let enabled = self.toggle("scim_enabled");
        let disabled = workspace.busy || !enabled;
        let state = self.scim_state();
        let p = ui.p;

        let mut test_row = row().w_full().gap(10.0).center_y().child(
            Button::new(if self.scim_testing {
                "Testing…"
            } else {
                "Test connection"
            })
            .variant(ButtonVariant::Outline)
            .disabled(disabled || self.scim_testing)
            .on_press(|s: &mut Workspace| s.test_scim_connection())
            .build(&ui.k)
            .key("test-scim-connection"),
        );
        if let Some((ok, message)) = &self.scim_test_status {
            test_row = test_row.child(
                font_text(
                    message.clone(),
                    12.0,
                    400.0,
                    if *ok { p.success } else { p.danger },
                    ui,
                )
                .key("test-scim-status")
                .grow(1.0)
                .min_w(0.0)
                .wrap(),
            );
        }

        let capabilities_summary = match self.scim_capabilities {
            Some((patch, filter)) => format!(
                "PATCH: {} · Filters: {}",
                if patch { "supported" } else { "not supported" },
                if filter { "supported" } else { "not supported" }
            ),
            None => "Tested automatically when you run Test connection.".into(),
        };

        let fields = col()
            .w_full()
            .gap(16.0)
            .dim(if enabled { 1.0 } else { 0.58 })
            .child(self.field(workspace, "scim_base_url", disabled, "", ui, layer))
            .child(self.field(
                workspace,
                "scim_bearer_token",
                disabled,
                if self.editing && !self.value("scim_bearer_token").is_empty() {
                    "Leave blank to keep existing"
                } else {
                    ""
                },
                ui,
                layer,
            ))
            .child(test_row)
            .child(
                col()
                    .w_full()
                    .gap(4.0)
                    .child(font_text(
                        "Provider capabilities",
                        12.0,
                        SEMIBOLD,
                        p.text,
                        ui,
                    ))
                    .child(
                        caption(capabilities_summary, ui)
                            .key("scim-capabilities-summary")
                            .w_full()
                            .wrap(),
                    ),
            )
            .child(self.labeled_toggle_row(
                "Trace",
                "scim_auto_open_trace",
                "Auto-open after sync and import",
                disabled,
                false,
                ui,
            ));

        col()
            .key("environment-scim")
            .w_full()
            .gap(16.0)
            .child(self.section_header(
                "SCIM",
                "Provision this environment's users and groups to your app.",
                "scim_enabled",
                &state,
                workspace.busy,
                ui,
            ))
            .child(fields)
    }

    fn review(
        &self,
        workspace: &Workspace,
        name: &TextEdit,
        slug: &TextEdit,
        id: Option<&str>,
        ui: &Ui,
    ) -> El {
        let p = ui.p;
        let resolved_name = if name.text.trim().is_empty() {
            "Not named"
        } else {
            name.text.trim()
        };
        let resolved_slug = endpoint(name, slug);
        let slug_display = if resolved_slug.is_empty() {
            "Not set"
        } else {
            resolved_slug.as_str()
        };

        let mut tiles = row().key("review-integrations").w_full().gap(10.0);
        for (label, key, step_index, state) in [
            ("OIDC", "oidc_enabled", 1usize, self.oidc_state()),
            ("SAML", "saml_enabled", 2usize, self.saml_state()),
            ("SCIM", "scim_enabled", 3usize, self.scim_state()),
        ] {
            let (pill_label, pill_color) = if !state.enabled {
                ("Not set up", p.muted)
            } else if state.configured {
                ("Configured", p.success)
            } else {
                ("Incomplete", p.warn)
            };
            tiles = tiles.child(
                row()
                    .key(format!("review-{key}"))
                    .role("button")
                    .label(format!("{label}: {pill_label}"))
                    .focusable(true)
                    .cursor(Cursor::Pointer)
                    .grow(1.0)
                    .min_w(0.0)
                    .gap(10.0)
                    .padding(12.0)
                    .center_y()
                    .radius(8.0)
                    .border(1.0, p.line)
                    .fill(p.soft)
                    .hover(p.card)
                    .on_press(move |s: &mut Workspace| s.set_environment_step(step_index))
                    .child(
                        col()
                            .grow(1.0)
                            .min_w(0.0)
                            .gap(2.0)
                            .child(font_text(label, 13.0, SEMIBOLD, p.strong, ui))
                            .child(caption(state.detail, ui).truncate()),
                    )
                    .child(status_pill(pill_label, pill_color, ui)),
            );
        }

        let mut content = col()
            .key("environment-review")
            .w_full()
            .gap(16.0)
            .child(section_title(
                "Review environment",
                "Confirm the environment and integrations before saving.",
                ui,
            ))
            .child(
                row()
                    .w_full()
                    .gap(10.0)
                    .child(review_value(
                        "review-name",
                        "Environment name",
                        resolved_name,
                        false,
                        ui,
                    ))
                    .child(review_value(
                        "review-slug",
                        "Endpoint name",
                        slug_display,
                        true,
                        ui,
                    )),
            )
            .child(tiles)
            .child(
                font_text(
                    "Select an integration to make corrections, or save the environment to apply these settings.",
                    12.0,
                    400.0,
                    p.muted,
                    ui,
                )
                .w_full()
                .wrap(),
            );
        let Some(id) = id else {
            return content;
        };
        let export = |key: &'static str, label: &'static str, save: bool| {
            let id = id.to_owned();
            Button::new(label)
                .variant(ButtonVariant::Outline)
                .disabled(workspace.busy)
                .on_press_tx(move |s: &mut Workspace, tx: &mut Tx| {
                    s.export_connection(id.clone(), Export::Config, save, tx)
                })
                .build(&ui.k)
                .key(key)
        };
        content = content.child(
            row()
                .key("connection-export")
                .gap(8.0)
                .child(export("copy-connection", "Copy config JSON", false))
                .child(export("save-connection", "Save config JSON…", true)),
        );
        content
    }

    /// The OIDC endpoints and credentials to enter in the app under test.
    fn oidc_setup(&self, workspace: &Workspace, slug: &str, id: Option<&str>, ui: &Ui) -> El {
        let issuer = (!slug.is_empty()).then(|| format!("{}/oidc/{slug}", self.base));
        let url = |path: &str| issuer.as_ref().map(|issuer| format!("{issuer}{path}"));
        let mut rows = vec![
            setup_url("oidc-issuer", "Issuer", issuer.clone(), ui),
            setup_url(
                "oidc-discovery",
                "Discovery",
                url("/.well-known/openid-configuration"),
                ui,
            ),
            setup_url("oidc-authorize", "Authorize URL", url("/authorize"), ui),
            setup_url("oidc-token", "Token URL", url("/token"), ui),
            setup_url("oidc-jwks", "JWKS URL", url("/jwks"), ui),
        ];
        let client_id = self.value("oidc_client_id").trim();
        if !client_id.is_empty() {
            rows.push(setup_row(
                "oidc-client-id",
                "Client ID",
                setup_text(client_id, ui),
                Some(client_id.to_owned()),
                None,
                ui,
            ));
        }
        let secret = self.value("oidc_client_secret");
        if !self.toggle("oidc_public_client") && !secret.is_empty() {
            let revealed = self.revealed.contains("oidc_setup_secret");
            let shown = if revealed {
                secret.to_owned()
            } else {
                "•".repeat(secret.chars().count().min(24))
            };
            let reveal_btn = Button::new(if revealed { "Hide" } else { "Reveal" })
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(|s: &mut Workspace| {
                    if let Some(settings) = form(s)
                        && !settings.revealed.remove("oidc_setup_secret")
                    {
                        settings.revealed.insert("oidc_setup_secret");
                    }
                })
                .build(&ui.k)
                .key("oidc-client-secret-reveal")
                .label(if revealed {
                    "Hide client secret"
                } else {
                    "Reveal client secret"
                });
            rows.push(setup_row(
                "oidc-client-secret",
                "Client secret",
                setup_text(shown, ui).label(if revealed {
                    "Client secret"
                } else {
                    "Client secret, hidden"
                }),
                Some(secret.to_owned()),
                Some(reveal_btn),
                ui,
            ));
        }
        let mut actions = Vec::new();
        if let Some(id) = id {
            actions.push(export_button(
                workspace,
                id,
                Export::Config,
                "save-oidc-config",
                "Download config JSON",
                ui,
            ));
        }
        setup_panel("oidc-setup", rows, actions, ui)
    }

    /// The SAML endpoints and signing certificate to enter in the app under test.
    fn saml_setup(&self, workspace: &Workspace, slug: &str, id: Option<&str>, ui: &Ui) -> El {
        let prefix = (!slug.is_empty()).then(|| format!("{}/saml/{slug}", self.base));
        let url = |path: &str| prefix.as_ref().map(|prefix| format!("{prefix}{path}"));
        let p = ui.p;
        let certificate = match &self.certificate {
            Some(pem) => setup_row(
                "saml-certificate",
                "Certificate",
                col()
                    .w_full()
                    .max_h(120.0)
                    .radius(6.0)
                    .border(1.0, p.line)
                    .fill(p.card)
                    .clip_rounded(6.0)
                    .scroll(ScrollSpec {
                        stick_bottom: false,
                    })
                    .child(
                        rune::text(pem.trim_end().to_owned())
                            .font(TextStyle {
                                size: 11.0,
                                ..ui.k.ty.mono
                            })
                            .color(p.text)
                            .w_full()
                            .wrap_anywhere()
                            .selectable(true)
                            .padding(12.0),
                    ),
                Some(pem.clone()),
                None,
                ui,
            ),
            None => setup_row(
                "saml-certificate",
                "Certificate",
                caption("Save the environment to show its signing certificate.", ui)
                    .w_full()
                    .wrap(),
                None,
                None,
                ui,
            ),
        };
        let rows = vec![
            setup_url("saml-sso", "Sign-on URL", url("/sso"), ui),
            setup_url("saml-slo", "Single Logout URL", url("/slo"), ui),
            setup_url("saml-idp-entity", "IDP entity ID", url("/metadata"), ui),
            certificate,
        ];
        let mut actions = Vec::new();
        if let Some(id) = id {
            actions.push(export_button(
                workspace,
                id,
                Export::Metadata,
                "save-saml-metadata",
                "Download metadata XML",
                ui,
            ));
            actions.push(export_button(
                workspace,
                id,
                Export::Certificate,
                "save-saml-certificate",
                "Download certificate",
                ui,
            ));
        }
        setup_panel("saml-setup", rows, actions, ui)
    }

    fn section_header(
        &self,
        title: &'static str,
        description: &'static str,
        key: &'static str,
        state: &ProtocolState,
        busy: bool,
        ui: &Ui,
    ) -> El {
        let enabled = state.enabled;
        let pill_color = if !enabled {
            ui.p.muted
        } else if state.configured {
            ui.p.success
        } else {
            ui.p.warn
        };
        let pill_label = if state.configured {
            "✓ Configured"
        } else {
            state.status_label
        };
        row()
            .w_full()
            .items_start()
            .gap(16.0)
            .child(section_title(title, description, ui))
            .child(
                row()
                    .gap(10.0)
                    .center_y()
                    .child(status_pill(pill_label, pill_color, ui).key(format!("{key}-status")))
                    .child(
                        caption(if enabled { "Enabled" } else { "Disabled" }, ui)
                            .key(format!("{key}-state"))
                            .a11y_hidden(),
                    )
                    .child(
                        Switch::new(enabled)
                            .label(format!("{title} enabled"))
                            .hide_label()
                            .disabled(busy)
                            .on_toggle(move |s: &mut Workspace| flip(s, key))
                            .build(&ui.k)
                            .key(format!("{key}-switch")),
                    ),
            )
    }

    fn oidc_state(&self) -> ProtocolState {
        if !self.toggle("oidc_enabled") {
            return ProtocolState {
                enabled: false,
                configured: false,
                status_label: "Disabled",
                detail: "Not included".into(),
            };
        }
        let client_id = self.value("oidc_client_id").trim();
        let redirects: Vec<&str> = self
            .value("oidc_redirect_uris")
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect();
        let allow_any = self.toggle("allow_any_oidc_redirect");
        if client_id.is_empty() {
            return ProtocolState {
                enabled: true,
                configured: false,
                status_label: "Incomplete",
                detail: "Client ID is missing".into(),
            };
        }
        if redirects.iter().any(|uri| !is_http_url(uri)) {
            return ProtocolState {
                enabled: true,
                configured: false,
                status_label: "Incomplete",
                detail: "A redirect URI is invalid".into(),
            };
        }
        if !allow_any && redirects.is_empty() {
            return ProtocolState {
                enabled: true,
                configured: false,
                status_label: "Incomplete",
                detail: "Redirect URI is missing".into(),
            };
        }
        let detail = if allow_any && redirects.is_empty() {
            "Any redirect URI allowed".into()
        } else if redirects.len() == 1 {
            "1 redirect URI".into()
        } else {
            format!("{} redirect URIs", redirects.len())
        };
        ProtocolState {
            enabled: true,
            configured: true,
            status_label: "Configured",
            detail,
        }
    }

    fn saml_state(&self) -> ProtocolState {
        if !self.toggle("saml_enabled") {
            return ProtocolState {
                enabled: false,
                configured: false,
                status_label: "Disabled",
                detail: "Not included".into(),
            };
        }
        let entity_id = self.value("saml_entity_id").trim();
        let acs_url = self.value("saml_acs_url").trim();
        let req_cert = self.value("saml_request_certificate_pem").trim();
        if entity_id.is_empty() {
            return ProtocolState {
                enabled: true,
                configured: false,
                status_label: "Incomplete",
                detail: "SP entity ID is missing".into(),
            };
        }
        if acs_url.is_empty() {
            return ProtocolState {
                enabled: true,
                configured: false,
                status_label: "Incomplete",
                detail: "ACS URL is missing".into(),
            };
        }
        if !is_http_url(acs_url) {
            return ProtocolState {
                enabled: true,
                configured: false,
                status_label: "Incomplete",
                detail: "ACS URL is invalid".into(),
            };
        }
        let detail = if !req_cert.is_empty() {
            "Signed requests required".into()
        } else {
            acs_url.to_owned()
        };
        ProtocolState {
            enabled: true,
            configured: true,
            status_label: "Configured",
            detail,
        }
    }

    fn scim_state(&self) -> ProtocolState {
        if !self.toggle("scim_enabled") {
            return ProtocolState {
                enabled: false,
                configured: false,
                status_label: "Disabled",
                detail: "Not included".into(),
            };
        }
        let base_url = self.value("scim_base_url").trim();
        let token = self.value("scim_bearer_token").trim();
        if base_url.is_empty() {
            return ProtocolState {
                enabled: true,
                configured: false,
                status_label: "Incomplete",
                detail: "Base URL is missing".into(),
            };
        }
        if validate_http_url("SCIM base URL", base_url, true).is_err() {
            return ProtocolState {
                enabled: true,
                configured: false,
                status_label: "Incomplete",
                detail: "Base URL is invalid".into(),
            };
        }
        if token.is_empty() {
            return ProtocolState {
                enabled: true,
                configured: false,
                status_label: "Incomplete",
                detail: "Bearer token is missing".into(),
            };
        }
        ProtocolState {
            enabled: true,
            configured: true,
            status_label: "Configured",
            detail: base_url.to_owned(),
        }
    }

    /// The problem with `section`, if it is in use and a required value is blank.
    pub fn section_error(&self, name: &TextEdit, section: Section) -> Option<String> {
        if section == Section::General && name.text.trim().is_empty() {
            return Some("Enter an environment name.".into());
        }
        match section {
            Section::General | Section::Review => None,
            Section::Oidc => {
                if !self.toggle("oidc_enabled") {
                    return None;
                }
                let mut missing = Vec::new();
                if self.value("oidc_client_id").trim().is_empty() {
                    missing.push("Client ID");
                }
                if !self.toggle("allow_any_oidc_redirect")
                    && self.value("oidc_redirect_uris").trim().is_empty()
                {
                    missing.push("Redirect URIs");
                }
                (!missing.is_empty()).then(|| format!("OIDC needs {}.", missing.join(", ")))
            }
            Section::Saml => {
                if !self.toggle("saml_enabled") {
                    return None;
                }
                let mut missing = Vec::new();
                if self.value("saml_entity_id").trim().is_empty() {
                    missing.push("SP entity ID");
                }
                if self.value("saml_acs_url").trim().is_empty() {
                    missing.push("ACS URL");
                }
                (!missing.is_empty()).then(|| format!("SAML needs {}.", missing.join(", ")))
            }
            Section::Scim => {
                if !self.toggle("scim_enabled") {
                    return None;
                }
                let mut missing = Vec::new();
                if self.value("scim_base_url").trim().is_empty() {
                    missing.push("SCIM base URL");
                }
                if self.value("scim_bearer_token").trim().is_empty() {
                    missing.push("Bearer token");
                }
                (!missing.is_empty()).then(|| format!("SCIM needs {}.", missing.join(", ")))
            }
        }
    }

    /// The first section, in wizard order, with a problem.
    pub fn first_error(&self, name: &TextEdit) -> Option<(Section, String)> {
        [
            Section::General,
            Section::Oidc,
            Section::Saml,
            Section::Scim,
        ]
        .into_iter()
        .find_map(|section| {
            self.section_error(name, section)
                .map(|message| (section, message))
        })
    }

    fn value(&self, key: &str) -> &str {
        self.text.get(key).map_or("", |edit| edit.text.as_str())
    }

    fn toggle(&self, key: &str) -> bool {
        self.toggles.get(key).copied().unwrap_or(false)
    }

    #[cfg(test)]
    pub(super) fn scim_test_done(&self) -> bool {
        !self.scim_testing && self.scim_test_status.is_some()
    }

    fn toggle_row(
        &self,
        key: &'static str,
        label: &'static str,
        disabled: bool,
        tunnel_connected: bool,
        ui: &Ui,
    ) -> El {
        let help = toggle_hint(key, tunnel_connected);
        let checkbox = Checkbox::new(self.toggle(key))
            .label(label)
            .disabled(disabled)
            .on_toggle(move |s: &mut Workspace| flip(s, key))
            .build(&ui.k)
            .key(key);
        if help.is_empty() {
            return checkbox;
        }
        col()
            .w_full()
            .gap(4.0)
            .child(checkbox.description(help))
            .child(caption(help, ui).pl(28.0).w_full().wrap().a11y_hidden())
    }

    fn labeled_toggle_row(
        &self,
        heading: &'static str,
        key: &'static str,
        label: &'static str,
        disabled: bool,
        tunnel_connected: bool,
        ui: &Ui,
    ) -> El {
        col()
            .w_full()
            .gap(6.0)
            .child(font_text(heading, 12.0, SEMIBOLD, ui.p.text, ui))
            .child(self.toggle_row(key, label, disabled, tunnel_connected, ui))
    }

    fn field_pair(
        &self,
        workspace: &Workspace,
        left: &'static str,
        right: &'static str,
        disabled: bool,
        ui: &Ui,
        layer: &mut Vec<El>,
    ) -> El {
        two_columns(
            self.field(workspace, left, disabled, "", ui, layer),
            self.field(workspace, right, disabled, "", ui, layer),
        )
    }

    fn field(
        &self,
        workspace: &Workspace,
        key: &'static str,
        disabled: bool,
        custom_placeholder: &str,
        ui: &Ui,
        layer: &mut Vec<El>,
    ) -> El {
        let (Some(field), Some(edit)) = (
            TEXT_FIELDS.iter().find(|field| field.key == key),
            self.text.get(key),
        ) else {
            return el();
        };
        let label = field.label;
        let placeholder_text = if custom_placeholder.is_empty() {
            placeholder(key)
        } else {
            custom_placeholder
        };
        let control = match field.kind {
            Kind::Lines => TextArea::new(edit)
                .width(None)
                .label(label)
                .placeholder(placeholder_text)
                .auto_grow(3, 6)
                .disabled(disabled)
                .on_edit(move |s: &mut Workspace| setting(s, key))
                .on_change(|s: &mut Workspace, _: &mut Tx| s.editor_dirty = true)
                .build(&ui.k)
                .key("input"),
            Kind::Choice(choices) => {
                let current = edit.text.as_str();
                let shown = choices
                    .iter()
                    .find(|(value, _)| *value == current)
                    .map_or(current, |(_, label)| *label)
                    .to_owned();
                let options = choices
                    .iter()
                    .map(|&(value, choice)| {
                        Choice::new(choice, move |s: &mut Workspace| {
                            if let Some(settings) = form(s) {
                                settings.text.insert(key, TextEdit::new(value));
                                s.editor_dirty = true;
                            }
                        })
                        .checked(value == current)
                    })
                    .collect();
                dropdown(
                    workspace,
                    &format!("{key}-picker"),
                    shown.clone(),
                    None,
                    disabled,
                    options,
                    ui,
                    layer,
                )
                .label(format!("{label}: {shown}"))
            }
            Kind::Secret => {
                let revealed = self.revealed.contains(key);
                TextInput::new(edit)
                    .width(None)
                    .label(label)
                    .placeholder(placeholder_text)
                    .secure()
                    .revealed(revealed)
                    .trailing(
                        IconButton::new(&icons::EYE)
                            .variant(IconButtonVariant::Ghost)
                            .label(if revealed {
                                format!("Hide {label}")
                            } else {
                                format!("Show {label}")
                            })
                            .disabled(disabled)
                            .on_press(move |s: &mut Workspace| {
                                if let Some(settings) = form(s)
                                    && !settings.revealed.remove(key)
                                {
                                    settings.revealed.insert(key);
                                }
                            })
                            .build(&ui.k)
                            .key("reveal")
                            .checked(revealed),
                    )
                    .disabled(disabled)
                    .on_edit(move |s: &mut Workspace| setting(s, key))
                    .on_change(|s: &mut Workspace, _: &mut Tx| s.editor_dirty = true)
                    .build(&ui.k)
                    .key("input")
            }
            Kind::Text | Kind::Number => TextInput::new(edit)
                .width(None)
                .label(label)
                .placeholder(placeholder_text)
                .disabled(disabled)
                .on_edit(move |s: &mut Workspace| setting(s, key))
                .on_change(|s: &mut Workspace, _: &mut Tx| s.editor_dirty = true)
                .build(&ui.k)
                .key("input"),
        };
        let mut column = col()
            .key(key)
            .grow(1.0)
            .min_w(0.0)
            .gap(8.0)
            .child(font_text(label, 12.0, SEMIBOLD, ui.p.text, ui).a11y_hidden())
            .child(control);
        let help = hint(key);
        if !help.is_empty() {
            column = column.child(caption(help, ui).w_full().wrap());
        }
        column
    }
}

impl Workspace {
    /// Moves the wizard to `section` and explains why the change was blocked.
    pub(super) fn show_environment_error(&mut self, section: Section, message: String) {
        if let Some(settings) = form(self) {
            settings.section = section;
        }
        self.fail(message);
    }

    /// Tests the SCIM connection using the current wizard fields.
    fn test_scim_connection(&mut self) {
        let Some(Editor::Environment { id, settings, .. }) = &mut self.editor else {
            return;
        };
        if !settings.toggle("scim_enabled") || settings.scim_testing {
            return;
        }
        let base_url = settings.value("scim_base_url").trim().to_owned();
        let bearer_token = settings.value("scim_bearer_token").trim().to_owned();
        let persona = settings.value("persona").trim().to_owned();
        let env_id = id.clone();

        let matches_saved = env_id.as_deref().is_some_and(|saved_id| {
            self.directories.iter().any(|dir| {
                dir.environment.id == saved_id
                    && dir.environment.settings.scim_enabled
                    && dir.environment.settings.scim_base_url.trim_end_matches('/')
                        == base_url.trim_end_matches('/')
                    && dir.environment.settings.scim_bearer_token == bearer_token
            })
        });

        settings.scim_testing = true;
        settings.scim_test_status = Some((false, "Testing connection…".into()));

        let service = self.scim_service.clone();
        self.task(
            async move {
                if matches_saved && let Some(saved_id) = env_id {
                    service.discover(saved_id, true).await
                } else {
                    let temp_settings = EnvironmentSettings {
                        scim_enabled: true,
                        scim_base_url: base_url,
                        scim_bearer_token: bearer_token,
                        persona: if persona.is_empty() {
                            "generic".into()
                        } else {
                            persona
                        },
                        ..Default::default()
                    };
                    let mut client = Client::new(temp_settings, Cancellation::default())?;
                    client
                        .discover()
                        .await
                        .map_err(|error| Error::Validation(error.to_string()))
                }
            },
            |s, result, _| {
                if let Some(settings) = form(s) {
                    settings.scim_testing = false;
                    match result {
                        Ok((patch, filter)) => {
                            let msg = if patch {
                                "Connection successful.".into()
                            } else {
                                "Connection successful. PATCH is not supported.".into()
                            };
                            settings.scim_test_status = Some((true, msg));
                            settings.scim_capabilities = Some((patch, filter));
                        }
                        Err(error) => {
                            settings.scim_test_status = Some((false, error.to_string()));
                        }
                    }
                }
            },
        );
    }
}

fn section_title(title: &'static str, description: &'static str, ui: &Ui) -> El {
    col()
        .grow(1.0)
        .min_w(0.0)
        .gap(4.0)
        .child(font_text(title, 16.0, SEMIBOLD, ui.p.strong, ui).role("heading"))
        .child(caption(description, ui).w_full().wrap())
}

/// A labeled input with help text, for the general step's name fields.
#[allow(clippy::too_many_arguments)]
fn plain_input(
    key: &'static str,
    label: &'static str,
    help: &'static str,
    placeholder: &'static str,
    edit: &TextEdit,
    access: fn(&mut Workspace) -> &mut TextEdit,
    on_change: fn(&mut Workspace, &mut Tx),
    ui: &Ui,
) -> El {
    col()
        .key(key)
        .grow(1.0)
        .min_w(0.0)
        .gap(8.0)
        .child(font_text(label, 12.0, SEMIBOLD, ui.p.text, ui).a11y_hidden())
        .child(
            TextInput::new(edit)
                .width(None)
                .label(label)
                .placeholder(placeholder)
                .on_edit(access)
                .on_change(on_change)
                .build(&ui.k)
                .key("input"),
        )
        .child(caption(help, ui).w_full().wrap())
}

/// The endpoint name the environment's URLs use once it is saved.
fn endpoint(name: &TextEdit, slug: &TextEdit) -> String {
    match slug.text.trim() {
        "" => slugify(&name.text),
        slug => slugify(slug),
    }
}

/// A bordered panel of values to copy into the app under test, with optional save buttons.
fn setup_panel(key: &'static str, rows: Vec<El>, actions: Vec<El>, ui: &Ui) -> El {
    let mut panel = col()
        .key(key)
        .role("group")
        .label("Copy these values into your app")
        .w_full()
        .gap(12.0)
        .padding(16.0)
        .radius(8.0)
        .border(1.0, ui.p.line)
        .fill(ui.p.soft)
        .child(
            font_text(
                "COPY THESE VALUES INTO YOUR APP",
                11.0,
                SEMIBOLD,
                ui.p.muted,
                ui,
            )
            .a11y_hidden(),
        );
    for row in rows {
        panel = panel.child(row);
    }
    if !actions.is_empty() {
        panel = panel.child(row().key("actions").gap(8.0).children(actions));
    }
    panel
}

/// A labeled value with a button that copies `copy`; without one the button is disabled.
fn setup_row(
    key: &'static str,
    label: &'static str,
    value: El,
    copy: Option<String>,
    extra: Option<El>,
    ui: &Ui,
) -> El {
    let button = IconButton::new(&icons::COPY)
        .label(format!("Copy {label}"))
        .help(format!("Copy {label}"))
        .disabled(copy.is_none());
    let button = match copy {
        Some(copy) => button.on_press_tx(move |s: &mut Workspace, tx: &mut Tx| {
            tx.copy(copy.clone());
            s.message = format!("{label} copied");
            s.failed = false;
        }),
        None => button,
    };
    let mut r = row()
        .key(key)
        .w_full()
        .gap(10.0)
        .center_y()
        .child(
            font_text(label, 12.0, SEMIBOLD, ui.p.muted, ui)
                .w(120.0)
                .wrap()
                .a11y_hidden(),
        )
        .child(
            el().grow(1.0)
                .min_w(0.0)
                .child(value.key(format!("{key}-value"))),
        );
    if let Some(extra) = extra {
        r = r.child(extra);
    }
    r.child(button.build(&ui.k).key(format!("{key}-copy")))
}

/// A setup row for a URL, which needs an endpoint name to exist.
fn setup_url(key: &'static str, label: &'static str, url: Option<String>, ui: &Ui) -> El {
    match url {
        Some(url) => setup_row(key, label, setup_text(url.clone(), ui), Some(url), None, ui),
        None => setup_row(
            key,
            label,
            caption("Enter an endpoint name to generate this URL", ui)
                .w_full()
                .wrap(),
            None,
            None,
            ui,
        ),
    }
}

fn setup_text(value: impl Into<String>, ui: &Ui) -> El {
    rune::text(value.into())
        .font(TextStyle {
            size: 12.0,
            ..ui.k.ty.mono
        })
        .color(ui.p.text)
        .w_full()
        .wrap_anywhere()
        .selectable(true)
}

/// A button that saves the environment's `export` to a file the user picks.
fn export_button(
    workspace: &Workspace,
    id: &str,
    export: Export,
    key: &'static str,
    label: &'static str,
    ui: &Ui,
) -> El {
    let id = id.to_owned();
    Button::new(label)
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .disabled(workspace.busy)
        .on_press_tx(move |s: &mut Workspace, tx: &mut Tx| {
            s.export_connection(id.clone(), export, true, tx)
        })
        .build(&ui.k)
        .key(key)
}

fn review_value(key: &'static str, label: &'static str, value: &str, mono: bool, ui: &Ui) -> El {
    col()
        .key(key)
        .grow(1.0)
        .min_w(0.0)
        .gap(4.0)
        .padding(12.0)
        .radius(8.0)
        .border(1.0, ui.p.line)
        .fill(ui.p.soft)
        .child(caption(label, ui))
        .child(
            rune::text(value.to_owned())
                .font(if mono {
                    ui.mono(13.0, SEMIBOLD)
                } else {
                    ui.font(13.0, SEMIBOLD)
                })
                .color(ui.p.strong)
                .truncate(),
        )
}
