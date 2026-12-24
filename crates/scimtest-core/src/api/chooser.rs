use super::{
    ApiState, keys,
    oidc::{self, escape},
};
use crate::{
    model::{Directory, Environment, User},
    oidc::{ChooserOptions, Parameters, ProtocolError},
};
use axum::{
    http::{HeaderMap, HeaderValue, header},
    response::{Html, IntoResponse, Response},
};

const INTERACTIVE: [&str; 4] = ["user_id", "login_identifier", "continue_session", "deny"];

pub(super) fn merge_submission(values: &mut Parameters, form: Parameters) {
    // SAML forms must preserve signed query parameters. A choice supplied
    // on the original GET must never override the button the user pressed.
    if INTERACTIVE.iter().any(|key| form.contains_key(*key)) {
        for key in INTERACTIVE {
            values.remove(key);
        }
    }
    values.extend(form);
}

pub(super) fn interactive(values: &Parameters) -> bool {
    INTERACTIVE.iter().any(|key| values.contains_key(*key))
}

pub(super) fn verify_submission(
    state: &ApiState,
    environment: &Environment,
    flow: &str,
    headers: &HeaderMap,
    values: &Parameters,
) -> Result<(), ProtocolError> {
    if !interactive(values) {
        return Ok(());
    }
    let forbidden = || ProtocolError {
        status: 403,
        ..ProtocolError::new("access_denied", "invalid chooser submission")
    };
    if headers.get_all("sec-fetch-site").iter().any(|v| {
        v.to_str()
            .map_or(true, |s| s.eq_ignore_ascii_case("cross-site"))
    }) {
        return Err(forbidden());
    }
    if headers.contains_key(header::ORIGIN) {
        let base = keys::effective_base(&state.store, &state.tunnel, &state.host, headers)?;
        let origin = url::Url::parse(&base)
            .map_err(|_| forbidden())?
            .origin()
            .ascii_serialization();
        let local = format!("http://{}", state.host);
        for value in headers.get_all(header::ORIGIN) {
            let supplied = value.to_str().map_err(|_| forbidden())?;
            if supplied != origin && (state.tunneled || supplied != local) {
                return Err(forbidden());
            }
        }
    }
    let token = values.get("csrf_token").ok_or_else(forbidden)?;
    let cookie = oidc::cookie_value(headers, &format!("scimtest_csrf_{}", environment.slug));
    if !state
        .identity
        .consume_chooser_csrf(&environment.id, flow, &cookie, token)?
    {
        return Err(forbidden());
    }
    Ok(())
}

pub(super) fn render(
    state: &ApiState,
    flow: &'static str,
    headers: &HeaderMap,
    directory: &Directory,
    values: &Parameters,
    mut options: ChooserOptions,
) -> Result<Response, ProtocolError> {
    let name = format!("scimtest_csrf_{}", directory.environment.slug);
    let mut binding = oidc::cookie_value(headers, &name);
    let fresh = binding.len() != 43
        || !binding
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
    if fresh {
        binding = crate::oidc::random_secret(32);
    }
    options.csrf_token =
        state
            .identity
            .issue_chooser_csrf(&directory.environment.id, flow, &binding)?;
    let mut response = Html(chooser(flow, directory, values, &options)).into_response();
    oidc::apply_security_headers(&mut response);
    if fresh {
        let path = oidc::cookie_path(state);
        let secure = if state.tunneled { "; Secure" } else { "" };
        let cookie = format!("{name}={binding}; Path={path}; HttpOnly; SameSite=Lax{secure}");
        response.headers_mut().insert(
            header::SET_COOKIE,
            HeaderValue::from_str(&cookie)
                .map_err(|_| ProtocolError::new("server_error", "invalid chooser cookie"))?,
        );
    }
    Ok(response)
}

fn chooser(
    flow: &str,
    directory: &Directory,
    values: &Parameters,
    options: &ChooserOptions,
) -> String {
    let mut users = directory
        .projected_users()
        .into_iter()
        .filter(|user| user.fields.active && !user.deleted)
        .collect::<Vec<_>>();
    users.sort_by_key(display_name);
    let hinted_user = crate::oidc::login_hint_user(directory, &options.login_hint);
    if let Some(index) = users
        .iter()
        .position(|user| Some(user.id.as_str()) == hinted_user)
    {
        users[..=index].rotate_right(1);
    }
    let environment = &directory.environment;
    let identifier = environment.settings.chooser_mode == "identifier";
    // SAML redirect signatures cover the query. OIDC PAR handles have
    // already been redeemed, so submit only the resolved form.
    let (title, action) = if flow == "saml" {
        ("SAML sign-in", "")
    } else {
        ("OIDC sign-in", "authorize")
    };
    let app_name = escape(&environment.name);
    let hidden = format!(
        "<input type=\"hidden\" name=\"csrf_token\" value=\"{}\">{}",
        escape(&options.csrf_token),
        hidden(values)
    );
    let mut html = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>{title} · {app_name}</title><style>{}</style></head><body><main><header><h1>{title}</h1><p>{app_name}</p>",
        include_str!("chooser.css"),
    );
    if !options.fresh_reason.is_empty() {
        html.push_str(&format!(
            "<p class=\"fresh-note\">{app_name} requires a fresh sign-in ({}).</p>",
            escape(&options.fresh_reason)
        ));
    }
    if let Some(session) = &options.session {
        html.push_str(&format!(
            "<div class=\"session-option\" data-session><div><strong>Signed in as {}</strong><p class=\"user-meta\">{}, {} ago</p></div><form method=\"post\" action=\"{action}\">{hidden}<button type=\"submit\" name=\"continue_session\" value=\"1\">Reuse session</button></form></div>",
            escape(&session.user),session.strength,escape(&session.age),
        ));
    }
    html.push_str("</header>");
    if identifier || !users.is_empty() {
        html.push_str(&format!(
            "<form id=\"chooser-form\"{} method=\"post\" action=\"{action}\">{hidden}",
            if identifier {
                " class=\"identifier-form\""
            } else {
                ""
            }
        ));
        if identifier {
            html.push_str(&format!("<label class=\"identifier-field\">Username or email<input name=\"login_identifier\" value=\"{}\" autocomplete=\"username\" required autofocus></label>",escape(&options.login_hint)));
        } else {
            html.push_str("<div class=\"search-row\"><input type=\"search\" placeholder=\"Search name, username, or email\" aria-label=\"Search users\" aria-controls=\"user-list\" autocomplete=\"off\" autofocus data-user-search><span class=\"match-count\" aria-live=\"polite\" data-match-count></span></div><div class=\"user-list\" id=\"user-list\" role=\"radiogroup\" aria-label=\"Users\" data-user-list>");
            for user in &users {
                let name = display_name(user);
                let meta = if !user.fields.username.is_empty()
                    && user.fields.username != user.fields.email
                {
                    format!("{} · {}", user.fields.username, user.fields.email)
                } else {
                    user.fields.email.clone()
                };
                html.push_str(&format!("<label class=\"user-option\" data-user-option data-search=\"{}\"><input type=\"radio\" name=\"user_id\" value=\"{}\" required{}><div><strong>{}</strong><span class=\"user-meta\">{}</span></div></label>",
                    escape(&format!("{name} {} {}",user.fields.username,user.fields.email)),escape(&user.id),if user.id==options.selected_user_id { " checked" } else { "" },escape(&name),escape(&meta)));
            }
            html.push_str("<div class=\"no-matches\" hidden data-no-matches>No users match your search.</div></div>");
        }
        html.push_str("<div class=\"chooser-actions\"><label class=\"strength-field\">Sign-in method<select name=\"authn_strength\">");
        for (value, label) in [("password", "Password"), ("mfa", "Password + MFA")] {
            html.push_str(&format!(
                "<option value=\"{value}\"{}>{label}</option>",
                if options.selected_strength == value {
                    " selected"
                } else {
                    ""
                }
            ));
        }
        html.push_str("</select></label><button type=\"submit\" data-continue>Continue</button><button type=\"submit\" formnovalidate name=\"deny\" value=\"1\" class=\"secondary\" data-deny>Deny</button></div></form>");
    } else {
        html.push_str(&format!(
            "<div class=\"empty\"><span>Create an active user before starting sign-in.</span><form method=\"post\" action=\"{action}\" style=\"padding:0\">{hidden}<button type=\"submit\" formnovalidate name=\"deny\" value=\"1\" class=\"secondary\">Cancel and return to app</button></form></div>"
        ));
    }
    html.push_str("</main>");
    if !identifier && !users.is_empty() {
        html.push_str(&format!("<script>{}</script>", include_str!("chooser.js")));
    }
    html.push_str("</body></html>");
    html
}

pub(super) fn hidden(values: &Parameters) -> String {
    let mut fields = values
        .iter()
        .filter(|(key, _)| {
            !INTERACTIVE.contains(&key.as_str())
                && !matches!(
                    key.as_str(),
                    "authn_strength" | "csrf_token" | "client_secret"
                )
        })
        .collect::<Vec<_>>();
    fields.sort_by_key(|(key, _)| *key);
    fields
        .into_iter()
        .map(|(key, value)| {
            format!(
                "<input type=\"hidden\" name=\"{}\" value=\"{}\">",
                escape(key),
                escape(value)
            )
        })
        .collect()
}

fn display_name(user: &User) -> String {
    let name = format!("{} {}", user.fields.given_name, user.fields.family_name)
        .trim()
        .to_owned();
    if name.is_empty() {
        user.fields.username.clone()
    } else {
        name
    }
}
