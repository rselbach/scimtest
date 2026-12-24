use super::{ApiState, chooser, oidc};
use crate::{
    model::Environment,
    oidc::{Parameters, ProtocolError},
    tunnel::{LIFETIME, Poll},
};
use axum::{
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{Html, IntoResponse, Response},
};

pub(super) const HEADER: &str = "x-scimtest-pairing";
#[derive(Clone)]
pub(super) struct Challenge;

pub(super) struct Browser {
    pub paired: bool,
    pub session: String,
    pub submitted: bool,
}

// Use the very same directory snapshot for the grant check and issuance. An
// unpaired request may undergo protocol validation, but cannot select a user
// or reuse a session (including prompt=none).
pub(super) fn browser(
    state: &ApiState,
    environment: &Environment,
    headers: &HeaderMap,
    values: &Parameters,
    post: bool,
) -> Result<Browser, ProtocolError> {
    let slug = &environment.slug;
    let paired = !state.tunneled
        || state.tunnel.browser_paired(
            &environment.id,
            &oidc::cookie_value(headers, &format!("scimtest_pair_{slug}")),
        )?;
    let submitted = post && (!state.tunneled || chooser::interactive(values));
    if submitted && !paired {
        return Err(ProtocolError {
            status: 403,
            ..ProtocolError::new(
                "access_denied",
                "Browser pairing required. Restart sign-in.",
            )
        });
    }
    Ok(Browser {
        paired,
        session: if paired {
            oidc::cookie(headers, slug)
        } else {
            String::new()
        },
        submitted,
    })
}

pub(super) fn challenge(
    state: &ApiState,
    environment: &Environment,
    headers: &HeaderMap,
    values: &Parameters,
    action: &str,
) -> Result<Response, ProtocolError> {
    let agent = headers
        .get(header::USER_AGENT)
        .and_then(|h| h.to_str().ok())
        .unwrap_or_default();
    let (secret, code) = state.tunnel.begin_pairing(environment, agent)?;
    let id = &secret[..16];
    let nonce = crate::oidc::random_secret(18);
    let name = oidc::escape(&environment.name);
    let seconds = LIFETIME.as_secs();
    let html = format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Pair this browser · {name}</title><style>{}
main {{ display:block; padding:26px; text-align:center; max-width:390px; max-height:none }}
svg {{ color:var(--accent); margin:0 auto 14px }}
p {{ margin:10px auto; text-wrap:pretty; overflow-wrap:anywhere }}
strong {{ display:inline; color:var(--text) }}
output {{ display:block; margin:18px auto 10px; width:fit-content; padding:10px 18px; background:var(--accent-soft); color:var(--accent-strong); border-radius:8px; font:600 34px/1.2 ui-monospace,monospace; letter-spacing:.08em; user-select:all }}
button {{ margin:6px 3px 0 }}
</style></head><body><main data-pairing="{id}" data-seconds="{seconds}">
<svg width="144" height="56" viewBox="0 0 144 56" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
<rect x="3" y="9" width="47" height="36" rx="5"/><path d="M3 19h47M10 14h.1m4 0h.1m4 0h.1"/>
<path stroke-width="3.5" stroke-dasharray=".2 5.6" d="M18 32h18"/><path stroke-width="2.6" stroke-dasharray=".1 6" d="M58 28h26"/>
<rect x="92" y="9" width="49" height="34" rx="4"/><path d="M112 43l-1 5m10-5 1 5m-15 0h19M116.5 16l9 3v6q0 6-9 11-9-5-9-11v-6zM113 25l2.5 2.5 5-5"/></svg>
<h1>Pair this browser</h1>
<p id="instructions">Select <strong>{name}</strong> in scimtest Desktop. Click <strong>Tunnel connected</strong> and enter this code.</p>
<output aria-label="Pairing code">{} {}</output>
<p id="remaining" role="timer"></p>
<noscript>Enable JavaScript and restart sign-in to pair this browser.</noscript>
<button hidden id="renew">Get a new code</button><button class="secondary" id="cancel">Cancel sign-in</button>
<form hidden method="post" action="{action}">{}</form>
</main><script nonce="{nonce}">{}</script></body></html>"#,
        include_str!("chooser.css"),
        &code[..3],
        &code[3..],
        chooser::hidden(values),
        include_str!("pairing.js")
    );
    let mut response = Html(html).into_response();
    response.extensions_mut().insert(Challenge);
    oidc::apply_security_headers(&mut response);
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response.headers_mut().insert(header::CONTENT_SECURITY_POLICY, header_value(format!(
        "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; connect-src 'self'; form-action 'self'"
    ))?);
    let path = oidc::cookie_path(state);
    response.headers_mut().insert(header::SET_COOKIE, header_value(format!(
        "scimtest_pending_{id}={secret}; Path={path}; Max-Age={seconds}; HttpOnly; Secure; SameSite=Strict"
    ))?);
    Ok(response)
}

fn header_value(value: String) -> Result<HeaderValue, ProtocolError> {
    HeaderValue::from_str(&value)
        .map_err(|_| ProtocolError::new("server_error", "Invalid pairing header"))
}

// Reuse the existing sign-in route behind the IP check, outside traffic recording.
pub(super) fn poll(
    state: &ApiState,
    headers: &HeaderMap,
    slug: &str,
    prefix: &str,
) -> Result<Response, ProtocolError> {
    let value = headers[HEADER].to_str().unwrap_or_default();
    let (id, cancel) = value
        .strip_prefix("cancel ")
        .map_or((value, false), |id| (id, true));
    let secret = oidc::cookie_value(headers, &format!("scimtest_pending_{id}"));
    if id.len() != 16
        || !secret.starts_with(id)
        || !slug.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Ok(StatusCode::GONE.into_response());
    }
    let result = state.tunnel.poll_pairing(slug, &secret, cancel)?;
    let mut response = match result {
        Poll::Pending => StatusCode::ACCEPTED.into_response(),
        Poll::Gone => StatusCode::GONE.into_response(),
        Poll::Granted(token) => {
            let mut response = StatusCode::NO_CONTENT.into_response();
            // SAML POST binding starts with a cross-site form submission.
            let grant = format!(
                "scimtest_pair_{slug}={token}; Path={prefix}/; Secure; HttpOnly; SameSite=None"
            );
            response
                .headers_mut()
                .insert(header::SET_COOKIE, header_value(grant)?);
            response
        }
    };
    oidc::apply_security_headers(&mut response);
    Ok(response)
}
