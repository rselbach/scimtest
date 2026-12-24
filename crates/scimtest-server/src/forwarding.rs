use crate::{
    application::request_allowed,
    lock, network,
    server::{State, error, not_found},
    tunnel::Tunnel,
};
use axum::{
    body::{Body, Bytes, to_bytes},
    extract::Request,
    http::{HeaderName, HeaderValue, StatusCode},
    response::Response,
};
use futures_util::stream;
use scimtest_protocol::Message;
use std::{
    convert::Infallible,
    net::SocketAddr,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tokio::sync::oneshot;

struct Pending {
    tunnel: Arc<Tunnel>,
    id: u64,
}
impl Drop for Pending {
    fn drop(&mut self) {
        lock(&self.tunnel.pending).remove(&self.id);
    }
}

async fn read_body(body: Body, limit: usize, timeout: Duration) -> Result<Bytes, Response> {
    match tokio::time::timeout(timeout, to_bytes(body, limit)).await {
        Ok(Ok(body)) => Ok(body),
        Ok(Err(_)) => Err(error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request body too large",
        )),
        Err(_) => Err(error(StatusCode::REQUEST_TIMEOUT, "request body timed out")),
    }
}

pub(crate) async fn forward(
    state: Arc<State>,
    tunnel: Arc<Tunnel>,
    request: Request,
    peer: SocketAddr,
    host: &str,
) -> Response {
    if !request_allowed(
        &tunnel.routes,
        &format!("/{}", tunnel.id),
        request.method().as_str(),
        request.uri().path(),
    ) {
        return not_found();
    }
    if !lock(&tunnel.limiter).allow() {
        return error(StatusCode::TOO_MANY_REQUESTS, "tunnel rate limit exceeded");
    }
    let Ok(permit) = tunnel.slots.clone().try_acquire_owned() else {
        return error(StatusCode::TOO_MANY_REQUESTS, "tunnel busy");
    };
    tunnel.requests.fetch_add(1, Ordering::Relaxed);
    let (parts, body) = request.into_parts();
    let body = match read_body(
        body,
        state.config.max_body_bytes as usize,
        Duration::from_secs(30),
    )
    .await
    {
        Ok(body) => body,
        Err(response) => return response,
    };
    let stream_id = state
        .next_stream
        .fetch_add(1, Ordering::Relaxed)
        .wrapping_add(1);
    let (send, receive) = oneshot::channel();
    lock(&tunnel.pending).insert(stream_id, send);
    let _pending = Pending {
        tunnel: tunnel.clone(),
        id: stream_id,
    };
    let ip = network::client_ip(
        peer,
        &parts.headers,
        state.config.behind_proxy,
        &state.trusted,
    );
    let scheme = network::scheme(
        peer,
        &parts.headers,
        state.config.behind_proxy,
        &state.trusted,
    );
    let mut headers = parts.headers;
    network::remove_hop_headers(&mut headers);
    for (name, value) in [
        ("x-forwarded-for", ip.as_str()),
        ("x-forwarded-host", host),
        ("x-forwarded-proto", scheme.as_str()),
    ] {
        headers.remove(name);
        if let Ok(value) = HeaderValue::from_str(value) {
            headers.insert(HeaderName::from_static(name), value);
        }
    }
    let message = Message {
        kind: "request".into(),
        stream_id,
        method: parts.method.to_string(),
        path: parts
            .uri
            .path_and_query()
            .map_or("/", |value| value.as_str())
            .into(),
        host: host.into(),
        scheme,
        header: network::wire_headers(&headers),
        body: body.to_vec(),
        ..Default::default()
    };
    tokio::select! {
        _ = tunnel.closed.cancelled() => return error(StatusCode::BAD_GATEWAY,"tunnel disconnected"),
        result = tunnel.send.send(message) => if result.is_err() { return error(StatusCode::BAD_GATEWAY,"tunnel disconnected"); },
    }
    let message = tokio::select! {
        _ = tunnel.closed.cancelled() => return error(StatusCode::BAD_GATEWAY,"tunnel disconnected"),
        response = tokio::time::timeout(Duration::from_secs(120),receive) => match response {
            Ok(Ok(response)) => response,
            Ok(Err(_)) => return error(StatusCode::BAD_GATEWAY,"tunnel disconnected"),
            Err(_) => return error(StatusCode::GATEWAY_TIMEOUT,"tunnel response timed out"),
        }
    };
    if !message.error.is_empty() {
        return error(StatusCode::BAD_GATEWAY, &message.error);
    }
    let bytes = Bytes::from(message.body);
    // Keep the concurrency slot until the response drains or the client disconnects.
    let body = Body::from_stream(stream::unfold(
        (bytes, permit),
        |(mut bytes, permit)| async move {
            if bytes.is_empty() {
                return None;
            }
            let chunk = bytes.split_to(bytes.len().min(16 << 10));
            Some((Ok::<_, Infallible>(chunk), (bytes, permit)))
        },
    ));
    let mut response = Response::new(body);
    *response.status_mut() = u16::try_from(message.status_code)
        .ok()
        .filter(|&status| (200..=599).contains(&status))
        .and_then(|status| StatusCode::from_u16(status).ok())
        .unwrap_or(StatusCode::BAD_GATEWAY);
    for (name, values) in message.header {
        let Ok(name) = HeaderName::from_bytes(name.as_bytes()) else {
            continue;
        };
        for value in values {
            if let Ok(value) = HeaderValue::from_str(&value) {
                response.headers_mut().append(name.clone(), value);
            }
        }
    }
    network::remove_hop_headers(response.headers_mut());
    response.headers_mut().remove("content-length");
    strip_set_cookie_domains(response.headers_mut());
    response
}

pub(crate) fn strip_set_cookie_domains(headers: &mut axum::http::HeaderMap) {
    let cleaned: Vec<HeaderValue> = headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|raw| {
            let raw = raw.to_str().ok()?;
            let mut parts = raw.split(';');
            let first = parts.next()?;
            let mut kept = vec![first];
            for part in parts {
                let trimmed = part.trim();
                let name = trimmed.split_once('=').map_or(trimmed, |(name, _)| name);
                if name.eq_ignore_ascii_case("domain") {
                    continue;
                }
                kept.push(part);
            }
            HeaderValue::from_str(&kept.join(";")).ok()
        })
        .collect();
    if cleaned.is_empty() && headers.get("set-cookie").is_none() {
        return;
    }
    headers.remove("set-cookie");
    for value in cleaned {
        headers.append("set-cookie", value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderMap;

    #[tokio::test]
    async fn stalled_body_returns_request_timeout() {
        let body = Body::from_stream(stream::pending::<Result<Bytes, Infallible>>());
        let response = read_body(body, 1024, Duration::from_millis(1))
            .await
            .unwrap_err();
        assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
    }

    #[test]
    fn strip_set_cookie_domains_removes_only_domain_attributes_and_hop_headers_strip_lowercase() {
        let mut headers = HeaderMap::new();
        headers.append(
            "set-cookie",
            HeaderValue::from_static(
                "sid=abc; Path=/; Domain=scimtest.rselbach.com; HttpOnly; SameSite=Lax",
            ),
        );
        headers.append(
            "set-cookie",
            HeaderValue::from_static("plain=1; Path=/greendale"),
        );
        headers.insert("transfer-encoding", HeaderValue::from_static("chunked"));
        headers.insert("connection", HeaderValue::from_static("x-secret-hop"));
        headers.insert("x-secret-hop", HeaderValue::from_static("greendale"));
        headers.insert("upgrade", HeaderValue::from_static("websocket"));
        headers.insert("content-type", HeaderValue::from_static("application/json"));

        network::remove_hop_headers(&mut headers);
        strip_set_cookie_domains(&mut headers);

        for forbidden in ["transfer-encoding", "connection", "x-secret-hop", "upgrade"] {
            assert!(headers.get(forbidden).is_none(), "{forbidden} remained");
        }
        assert_eq!(headers["content-type"], "application/json");
        let cookies: Vec<_> = headers
            .get_all("set-cookie")
            .iter()
            .map(|value| value.to_str().unwrap())
            .collect();
        assert_eq!(
            cookies,
            vec![
                "sid=abc; Path=/; HttpOnly; SameSite=Lax",
                "plain=1; Path=/greendale",
            ]
        );
    }
}
