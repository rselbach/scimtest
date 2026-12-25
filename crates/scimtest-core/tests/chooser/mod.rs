use axum::{
    Router,
    body::Body,
    http::{HeaderMap, Request, StatusCode},
};
use http_body_util::BodyExt;
use tower::ServiceExt;

pub async fn submit(
    app: &Router,
    host: &str,
    path: &str,
    form: &str,
    session: &str,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let request = |method: &str, uri: &str| {
        Request::builder()
            .method(method)
            .uri(uri)
            .header("Host", host)
    };
    let page = app
        .clone()
        .oneshot(
            request("GET", &format!("{path}?{form}"))
                .header("cookie", session)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(page.status(), StatusCode::OK);
    let cookie = page.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    assert!(cookie.starts_with("scimtest_csrf_"));
    let cookie = if session.is_empty() {
        cookie.to_owned()
    } else {
        format!("{session}; {cookie}")
    };
    let body = page.into_body().collect().await.unwrap().to_bytes();
    let csrf = std::str::from_utf8(&body)
        .unwrap()
        .split_once("name=\"csrf_token\" value=\"")
        .unwrap()
        .1
        .split('"')
        .next()
        .unwrap();
    let response = app
        .clone()
        .oneshot(
            request("POST", path)
                .header("cookie", cookie)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!("{form}&csrf_token={csrf}")))
                .unwrap(),
        )
        .await
        .unwrap();
    let (parts, body) = response.into_parts();
    (
        parts.status,
        parts.headers,
        body.collect().await.unwrap().to_bytes().to_vec(),
    )
}
