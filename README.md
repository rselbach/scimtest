# scimtest

`scimtest` is a local OIDC/SAML test identity provider and SCIM client written
in Rust (`crates/scimtest-core` engine and local REST API, `crates/scimtest-desktop`
native desktop app, `crates/scimtest-server` public tunnel server).

## Commands

- Run desktop app: `cargo run --locked -p scimtest-desktop`
- Run headless local API server:
  `cargo run --locked -p scimtest-core --bin scimtest -- --no-open --state-file <path>`
- Run tunnel server: `cargo run --locked -p scimtest-server`
- Verify workspace: `just test`

## Interface discovery

- Local API writes loopback `url` and `token` to `<state-file>.lock` and
  expects `X-Scimtest-Instance-Token: <token>` on `/api/v1` requests.
- `GET /api/v1` returns the live catalog of routes, accepted body `fields`,
  `query` parameters, and valid `enums`.
- CLI flags, defaults, and environment variables are listed by `--help`.
