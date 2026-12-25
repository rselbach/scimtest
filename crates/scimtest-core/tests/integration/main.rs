#[path = "../chooser/mod.rs"]
mod chooser;
#[path = "../tunnel/server.rs"]
mod server;

mod api;
mod audit_idp_web;
mod audit_scim;
mod directory;
mod doc_hygiene;
mod faults;
mod installation;
mod legacy;
mod lifecycle;
mod migrations;
mod oidc;
mod phase3_protocols;
mod phase4_assurance_mcp;
mod playground;
mod resilience;
mod rp;
mod runtime;
mod saml;
mod saml_http;
mod scim;
mod scim_server;
mod traffic;
mod tunnel_api;
mod update;
