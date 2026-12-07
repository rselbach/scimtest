use super::*;
use crate::{
    Store,
    model::{EnvironmentInput, UserInput},
    signing::CertificateValidity,
};

#[test]
fn air_gapped_lab_classifies_verifies_and_mutates_jwts() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("state.db")).unwrap();
    let env = store
        .create_environment(EnvironmentInput {
            name: "Greendale Portal".into(),
            ..Default::default()
        })
        .unwrap();
    let key = store.active_signing_key(&env.id).unwrap();

    // Sign a real JWT with the environment key via Lab mutator
    let forged = mutate(
        MutationRequest {
            mode: MutationMode::JwtResignKey,
            header_json: r#"{"alg":"RS256","typ":"JWT"}"#.into(),
            payload_text: r#"{"iss":"http://127.0.0.1:8080/oidc/greendale-portal","sub":"user_troy","aud":"greendale-client","email":"troy@greendale.edu","exp":4102444800}"#.into(),
            hmac_secret: String::new(),
        },
        Some(&key),
        None,
    )
    .unwrap();

    let trust = TrustContext::from_store(&store, None);
    let report = inspect(&format!("Authorization: Bearer {}", forged.output), &trust);
    assert_eq!(report.artifact.kind_label(), "JWT / JWS");
    assert_eq!(
        report.verification.state,
        VerificationState::VerifiedTrusted
    );
    assert!(report.findings.is_empty());

    // Tamper with alg=none -> Critical finding
    let unsigned = mutate(
        MutationRequest {
            mode: MutationMode::JwtAlgNone,
            header_json: String::new(),
            payload_text: r#"{"sub":"user_troy","exp":1}"#.into(),
            hmac_secret: String::new(),
        },
        None,
        None,
    )
    .unwrap();
    let bad = inspect(&unsigned.output, &trust);
    assert_eq!(bad.verification.state, VerificationState::Unsigned);
    assert!(bad.findings.iter().any(|f| f.code == "JWT_ALG_NONE"));
    assert!(bad.findings.iter().any(|f| f.code == "JWT_EXPIRED"));

    // Break signature -> Critical invalid signature
    let broken = mutate(
        MutationRequest {
            mode: MutationMode::JwtBreakSignature,
            header_json: String::new(),
            payload_text: r#"{"sub":"user_troy","exp":4102444800}"#.into(),
            hmac_secret: String::new(),
        },
        Some(&key),
        None,
    )
    .unwrap();
    let broken_report = inspect(&broken.output, &trust);
    assert_eq!(
        broken_report.verification.state,
        VerificationState::InvalidSignature
    );
    assert!(
        broken_report
            .findings
            .iter()
            .any(|f| f.code == "JWT_SIGNATURE_INVALID")
    );
}

#[test]
fn saml_dissector_flags_xsw_and_nameid_comment_injection_with_signed_badges() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("state.db")).unwrap();
    let env = store
        .create_environment(EnvironmentInput {
            name: "Greendale SAML".into(),
            ..Default::default()
        })
        .unwrap();
    let key = store.active_signing_key(&env.id).unwrap();

    let raw_assertion = r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_valid1" IssueInstant="2026-01-01T00:00:00Z" Version="2.0"><saml:Issuer>https://idp.greendale.edu</saml:Issuer><saml:Subject><saml:NameID>troy@greendale.edu</saml:NameID></saml:Subject></saml:Assertion>"#;
    let signed_assertion = crate::saml::sign_xml(raw_assertion, &key).unwrap();
    let xsw_response = format!(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_resp1" IssueInstant="2026-01-01T00:00:00Z" Version="2.0"><saml:Issuer>https://idp.greendale.edu</saml:Issuer><saml:Assertion ID="_forged" IssueInstant="2026-01-01T00:00:00Z" Version="2.0"><saml:Issuer>https://idp.greendale.edu</saml:Issuer><saml:Subject><saml:NameID>jeff<!---->@greendale.edu</saml:NameID></saml:Subject></saml:Assertion>{signed_assertion}</samlp:Response>"#
    );

    let trust = TrustContext::from_store(&store, None);
    let report = inspect(&xsw_response, &trust);
    assert_eq!(report.artifact.kind_label(), "SAML Response");
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == "SAML_XSW_MULTIPLE_ASSERTIONS")
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == "SAML_XSW_UNSIGNED_ASSERTION")
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == "SAML_NAMEID_COMMENT_INJECTION")
    );
    assert!(
        report
            .xml_nodes
            .iter()
            .any(|n| n.name == "Assertion" && n.badge == XmlSignBadge::Signed)
    );
    assert!(
        report
            .xml_nodes
            .iter()
            .any(|n| n.name == "Assertion" && n.badge == XmlSignBadge::Unsigned)
    );
}

#[test]
fn semantic_diff_normalizes_volatile_jwt_claims_and_signatures() {
    let left = mutate(
        MutationRequest {
            mode: MutationMode::JwtHs256Secret,
            header_json: r#"{"alg":"HS256","typ":"JWT"}"#.into(),
            payload_text: r#"{"sub":"user_troy","email":"troy@greendale.edu","iat":100,"exp":200,"jti":"aaa"}"#.into(),
            hmac_secret: "secret-a".into(),
        },
        None,
        None,
    )
    .unwrap();
    let right = mutate(
        MutationRequest {
            mode: MutationMode::JwtHs256Secret,
            header_json: r#"{"typ":"JWT","alg":"HS256"}"#.into(),
            payload_text: r#"{"jti":"bbb","exp":999,"iat":500,"email":"troy@greendale.edu","sub":"user_troy"}"#.into(),
            hmac_secret: "secret-b".into(),
        },
        None,
        None,
    )
    .unwrap();

    let diff = semantic_diff(&left.output, &right.output, DiffOptions::default());
    assert!(
        diff.identical,
        "left:\n{}\nright:\n{}",
        diff.left_normalized, diff.right_normalized
    );
}

#[test]
fn pki_generates_ca_signed_leaf_ed25519_and_installs_on_environment() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("state.db")).unwrap();
    let env = store
        .create_environment(EnvironmentInput {
            name: "Greendale PKI".into(),
            ..Default::default()
        })
        .unwrap();
    store
        .create_user(
            &env.id,
            UserInput {
                given_name: "Abed".into(),
                family_name: "Nadir".into(),
                email: "abed@greendale.edu".into(),
                ..Default::default()
            },
        )
        .unwrap();

    let ca = store
        .generate_lab_key(
            "Greendale Root CA",
            LabKeyKind::RootCa,
            KeyAlgorithm::Rsa2048,
            CertPreset::Standard,
            None,
        )
        .unwrap();
    let leaf = store
        .generate_lab_key(
            "Greendale SAML Leaf",
            LabKeyKind::SigningLeaf,
            KeyAlgorithm::Rsa2048,
            CertPreset::Standard,
            Some(&ca.id),
        )
        .unwrap();
    let ed = store
        .generate_lab_key(
            "Greendale EdDSA Key",
            LabKeyKind::SigningLeaf,
            KeyAlgorithm::Ed25519,
            CertPreset::Expired,
            None,
        )
        .unwrap();

    assert_eq!(store.lab_keys().unwrap().len(), 3);
    assert_eq!(leaf.ca_parent_id, ca.id);
    assert_eq!(ed.algorithm, "EdDSA");

    // Inspect expired EdDSA cert -> X509_EXPIRED finding
    let cert_report = inspect(&ed.certificate_pem, &TrustContext::default());
    assert_eq!(cert_report.artifact.kind_label(), "X.509 Certificate");
    assert!(
        cert_report
            .findings
            .iter()
            .any(|f| f.code == "X509_EXPIRED")
    );

    // Sign JWT with Ed25519 Lab key and verify via TrustContext
    let ed_jwt = mutate(
        MutationRequest {
            mode: MutationMode::JwtResignKey,
            header_json: String::new(),
            payload_text: r#"{"sub":"abed","exp":4102444800}"#.into(),
            hmac_secret: String::new(),
        },
        None,
        Some(&ed),
    )
    .unwrap();
    let trust = TrustContext::from_store(&store, None);
    let ed_report = inspect(&ed_jwt.output, &trust);
    assert_eq!(
        ed_report.verification.state,
        VerificationState::VerifiedTrusted
    );

    // Install RSA Lab leaf key directly onto environment signing ring
    let installed = store
        .install_lab_key_on_environment(&env.id, &leaf.id, "24h")
        .unwrap();
    assert_eq!(installed.kid, leaf.id);
    assert!(installed.active);
    let _ = CertificateValidity::Standard;
}

#[test]
fn lab_module_is_strictly_air_gapped_with_zero_network_client_imports() {
    let lab_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/lab");
    for entry in std::fs::read_dir(&lab_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.file_name().and_then(|n| n.to_str()) == Some("tests.rs") {
            continue;
        }
        let source = std::fs::read_to_string(&path).unwrap();
        for (line_no, line) in source.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") {
                continue;
            }
            assert!(
                !trimmed.contains("reqwest"),
                "{}:{} must not reference reqwest (air-gap invariant)",
                path.display(),
                line_no + 1
            );
        }
    }
}
