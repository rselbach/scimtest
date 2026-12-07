use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use chrono::{DateTime, Duration, NaiveDate, Utc};
use ed25519_dalek::SigningKey as EdSigningKey;
use rand::RngCore;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SanType, SerialNumber,
};
use rsa::{
    RsaPrivateKey,
    pkcs1::{DecodeRsaPrivateKey, EncodeRsaPrivateKey},
    pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding},
    traits::PublicKeyParts,
};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{CertInfo, classify::cert_info_from_der};
use crate::{
    Error, Store,
    signing::{SigningKey, SigningKeyView, StoredSigningKey, parse_grace},
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyAlgorithm {
    #[default]
    Rsa2048,
    Ed25519,
}

impl KeyAlgorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rsa2048 => "RS256",
            Self::Ed25519 => "EdDSA",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LabKeyKind {
    RootCa,
    #[default]
    SigningLeaf,
    MtlsClient,
}

impl LabKeyKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RootCa => "root_ca",
            Self::SigningLeaf => "signing_leaf",
            Self::MtlsClient => "mtls_client",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertPreset {
    #[default]
    Standard,
    Expired,
    NotYetValid,
    WrongEku,
    MismatchedSan,
    NoExpiration,
    ZeroTime,
}

impl CertPreset {
    pub const ALL: &[Self] = &[
        Self::Standard,
        Self::Expired,
        Self::NotYetValid,
        Self::WrongEku,
        Self::MismatchedSan,
        Self::NoExpiration,
        Self::ZeroTime,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Expired => "expired",
            Self::NotYetValid => "not_yet_valid",
            Self::WrongEku => "wrong_eku",
            Self::MismatchedSan => "mismatched_san",
            Self::NoExpiration => "no_expiration",
            Self::ZeroTime => "zero_time",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Standard => "Standard (10y)",
            Self::Expired => "Expired (-1d)",
            Self::NotYetValid => "Not yet valid (+1y)",
            Self::WrongEku => "Wrong EKU (EmailProtection)",
            Self::MismatchedSan => "Mismatched SAN (evil.invalid)",
            Self::NoExpiration => "No expiration (9999)",
            Self::ZeroTime => "Zero time (0001)",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LabKey {
    pub id: String,
    pub label: String,
    pub kind: String,
    pub algorithm: String,
    pub preset: String,
    pub ca_parent_id: String,
    pub certificate_pem: String,
    pub private_key_pem: String,
    pub created_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LabKeyView {
    pub id: String,
    pub label: String,
    pub kind: String,
    pub algorithm: String,
    pub preset: String,
    pub ca_parent_id: String,
    pub created_at: String,
    pub certificate_pem: String,
    pub cert_info: Option<CertInfo>,
    pub jwk_json: String,
    pub saml_key_descriptor: String,
}

impl LabKey {
    pub fn jwk(&self) -> Result<Value, Error> {
        let (_, pem) = x509_parser::pem::parse_x509_pem(self.certificate_pem.trim().as_bytes())
            .map_err(|e| Error::Crypto(e.to_string()))?;
        let x5t_s256 = URL_SAFE_NO_PAD.encode(Sha256::digest(&pem.contents));
        let x5c = STANDARD.encode(&pem.contents);

        if self.algorithm == "EdDSA" {
            let (_, cert) = x509_parser::parse_x509_certificate(&pem.contents)
                .map_err(|e| Error::Crypto(e.to_string()))?;
            let x = URL_SAFE_NO_PAD.encode(cert.public_key().subject_public_key.as_ref());
            return Ok(json!({
                "kty": "OKP",
                "crv": "Ed25519",
                "use": "sig",
                "alg": "EdDSA",
                "kid": self.id,
                "x": x,
                "x5t#S256": x5t_s256,
                "x5c": [x5c],
            }));
        }

        let priv_key = RsaPrivateKey::from_pkcs1_pem(&self.private_key_pem)
            .or_else(|_| RsaPrivateKey::from_pkcs8_pem(&self.private_key_pem))
            .map_err(|e| Error::Crypto(e.to_string()))?;
        let public = priv_key.to_public_key();
        Ok(json!({
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": self.id,
            "n": URL_SAFE_NO_PAD.encode(public.n().to_bytes_be()),
            "e": URL_SAFE_NO_PAD.encode(public.e().to_bytes_be()),
            "x5t#S256": x5t_s256,
            "x5c": [x5c],
        }))
    }

    pub fn view(&self) -> LabKeyView {
        let cert_info = x509_parser::pem::parse_x509_pem(self.certificate_pem.trim().as_bytes())
            .ok()
            .and_then(|(_, pem)| {
                x509_parser::parse_x509_certificate(&pem.contents)
                    .ok()
                    .map(|(_, cert)| cert_info_from_der(&pem.contents, &cert))
            });
        let jwk_json = self
            .jwk()
            .and_then(|v| serde_json::to_string_pretty(&v).map_err(Error::from))
            .unwrap_or_default();
        let cert_body: String = self
            .certificate_pem
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect();
        let saml_key_descriptor = format!(
            r#"<md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>{cert_body}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>"#
        );
        LabKeyView {
            id: self.id.clone(),
            label: self.label.clone(),
            kind: self.kind.clone(),
            algorithm: self.algorithm.clone(),
            preset: self.preset.clone(),
            ca_parent_id: self.ca_parent_id.clone(),
            created_at: self.created_at.clone(),
            certificate_pem: self.certificate_pem.clone(),
            cert_info,
            jwk_json,
            saml_key_descriptor,
        }
    }
}

fn preset_period(
    preset: CertPreset,
    now: DateTime<Utc>,
) -> Result<(DateTime<Utc>, DateTime<Utc>), Error> {
    let at = |y, m, d, h, min, s| {
        NaiveDate::from_ymd_opt(y, m, d)
            .and_then(|date| date.and_hms_opt(h, min, s))
            .map(|dt| dt.and_utc())
            .ok_or_else(|| Error::Crypto("Certificate date out of range".into()))
    };
    Ok(match preset {
        CertPreset::Standard | CertPreset::WrongEku | CertPreset::MismatchedSan => {
            (now - Duration::hours(1), now + Duration::days(3650))
        }
        CertPreset::Expired => (now - Duration::days(365), now - Duration::days(1)),
        CertPreset::NotYetValid => (now + Duration::days(365), now + Duration::days(3650)),
        CertPreset::NoExpiration => (now - Duration::hours(1), at(9999, 12, 31, 23, 59, 59)?),
        CertPreset::ZeroTime => (now - Duration::hours(1), at(1, 1, 1, 0, 0, 0)?),
    })
}

fn to_offset(dt: DateTime<Utc>) -> Result<time::OffsetDateTime, Error> {
    time::OffsetDateTime::from_unix_timestamp(dt.timestamp())
        .map_err(|e| Error::Crypto(e.to_string()))
}

fn generate_keypair(alg: KeyAlgorithm) -> Result<(KeyPair, String), Error> {
    match alg {
        KeyAlgorithm::Rsa2048 => {
            let rsa_priv = RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048)
                .map_err(|e| Error::Crypto(e.to_string()))?;
            let pkcs8 = rsa_priv
                .to_pkcs8_pem(LineEnding::LF)
                .map_err(|e| Error::Crypto(e.to_string()))?;
            let pkcs1 = rsa_priv
                .to_pkcs1_pem(LineEnding::LF)
                .map_err(|e| Error::Crypto(e.to_string()))?;
            let pair = KeyPair::from_pkcs8_pem_and_sign_algo(&pkcs8, &rcgen::PKCS_RSA_SHA256)
                .map_err(|e| Error::Crypto(e.to_string()))?;
            Ok((pair, pkcs1.to_string()))
        }
        KeyAlgorithm::Ed25519 => {
            let mut seed = [0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut seed);
            let _check = EdSigningKey::from_bytes(&seed);
            let pair = KeyPair::generate_for(&rcgen::PKCS_ED25519)
                .map_err(|e| Error::Crypto(e.to_string()))?;
            let pem = pair.serialize_pem();
            Ok((pair, pem))
        }
    }
}

fn build_params(
    label: &str,
    kind: LabKeyKind,
    preset: CertPreset,
    now: DateTime<Utc>,
) -> Result<CertificateParams, Error> {
    let (before, after) = preset_period(preset, now)?;
    let mut params = CertificateParams::default();
    let mut serial = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut serial);
    serial[0] &= 0x7f;
    serial[0] |= 0x01;
    params.serial_number = Some(SerialNumber::from_slice(&serial));
    params.not_before = to_offset(before)?;
    params.not_after = to_offset(after)?;
    params
        .distinguished_name
        .push(DnType::CommonName, label.to_owned());
    params
        .distinguished_name
        .push(DnType::OrganizationName, "Greendale Local Lab");

    match kind {
        LabKeyKind::RootCa => {
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        }
        LabKeyKind::SigningLeaf => {
            params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            if preset == CertPreset::WrongEku {
                params.extended_key_usages = vec![ExtendedKeyUsagePurpose::EmailProtection];
            } else {
                params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
            }
            let san = if preset == CertPreset::MismatchedSan {
                "evil.invalid"
            } else {
                "localhost"
            };
            if let Ok(ia5) = san.try_into() {
                params.subject_alt_names = vec![SanType::DnsName(ia5)];
            }
        }
        LabKeyKind::MtlsClient => {
            params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            params.extended_key_usages = vec![if preset == CertPreset::WrongEku {
                ExtendedKeyUsagePurpose::EmailProtection
            } else {
                ExtendedKeyUsagePurpose::ClientAuth
            }];
            let san = if preset == CertPreset::MismatchedSan {
                "evil.invalid"
            } else {
                "client.greendale.local"
            };
            if let Ok(ia5) = san.try_into() {
                params.subject_alt_names = vec![SanType::DnsName(ia5)];
            }
        }
    }
    Ok(params)
}

impl Store {
    pub fn lab_keys(&self) -> Result<Vec<LabKey>, Error> {
        let connection = self.connection()?;
        let mut stmt = connection.prepare(
            "SELECT id, label, kind, algorithm, preset, ca_parent_id, certificate_pem, private_key_pem, created_at
             FROM lab_keys ORDER BY created_at DESC, id DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(LabKey {
                id: row.get(0)?,
                label: row.get(1)?,
                kind: row.get(2)?,
                algorithm: row.get(3)?,
                preset: row.get(4)?,
                ca_parent_id: row.get(5)?,
                certificate_pem: row.get(6)?,
                private_key_pem: row.get(7)?,
                created_at: row.get(8)?,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn generate_lab_key(
        &self,
        label: &str,
        kind: LabKeyKind,
        algorithm: KeyAlgorithm,
        preset: CertPreset,
        ca_parent_id: Option<&str>,
    ) -> Result<LabKey, Error> {
        let label = label.trim();
        let label = if label.is_empty() {
            match kind {
                LabKeyKind::RootCa => "Greendale Local Root CA",
                LabKeyKind::SigningLeaf => "Greendale Signing Key",
                LabKeyKind::MtlsClient => "Greendale mTLS Client",
            }
        } else {
            label
        };

        let now = Utc::now();
        let (pair, private_key_pem) = generate_keypair(algorithm)?;
        let params = build_params(label, kind, preset, now)?;

        let (certificate_pem, parent_id) = if let Some(ca_id) =
            ca_parent_id.filter(|s| !s.is_empty())
        {
            let ca = self
                .lab_keys()?
                .into_iter()
                .find(|k| k.id == ca_id)
                .ok_or(Error::NotFound("CA key"))?;
            let ca_pair = if ca.algorithm == "EdDSA" {
                KeyPair::from_pem(&ca.private_key_pem).map_err(|e| Error::Crypto(e.to_string()))?
            } else {
                let rsa_priv = RsaPrivateKey::from_pkcs1_pem(&ca.private_key_pem)
                    .or_else(|_| RsaPrivateKey::from_pkcs8_pem(&ca.private_key_pem))
                    .map_err(|e| Error::Crypto(e.to_string()))?;
                let pkcs8 = rsa_priv
                    .to_pkcs8_pem(LineEnding::LF)
                    .map_err(|e| Error::Crypto(e.to_string()))?;
                KeyPair::from_pkcs8_pem_and_sign_algo(&pkcs8, &rcgen::PKCS_RSA_SHA256)
                    .map_err(|e| Error::Crypto(e.to_string()))?
            };
            let issuer_params =
                build_params(&ca.label, LabKeyKind::RootCa, CertPreset::Standard, now)?;
            let issuer = rcgen::Issuer::new(issuer_params, ca_pair);
            let cert = params
                .signed_by(&pair, &issuer)
                .map_err(|e| Error::Crypto(e.to_string()))?;
            (cert.pem(), ca.id)
        } else {
            let cert = params
                .self_signed(&pair)
                .map_err(|e| Error::Crypto(e.to_string()))?;
            (cert.pem(), String::new())
        };

        let key = LabKey {
            id: crate::store::new_id("labkey"),
            label: label.to_owned(),
            kind: kind.as_str().to_owned(),
            algorithm: algorithm.as_str().to_owned(),
            preset: preset.as_str().to_owned(),
            ca_parent_id: parent_id,
            certificate_pem,
            private_key_pem,
            created_at: now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        };

        let connection = self.connection()?;
        connection.execute(
            "INSERT INTO lab_keys (id, label, kind, algorithm, preset, ca_parent_id, certificate_pem, private_key_pem, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                key.id,
                key.label,
                key.kind,
                key.algorithm,
                key.preset,
                key.ca_parent_id,
                key.certificate_pem,
                key.private_key_pem,
                key.created_at,
            ],
        )?;
        drop(connection);
        self.changed();
        Ok(key)
    }

    pub fn delete_lab_key(&self, id: &str) -> Result<(), Error> {
        let connection = self.connection()?;
        let affected = connection.execute("DELETE FROM lab_keys WHERE id = ?1", [id])?;
        drop(connection);
        if affected == 0 {
            return Err(Error::NotFound("lab key"));
        }
        self.changed();
        Ok(())
    }

    /// Installs an RSA Lab key as the active signing key on an environment (preserving grace period).
    pub fn install_lab_key_on_environment(
        &self,
        env_id: &str,
        key_id: &str,
        grace: &str,
    ) -> Result<SigningKeyView, Error> {
        let lab_key = self
            .lab_keys()?
            .into_iter()
            .find(|k| k.id == key_id)
            .ok_or(Error::NotFound("lab key"))?;
        if lab_key.algorithm != "RS256" {
            return Err(Error::Validation(
                "Environment OIDC/SAML signing keys currently require RSA (RS256)".into(),
            ));
        }
        let grace = parse_grace(grace)?;
        let now = Utc::now();
        let stored = StoredSigningKey {
            kid: lab_key.id.clone(),
            private_key_pem: lab_key.private_key_pem.clone(),
            certificate_pem: lab_key.certificate_pem.clone(),
            created_at: Some(now),
            published_until: None,
        };
        let parsed = SigningKey::parse(stored.clone())?;
        let mut existing = self.published_signing_keys(env_id, now)?;
        for prev in &mut existing {
            if prev.stored.published_until.is_none() {
                prev.stored.published_until = Some(now + grace);
            }
        }
        let mut ring: Vec<StoredSigningKey> = existing
            .into_iter()
            .filter(|k| {
                k.stored
                    .published_until
                    .is_none_or(|until| until > now && grace > Duration::zero())
            })
            .map(|k| k.stored)
            .collect();
        ring.push(stored);
        let serialized = serde_json::to_string(&ring)?;
        self.edit(env_id, |dir| {
            dir.config.insert("signing_keys".into(), serialized);
            Ok(())
        })?;
        let views = self.signing_key_views(env_id)?;
        views
            .into_iter()
            .find(|v| v.kid == parsed.stored.kid)
            .ok_or(Error::NotFound("signing key"))
    }
}
