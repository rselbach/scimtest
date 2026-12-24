use super::*;
use crate::protocols::{GRANT_DEVICE_CODE, GRANT_TOKEN_EXCHANGE, verify_dpop_proof};
mod exchange;
use sha2::{Digest, Sha256};

const MAX_ACCESS_TOKENS: usize = 4000;
const MAX_REFRESH_TOKENS: usize = 2000;

impl Identity {
    pub fn token(
        &self,
        slug: &str,
        values: &Parameters,
        authorization: &str,
        issuer: &str,
    ) -> Result<Value> {
        self.token_reserved(slug, values, authorization, issuer, None, None)
    }
    pub(super) fn token_reserved(
        &self,
        slug: &str,
        values: &Parameters,
        authorization: &str,
        issuer: &str,
        dpop_jkt: Option<String>,
        mut reservation: Option<super::resilience::TokenReservation>,
    ) -> Result<Value> {
        let directory = self.directory(slug)?;
        let settings = &directory.environment.settings;
        let kind = param(values, "grant_type");
        if matches!(kind, GRANT_DEVICE_CODE | GRANT_TOKEN_EXCHANGE) {
            let client = authenticate_client(&directory, &self.0.store, values, authorization)?;
            client.require_grant(kind)?;
            return self.extended_grant(&directory, client, values, issuer, dpop_jkt);
        }
        if !["authorization_code", "refresh_token", "client_credentials"].contains(&kind) {
            return Err(ProtocolError::new(
                "unsupported_grant_type",
                "grant_type must be authorization_code, refresh_token, or client_credentials",
            ));
        }
        authenticate(&directory, &self.0.store, values, authorization)?;
        let now = Utc::now();
        let mut memory = self.memory()?;
        if let Some(reservation) = &mut reservation {
            reservation.complete(&mut memory);
        }
        memory.prune(now);
        if let Some(key) = super::resilience::token_key(kind, values)
            && let Some(owner) = memory.redeeming.get(&key)
            && reservation
                .as_ref()
                .is_none_or(|reservation| &reservation.owner != owner)
        {
            return Err(ProtocolError::new(
                "invalid_grant",
                "grant is already being redeemed",
            ));
        }
        if kind == "client_credentials" {
            if settings.oidc_public_client {
                return Err(ProtocolError::new(
                    "unauthorized_client",
                    "client_credentials requires a confidential client",
                ));
            }
            let scope = param(values, "scope");
            if scope.len() > super::authorize::MAX_OIDC_PARAM_LENGTH {
                return Err(ProtocolError::new(
                    "invalid_scope",
                    "scope exceeds maximum length",
                ));
            }
            let grant = Grant {
                environment: directory.environment.id.clone(),
                client: settings.oidc_client_id.clone(),
                scope: scope.into(),
                dpop_jkt,
                ..Default::default()
            };
            let access = self.mint_access(&mut memory, &directory, &grant, issuer, now)?;
            let mut response =
                json!({"access_token":access,"token_type":grant.token_type(),"expires_in":3600});
            if !grant.scope.is_empty() {
                response["scope"] = json!(grant.scope);
            }
            memory.event(
                &grant.environment,
                "token",
                "",
                "Access token issued (client_credentials)",
            );
            return Ok(response);
        }
        let mut original_refresh = None;
        let mut grant = if kind == "authorization_code" {
            let value = param(values, "code");
            let grant = memory.codes.get(value).cloned().ok_or_else(|| {
                ProtocolError::new("invalid_grant", "authorization code is invalid or expired")
            })?;
            if grant.environment != directory.environment.id
                || grant.client != settings.oidc_client_id
                || grant.redirect != param(values, "redirect_uri")
            {
                return Err(ProtocolError::new(
                    "invalid_grant",
                    "authorization code does not match this request",
                ));
            }
            let verifier = param(values, "code_verifier");
            if !grant.challenge.is_empty() && !valid_verifier(&grant.challenge, verifier) {
                return Err(ProtocolError::new(
                    "invalid_grant",
                    "PKCE code verifier is invalid",
                ));
            }
            if grant.challenge.is_empty() && !verifier.is_empty() {
                return Err(ProtocolError::new(
                    "invalid_grant",
                    "code_verifier provided but the authorization request used no code_challenge",
                ));
            }
            memory.codes.remove(value);
            if !grant.faults.token_error.is_empty() {
                return Err(ProtocolError::new(
                    &grant.faults.token_error,
                    "injected token error",
                ));
            }
            Grant {
                grant_id: random_secret(16),
                dpop_jkt,
                ..grant
            }
        } else {
            let refresh = memory
                .refresh
                .get(param(values, "refresh_token"))
                .cloned()
                .filter(|refresh| {
                    refresh.grant.environment == directory.environment.id
                        && refresh.grant.client == settings.oidc_client_id
                })
                .ok_or_else(|| {
                    ProtocolError::new(
                        "invalid_grant",
                        "refresh token is invalid, expired, or revoked",
                    )
                })?;
            let mut grant = refresh.grant;
            require_binding(
                grant.dpop_jkt.as_deref(),
                dpop_jkt.as_deref(),
                "refresh_token",
            )?;
            grant.dpop_jkt = dpop_jkt;
            let requested = param(values, "scope");
            if !requested.is_empty()
                && requested
                    .split_whitespace()
                    .any(|scope| !has_scope(&grant.scope, scope))
            {
                return Err(ProtocolError::new(
                    "invalid_scope",
                    "requested scope was not granted",
                ));
            }
            original_refresh = Some(grant.clone());
            if !requested.is_empty() {
                grant.scope = requested.into();
            }
            grant.nonce.clear();
            grant.faults = Faults::default();
            grant
        };
        let user = match active_user(&directory, &grant.user) {
            Some(user) => user,
            None => {
                if kind == "refresh_token" {
                    memory.refresh.remove(param(values, "refresh_token"));
                }
                return Err(ProtocolError::new(
                    "invalid_grant",
                    "user is inactive or missing",
                ));
            }
        };
        let stage = if original_refresh.is_some() {
            "Tokens refreshed"
        } else {
            "Tokens issued"
        };
        let mut response =
            self.issue_tokens(&mut memory, &directory, user, &grant, issuer, stage, now)?;
        if let Some(original) = original_refresh {
            let replacement = random_secret(32);
            memory.refresh.remove(param(values, "refresh_token"));
            Memory::evict_oldest(&mut memory.refresh, MAX_REFRESH_TOKENS, |entry| {
                entry.expires
            });
            memory.refresh.insert(
                replacement.clone(),
                Refresh {
                    grant: original,
                    issued: now,
                    expires: now + Duration::hours(24),
                },
            );
            response["refresh_token"] = json!(replacement);
        } else if has_scope(&grant.scope, "offline_access") {
            grant.nonce.clear();
            grant.faults = Faults::default();
            let value = random_secret(32);
            Memory::evict_oldest(&mut memory.refresh, MAX_REFRESH_TOKENS, |entry| {
                entry.expires
            });
            memory.refresh.insert(
                value.clone(),
                Refresh {
                    grant: grant.clone(),
                    issued: now,
                    expires: now + Duration::hours(24),
                },
            );
            response["refresh_token"] = json!(value);
        }
        memory.event(&grant.environment, "token", &label(user), stage);
        Ok(response)
    }
    #[allow(clippy::too_many_arguments)]
    fn issue_tokens(
        &self,
        memory: &mut Memory,
        directory: &Directory,
        user: &User,
        grant: &Grant,
        issuer: &str,
        stage: &str,
        now: DateTime<Utc>,
    ) -> Result<Value> {
        let mut claims = claims::user_claims(directory, user, &grant.scope, issuer);
        claims["iss"] = json!(issuer);
        claims["iat"] = json!(now.timestamp());
        claims["aud"] = json!(directory.environment.settings.oidc_client_id);
        grant.authn.add_claims(&mut claims, grant.faults.skew());
        if !grant.nonce.is_empty() {
            claims["nonce"] = json!(grant.nonce);
        }
        if !grant.session.is_empty() {
            claims["sid"] = json!(grant.session);
        }
        grant.faults.apply(&mut claims, now);
        let key = self.0.store.active_signing_key(&directory.environment.id)?;
        let id_token = grant.faults.sign(&key, &claims, "JWT")?;
        memory.note_groups(
            directory,
            &user.id,
            "oidc",
            "ID token",
            &directory.environment.settings.oidc_client_id,
            lifecycle::IssuedGroups::claims(
                &claims,
                &directory.environment.settings.oidc_claim_mappings.groups,
            ),
        );
        let access = self.mint_access(memory, directory, grant, issuer, now)?;
        if let Some(session) = memory.sessions.get_mut(&grant.session) {
            session.issuer = issuer.into();
        }
        memory.inspection(grant, user, stage, &claims, &id_token)?;
        Ok(
            json!({"access_token":access,"token_type":grant.token_type(),"expires_in":3600,"id_token":id_token,"scope":grant.scope}),
        )
    }
    fn mint_access(
        &self,
        memory: &mut Memory,
        directory: &Directory,
        grant: &Grant,
        issuer: &str,
        now: DateTime<Utc>,
    ) -> Result<String> {
        let settings = &directory.environment.settings;
        let mut value = random_secret(32);
        let mut audience = String::new();
        let mut jti = String::new();
        let mut expires = now + Duration::hours(1);
        let subject = if grant.user.is_empty() {
            &grant.client
        } else {
            &grant.user
        };
        if settings.oidc_jwt_access_tokens {
            audience = if settings.oidc_access_token_audience.is_empty() {
                settings.oidc_client_id.clone()
            } else {
                settings.oidc_access_token_audience.clone()
            };
            let issued = now + grant.faults.skew();
            jti = value;
            expires = issued + Duration::hours(1);
            let mut claims = json!({"iss":issuer,"sub":subject,
                "aud":audience,"client_id":settings.oidc_client_id,"scope":grant.scope,
                "iat":issued.timestamp(),"exp":expires.timestamp(),"jti":jti});
            grant.bind(&mut claims);
            if !grant.user.is_empty() {
                grant.authn.add_claims(&mut claims, grant.faults.skew());
            }
            grant.faults.tamper_claims(&mut claims);
            let key = self.0.store.active_signing_key(&directory.environment.id)?;
            value = grant.faults.sign(&key, &claims, "at+jwt")?;
        }
        memory.track_access(
            value.clone(),
            Access {
                grant: grant.clone(),
                subject: subject.clone(),
                jti,
                dpop_jkt: grant.dpop_jkt.clone(),
                act: None,
                issued: now,
                expires,
                audience,
            },
        );
        Ok(value)
    }
    pub fn userinfo(&self, slug: &str, authorization: &str, issuer: &str) -> Result<Value> {
        self.userinfo_with_proof(slug, authorization, issuer, "GET", None)
    }
    pub(crate) fn userinfo_with_proof(
        &self,
        slug: &str,
        authorization: &str,
        issuer: &str,
        method: &str,
        proof: Option<&str>,
    ) -> Result<Value> {
        let directory = self.directory(slug)?;
        let mut memory = self.memory()?;
        memory.prune(Utc::now());
        let invalid = || {
            ProtocolError::unauthorized(
                "invalid_token",
                "access token or proof is invalid or expired",
            )
        };
        let (scheme, token) = authorization.trim().split_once(' ').ok_or_else(invalid)?;
        let access = memory
            .access
            .get(token)
            .filter(|a| a.grant.environment == directory.environment.id)
            .ok_or_else(invalid)?;
        if !known_client(&directory, &self.0.store, &access.grant.client)? {
            return Err(invalid());
        }
        if let Some(expected) = &access.dpop_jkt {
            if !scheme.eq_ignore_ascii_case("DPoP") {
                return Err(invalid());
            }
            let url = format!("{}/userinfo", issuer.trim_end_matches('/'));
            let verified =
                verify_dpop_proof(&self.0.protocols, proof.ok_or_else(invalid)?, method, &url)
                    .map_err(|_| invalid())?;
            let ath = URL_SAFE_NO_PAD.encode(Sha256::digest(token.as_bytes()));
            if !constant_equal(&verified.jkt, expected)
                || !constant_equal(&verified.ath.ok_or_else(invalid)?, &ath)
            {
                return Err(invalid());
            }
        } else if !scheme.eq_ignore_ascii_case("Bearer") {
            return Err(invalid());
        }
        let user = active_user(&directory, &access.grant.user).ok_or_else(|| {
            ProtocolError::unauthorized("invalid_token", "user is inactive or missing")
        })?;
        let mut claims = claims::user_claims(&directory, user, &access.grant.scope, issuer);
        access.grant.faults.drop(&mut claims);
        memory.note_groups(
            &directory,
            &user.id,
            "oidc",
            "userinfo response",
            &directory.environment.settings.oidc_client_id,
            lifecycle::IssuedGroups::claims(
                &claims,
                &directory.environment.settings.oidc_claim_mappings.groups,
            ),
        );
        memory.event(
            &directory.environment.id,
            "userinfo",
            &label(user),
            "Userinfo claims served",
        );
        Ok(claims)
    }
    pub fn introspect(
        &self,
        slug: &str,
        values: &Parameters,
        authorization: &str,
        issuer: &str,
    ) -> Result<Value> {
        let directory = self.directory(slug)?;
        let client = authenticate_client(&directory, &self.0.store, values, authorization)?;
        let value = required_token(values)?;
        let mut memory = self.memory()?;
        memory.prune(Utc::now());
        let id = &directory.environment.id;
        let (grant, mut response) = if let Some(token) = memory.access.get(value).filter(|token| {
            token.grant.environment == *id
                && token.grant.client == client.client_id
                && (!token.grant.user.is_empty() || !client.is_public || token.act.is_some())
        }) {
            let mut response = json!({"active":true,"iss":issuer,"token_type":"Bearer","client_id":token.grant.client,
                "scope":token.grant.scope,"iat":token.issued.timestamp(),"exp":token.expires.timestamp(),"sub":token.subject});
            if let Some(jkt) = &token.dpop_jkt {
                response["token_type"] = json!("DPoP");
                response["cnf"] = json!({"jkt":jkt});
            }
            if !token.audience.is_empty() {
                response["aud"] = json!(token.audience);
            }
            (&token.grant, response)
        } else if let Some(token) = memory.refresh.get(value).filter(|token| {
            token.grant.environment == *id && token.grant.client == client.client_id
        }) {
            (
                &token.grant,
                json!({"active":true,"iss":issuer,"client_id":token.grant.client,"scope":token.grant.scope,
                "iat":token.issued.timestamp(),"exp":token.expires.timestamp()}),
            )
        } else {
            return Ok(json!({"active":false}));
        };
        if !grant.user.is_empty() {
            let Some(user) = active_user(&directory, &grant.user) else {
                return Ok(json!({"active":false}));
            };
            response["sub"] = json!(user.id);
            response["username"] = json!(user.fields.username);
        }
        Ok(response)
    }
    pub fn revoke(&self, slug: &str, values: &Parameters, authorization: &str) -> Result<()> {
        let directory = self.directory(slug)?;
        let client = authenticate_client(&directory, &self.0.store, values, authorization)?;
        let value = required_token(values)?;
        let id = &directory.environment.id;
        let mut memory = self.memory()?;
        memory.prune(Utc::now());
        if memory.access.get(value).is_some_and(|token| {
            token.grant.environment == *id && token.grant.client == client.client_id
        }) {
            memory.revoke_access(|key, _| key == value);
        } else if let Some(token) = memory
            .refresh
            .get(value)
            .filter(|token| {
                token.grant.environment == *id && token.grant.client == client.client_id
            })
            .cloned()
        {
            memory.refresh.remove(value);
            if !token.grant.grant_id.is_empty() {
                memory.revoke_access(|_, other| {
                    other.grant.environment == *id && other.grant.grant_id == token.grant.grant_id
                });
                memory.refresh.retain(|_, other| {
                    other.grant.environment != *id || other.grant.grant_id != token.grant.grant_id
                });
            }
        }
        memory.event(id, "revoke", "", "Client revoked a token");
        Ok(())
    }
    pub fn member_objects(
        &self,
        slug: &str,
        oid: &str,
        authorization: &str,
        body: &Value,
    ) -> Result<Value> {
        let directory = self.directory(slug)?;
        if directory.environment.settings.persona != "entra" {
            return Err(Error::NotFound("endpoint").into());
        }
        let mut memory = self.memory()?;
        memory.prune(Utc::now());
        let value = bearer_token(authorization).ok_or_else(|| {
            ProtocolError::unauthorized("InvalidAuthenticationToken", "Access token is empty.")
        })?;
        let access = memory
            .access
            .get(value)
            .filter(|access| {
                access.grant.environment == directory.environment.id
                    && access.dpop_jkt.is_none()
                    && access.grant.client == directory.environment.settings.oidc_client_id
            })
            .ok_or_else(|| {
                ProtocolError::unauthorized(
                    "InvalidAuthenticationToken",
                    "Access token is invalid or expired.",
                )
            })?;
        let user = active_user(&directory, &access.grant.user).ok_or_else(|| {
            ProtocolError::unauthorized(
                "InvalidAuthenticationToken",
                "User is inactive or missing.",
            )
        })?;
        if oid != claims::object_id(&directory.environment.id, &user.id)
            || !directory.environment.settings.include_groups_claim
            || !has_scope(&access.grant.scope, "groups")
        {
            return Err(ProtocolError {
                status: 403,
                ..ProtocolError::new(
                    "Authorization_RequestDenied",
                    "Insufficient privileges to complete the operation.",
                )
            });
        }
        if !body["securityEnabledOnly"].is_boolean() {
            return Err(ProtocolError::new(
                "Request_BadRequest",
                "The request body must set securityEnabledOnly.",
            ));
        }
        let groups = claims::groups(&directory, &user.id);
        memory.event(
            &directory.environment.id,
            "groups overage",
            &label(user),
            &format!("Served {} groups through getMemberObjects", groups.len()),
        );
        memory.note_groups(
            &directory,
            &user.id,
            "oidc",
            "group source response",
            &directory.environment.settings.oidc_client_id,
            lifecycle::IssuedGroups {
                groups: groups.clone(),
                carried: true,
                overage: false,
            },
        );
        Ok(
            json!({"@odata.context":"https://graph.microsoft.com/v1.0/$metadata#Collection(Edm.String)","value":groups}),
        )
    }
}
fn required_token(values: &Parameters) -> Result<&str> {
    let value = param(values, "token");
    if value.is_empty() {
        return Err(ProtocolError::new("invalid_request", "token is required"));
    }
    Ok(value)
}
impl Memory {
    fn track_access(&mut self, token: String, access: Access) {
        Self::evict_oldest(&mut self.access, MAX_ACCESS_TOKENS, |entry| entry.expires);
        self.access.insert(token, access);
    }
}
impl Grant {
    fn token_type(&self) -> &'static str {
        if self.dpop_jkt.is_some() {
            "DPoP"
        } else {
            "Bearer"
        }
    }
    fn bind(&self, claims: &mut Value) {
        if let Some(jkt) = &self.dpop_jkt {
            claims["cnf"] = json!({"jkt": jkt});
        }
    }
}

fn require_binding(expected: Option<&str>, proof: Option<&str>, name: &str) -> Result<()> {
    if let Some(expected) = expected
        && !proof.is_some_and(|jkt| constant_equal(expected, jkt))
    {
        return Err(ProtocolError::new(
            "invalid_dpop_proof",
            &format!("{name} is DPoP-bound and requires a matching DPoP proof"),
        ));
    }
    Ok(())
}

fn bearer_token(authorization: &str) -> Option<&str> {
    let (scheme, value) = authorization.trim().split_once(' ')?;
    (scheme.eq_ignore_ascii_case("Bearer")
        && !value.is_empty()
        && !value.contains(char::is_whitespace))
    .then_some(value)
}
pub(crate) struct AuthenticatedClient {
    pub client_id: String,
    pub is_public: bool,
    pub grant_types: Option<Vec<String>>,
}
impl AuthenticatedClient {
    pub(crate) fn require_grant(&self, kind: &str) -> Result<()> {
        if self
            .grant_types
            .as_ref()
            .is_some_and(|grants| !grants.iter().any(|grant| grant == kind))
        {
            return Err(ProtocolError::new(
                "unauthorized_client",
                "grant type is not registered for this client",
            ));
        }
        Ok(())
    }
}

fn known_client(directory: &Directory, store: &Store, id: &str) -> Result<bool> {
    Ok(!id.is_empty()
        && (id == directory.environment.settings.oidc_client_id
            || store
                .find_dcr_client(&directory.environment.id, id)?
                .is_some()))
}

fn invalid_client(basic_challenge: bool) -> ProtocolError {
    ProtocolError {
        basic_challenge,
        ..ProtocolError::unauthorized("invalid_client", "client authentication failed")
    }
}

pub(crate) fn authenticate_client(
    directory: &Directory,
    store: &Store,
    values: &Parameters,
    authorization: &str,
) -> Result<AuthenticatedClient> {
    let basic = !authorization.is_empty();
    let invalid = || invalid_client(basic);
    let (client_id, secret) = if basic {
        let decoded = authorization
            .split_once(' ')
            .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("Basic"))
            .and_then(|(_, value)| base64::engine::general_purpose::STANDARD.decode(value).ok())
            .and_then(|value| String::from_utf8(value).ok())
            .ok_or_else(invalid)?;
        let (id, secret) = decoded.split_once(':').ok_or_else(invalid)?;
        let id = decode_credential(id);
        if values.get("client_id").is_some_and(|form| form != &id)
            || values.contains_key("client_secret")
        {
            return Err(invalid());
        }
        (id, decode_credential(secret))
    } else {
        (
            param(values, "client_id").to_owned(),
            param(values, "client_secret").to_owned(),
        )
    };
    if client_id.is_empty() {
        return Err(invalid());
    }
    let settings = &directory.environment.settings;
    let matches = |expected: &str| !expected.is_empty() && constant_equal(&secret, expected);
    if client_id == settings.oidc_client_id {
        let is_public = settings.oidc_public_client;
        let valid = if is_public {
            secret.is_empty()
        } else {
            matches(&settings.oidc_client_secret)
        };
        if !valid {
            return Err(invalid());
        }
        return Ok(AuthenticatedClient {
            client_id,
            is_public,
            grant_types: None,
        });
    }
    let dcr = store
        .find_dcr_client(&directory.environment.id, &client_id)?
        .ok_or_else(invalid)?;
    let valid = match dcr.token_endpoint_auth_method.as_str() {
        "none" => secret.is_empty(),
        "client_secret_basic" => basic && matches(&dcr.client_secret),
        "client_secret_post" => !basic && matches(&dcr.client_secret),
        _ => false,
    };
    if !valid {
        return Err(invalid());
    }
    Ok(AuthenticatedClient {
        client_id,
        is_public: dcr.token_endpoint_auth_method == "none",
        grant_types: Some(dcr.grant_types),
    })
}

pub(super) fn authenticate(
    directory: &Directory,
    store: &Store,
    values: &Parameters,
    authorization: &str,
) -> Result<()> {
    let client = authenticate_client(directory, store, values, authorization)?;
    if client.grant_types.is_some() {
        return Err(invalid_client(!authorization.is_empty()));
    }
    Ok(())
}
pub(crate) fn valid_verifier(challenge: &str, verifier: &str) -> bool {
    (43..=128).contains(&verifier.len())
        && verifier
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._~".contains(&byte))
        && constant_equal(
            challenge,
            &URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())),
        )
}

fn decode_credential(value: &str) -> String {
    let mut bytes = Vec::with_capacity(value.len());
    let mut input = value.bytes();
    while let Some(byte) = input.next() {
        match byte {
            b'+' => bytes.push(b' '),
            b'%' => {
                let hex = input
                    .next()
                    .zip(input.next())
                    .and_then(|(a, b)| (a as char).to_digit(16).zip((b as char).to_digit(16)));
                let Some((a, b)) = hex else {
                    return value.into();
                };
                bytes.push((a * 16 + b) as u8);
            }
            byte => bytes.push(byte),
        }
    }
    String::from_utf8(bytes).unwrap_or_else(|_| value.into())
}
