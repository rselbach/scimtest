use super::*;
use crate::oidc::authorize::MAX_OIDC_PARAM_LENGTH;
use crate::protocols::{
    DeviceGrantStatus, TOKEN_TYPE_ACCESS, TOKEN_TYPE_ID_JAG, TokenExchangeRecord, flatten_act_chain,
};

const TOKEN_TYPE_ID: &str = "urn:ietf:params:oauth:token-type:id_token";

struct VerifiedToken {
    kind: &'static str,
    subject: String,
    scope: String,
    dpop_jkt: Option<String>,
    act: Option<Value>,
}

impl Identity {
    pub(crate) fn authorize_ssf_poll(
        &self,
        directory: &Directory,
        authorization: &str,
        issuer: &str,
    ) -> Result<()> {
        let invalid =
            || ProtocolError::unauthorized("invalid_token", "valid poll credentials are required");
        if let Some(value) = bearer_token(authorization) {
            let now = Utc::now();
            let mut memory = self.memory()?;
            memory.prune(now);
            let token = self
                .verify_token(&memory, directory, issuer, value, now)
                .map_err(|_| invalid())?;
            if token.kind == TOKEN_TYPE_ACCESS && token.dpop_jkt.is_none() {
                return Ok(());
            }
        } else if let Ok(client) =
            authenticate_client(directory, &self.0.store, &Parameters::new(), authorization)
            && !client.is_public
            && client.grant_types.is_none()
        {
            return Ok(());
        }
        Err(invalid())
    }

    fn verify_token(
        &self,
        memory: &Memory,
        directory: &Directory,
        issuer: &str,
        value: &str,
        now: DateTime<Utc>,
    ) -> Result<VerifiedToken> {
        let invalid = || {
            ProtocolError::new(
                "invalid_grant",
                "subject_token is invalid, expired, or untrusted",
            )
        };
        let id = &directory.environment.id;
        // Opaque credentials have no signed representation. A JWT must always
        // pass issuer and signature checks, even if it is also tracked locally.
        if !value.contains('.') {
            let access = memory
                .access
                .get(value)
                .filter(|a| a.grant.environment == *id && a.expires > now)
                .ok_or_else(invalid)?;
            if !access.grant.user.is_empty() && active_user(directory, &access.grant.user).is_none()
            {
                return Err(invalid());
            }
            return Ok(VerifiedToken {
                kind: TOKEN_TYPE_ACCESS,
                subject: access.subject.clone(),
                scope: access.grant.scope.clone(),
                dpop_jkt: access.dpop_jkt.clone(),
                act: access.act.clone(),
            });
        }
        let header = value
            .split_once('.')
            .and_then(|(part, _)| URL_SAFE_NO_PAD.decode(part).ok())
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .ok_or_else(invalid)?;
        if header["alg"] != "RS256" {
            return Err(invalid());
        }
        let kind = match header["typ"].as_str() {
            Some("at+jwt") => TOKEN_TYPE_ACCESS,
            Some("JWT") => TOKEN_TYPE_ID,
            Some("oauth-id-jag+jwt") => TOKEN_TYPE_ID_JAG,
            _ => return Err(invalid()),
        };
        let kid = header["kid"].as_str().ok_or_else(invalid)?;
        let key = self
            .0
            .store
            .published_signing_keys(id, now)?
            .into_iter()
            .find(|key| key.stored.kid == kid)
            .ok_or_else(invalid)?;
        let claims = key.verify_jwt(value).map_err(|_| invalid())?;
        if claims["iss"] != issuer
            || claims["exp"]
                .as_i64()
                .is_none_or(|exp| exp <= now.timestamp())
            || claims
                .get("nbf")
                .is_some_and(|nbf| nbf.as_i64().is_none_or(|t| t > now.timestamp() + 60))
            || claims.get("jti").is_some_and(|jti| {
                jti.as_str()
                    .is_none_or(|s| memory.revoked_jtis.contains_key(s))
            })
        {
            return Err(invalid());
        }
        let sub = claims["sub"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(invalid)?;
        if directory.users.iter().any(|u| u.id == sub) {
            if active_user(directory, sub).is_none() {
                return Err(invalid());
            }
        } else if !known_client(directory, &self.0.store, sub)? {
            return Err(invalid());
        }
        let scope = match claims.get("scope") {
            Some(scope) => scope.as_str().ok_or_else(invalid)?,
            None if kind == TOKEN_TYPE_ID => "openid",
            None => "",
        };
        let dpop_jkt = claims
            .get("cnf")
            .map(|cnf| {
                cnf["jkt"]
                    .as_str()
                    .filter(|jkt| !jkt.is_empty())
                    .map(str::to_owned)
                    .ok_or_else(invalid)
            })
            .transpose()?;
        Ok(VerifiedToken {
            kind,
            subject: sub.to_owned(),
            scope: scope.to_owned(),
            dpop_jkt,
            act: claims.get("act").cloned(),
        })
    }

    fn exchange_subject(
        &self,
        memory: &Memory,
        directory: &Directory,
        issuer: &str,
        values: &Parameters,
        grant: &Grant,
        now: DateTime<Utc>,
    ) -> Result<(String, String, Value)> {
        let value = param(values, "subject_token");
        if value.is_empty() {
            return Err(ProtocolError::new(
                "invalid_request",
                "subject_token is required",
            ));
        }
        let token = self.verify_token(memory, directory, issuer, value, now)?;
        check_kind(&token, param(values, "subject_token_type"))?;
        require_binding(
            token.dpop_jkt.as_deref(),
            grant.dpop_jkt.as_deref(),
            "subject_token",
        )?;
        let actor = match param(values, "actor_token") {
            "" if !param(values, "actor_token_type").is_empty() => {
                return Err(ProtocolError::new(
                    "invalid_request",
                    "actor_token_type requires actor_token",
                ));
            }
            "" => grant.client.clone(),
            value => {
                let actor = self.verify_token(memory, directory, issuer, value, now)?;
                check_kind(&actor, param(values, "actor_token_type"))?;
                require_binding(
                    actor.dpop_jkt.as_deref(),
                    grant.dpop_jkt.as_deref(),
                    "actor_token",
                )?;
                actor.subject
            }
        };
        let next = prepend_actor(actor, token.act)?;
        let scope = param(values, "scope");
        if scope.len() > MAX_OIDC_PARAM_LENGTH
            || scope
                .split_whitespace()
                .any(|s| !has_scope(&token.scope, s))
        {
            return Err(ProtocolError::new(
                "invalid_scope",
                "requested scope was not granted",
            ));
        }
        let scope = if scope.is_empty() {
            token.scope
        } else {
            scope.to_owned()
        };
        Ok((token.subject, scope, next))
    }

    pub(super) fn extended_grant(
        &self,
        directory: &Directory,
        client: AuthenticatedClient,
        values: &Parameters,
        issuer: &str,
        dpop_jkt: Option<String>,
    ) -> Result<Value> {
        let mut memory = self.memory()?;
        let now = Utc::now();
        memory.prune(now);
        let id = &directory.environment.id;
        let mut grant = Grant {
            environment: id.clone(),
            client: client.client_id,
            dpop_jkt,
            ..Default::default()
        };
        let expires = now + Duration::hours(1);
        let jti = random_secret(32);
        let mut claims = json!({"iss":issuer, "client_id":grant.client,"iat":now.timestamp(),"exp":expires.timestamp(),"jti":jti});
        grant.bind(&mut claims);
        let mut result = json!({"expires_in":3600,"token_type":grant.token_type()});
        let mut issued_type = TOKEN_TYPE_ACCESS;
        let subject;
        let audience;
        let mut act = None;
        if param(values, "grant_type") == GRANT_DEVICE_CODE {
            let device = self
                .0
                .protocols
                .poll_device_grant(id, param(values, "device_code"), &grant.client)
                .map_err(|code| ProtocolError::new(code, "device grant poll state"))?;
            let DeviceGrantStatus::Approved { user_id, .. } = device.status else {
                return Err(ProtocolError::new("authorization_pending", "not approved"));
            };
            let user = active_user(directory, &user_id).ok_or_else(|| {
                ProtocolError::new("access_denied", "user is inactive or missing")
            })?;
            grant.scope = device.scope;
            subject = user_id;
            audience = if device.resource.is_empty() {
                grant.client.clone()
            } else {
                device.resource
            };
            claims["email"] = json!(user.fields.email);
            let key = self.0.store.active_signing_key(id)?;
            result["id_token"] = json!(key.sign_jwt(&json!({
                "iss":issuer,"sub":subject,"aud":grant.client,"email":user.fields.email,"name":label(user),
                "iat":now.timestamp(),"exp":expires.timestamp()
            }), "JWT")?);
        } else {
            let (sub, scope, next) =
                self.exchange_subject(&memory, directory, issuer, values, &grant, now)?;
            subject = sub;
            grant.scope = scope;
            claims["act"] = next.clone();
            act = Some(next);
            issued_type = match param(values, "requested_token_type") {
                "" | TOKEN_TYPE_ACCESS => TOKEN_TYPE_ACCESS,
                TOKEN_TYPE_ID_JAG => TOKEN_TYPE_ID_JAG,
                _ => {
                    return Err(ProtocolError::new(
                        "invalid_request",
                        "unsupported requested_token_type",
                    ));
                }
            };
            result["issued_token_type"] = json!(issued_type);
            let targets = [param(values, "resource"), param(values, "audience")];
            if targets
                .iter()
                .any(|s| s.len() > MAX_OIDC_PARAM_LENGTH || s.bytes().any(|b| b.is_ascii_control()))
            {
                return Err(ProtocolError::new(
                    "invalid_request",
                    "invalid resource or audience",
                ));
            }
            audience = targets
                .into_iter()
                .find(|s| !s.is_empty())
                .unwrap_or(&grant.client)
                .to_owned();
        }
        claims["sub"] = json!(subject);
        claims["aud"] = json!(audience);
        claims["scope"] = json!(grant.scope);
        let typ = if issued_type == TOKEN_TYPE_ACCESS {
            "at+jwt"
        } else {
            "oauth-id-jag+jwt"
        };
        let jwt = self
            .0
            .store
            .active_signing_key(id)?
            .sign_jwt(&claims, typ)?;
        if act.is_some() {
            self.0.protocols.record_exchange(TokenExchangeRecord {
                id: format!("ex_{}", uuid::Uuid::new_v4().simple()),
                environment_id: id.clone(),
                created_at: now.to_rfc3339(),
                subject: subject.clone(),
                actor_chain: flatten_act_chain(act.as_ref()),
                audience: audience.clone(),
                issued_token_type: issued_type.to_owned(),
                dpop_jkt: grant.dpop_jkt.clone(),
                issued_jwt: jwt.clone(),
            });
        }
        result["access_token"] = json!(jwt);
        result["scope"] = json!(grant.scope);
        if issued_type == TOKEN_TYPE_ACCESS {
            if active_user(directory, &subject).is_some() {
                grant.user = subject.clone();
            }
            memory.track_access(
                jwt,
                Access {
                    jti,
                    dpop_jkt: grant.dpop_jkt.clone(),
                    act,
                    subject: subject.clone(),
                    grant,
                    issued: now,
                    expires,
                    audience,
                },
            );
        }
        memory.event(id, "token", &subject, "Token issued");
        Ok(result)
    }
}

fn check_kind(token: &VerifiedToken, declared: &str) -> Result<()> {
    if !declared.is_empty() && declared != token.kind {
        return Err(ProtocolError::new(
            "invalid_grant",
            "token type does not match",
        ));
    }
    Ok(())
}

fn prepend_actor(actor: String, previous: Option<Value>) -> Result<Value> {
    let mut next = json!({"sub":actor});
    if let Some(previous) = previous {
        let mut current = Some(&previous);
        let mut depth = 0;
        while let Some(entry) = current {
            depth += 1;
            if depth >= 16 {
                return Err(ProtocolError::new(
                    "invalid_grant",
                    "actor chain depth exceeded",
                ));
            }
            if entry["sub"].as_str().is_none_or(str::is_empty) {
                return Err(ProtocolError::new("invalid_grant", "invalid actor chain"));
            }
            current = entry.get("act");
        }
        next["act"] = previous;
    }
    Ok(next)
}
