//! Browser grants live only in the tunnel service. The short code is accepted
//! exclusively by the desktop. It is never a credential on the public route.
use crate::{Error, oidc::random_secret};
use rand::{Rng, rngs::OsRng};
use std::time::{Duration, Instant};

pub(crate) const LIFETIME: Duration = Duration::from_secs(60);
const MAX_PENDING: usize = 32;
const MAX_BROWSERS: usize = 32;

#[derive(Default)]
pub(super) struct Pairings {
    pending: Vec<Challenge>,
    browsers: Vec<Browser>,
    failures: Vec<Instant>,
}

struct Challenge {
    slug: String,
    environment: String,
    secret: String,
    code: String,
    expires: Instant,
    label: String,
}

struct Browser {
    environment: String,
    secret: String,
    info: PairedBrowser,
}

#[derive(Clone)]
pub struct PairedBrowser {
    pub id: String,
    pub label: String,
}

pub(crate) enum Poll {
    Pending,
    Gone,
    Granted(String),
}

impl Pairings {
    fn prune(&mut self, now: Instant) {
        self.pending.retain(|p| p.expires > now);
        self.failures.retain(|expiry| *expiry > now);
    }

    pub(super) fn begin(
        &mut self,
        environment: &str,
        slug: &str,
        agent: &str,
    ) -> Result<(String, String), Error> {
        let now = Instant::now();
        self.prune(now);
        if self.pending.len() >= MAX_PENDING {
            return Err(Error::Conflict(
                "Too many pairing requests. Try again in a minute.".into(),
            ));
        }
        let code = loop {
            let code = format!("{:06}", OsRng.gen_range(0..1_000_000));
            if !self.pending.iter().any(|p| p.code == code) {
                break code;
            }
        };
        let browser = ["Edg/", "Firefox/", "Chrome/", "Safari/"]
            .into_iter()
            .find(|name| agent.contains(name))
            .map(|name| match name {
                "Edg/" => "Edge",
                other => other.trim_end_matches('/'),
            })
            .unwrap_or("Browser");
        let secret = random_secret(32);
        self.pending.push(Challenge {
            slug: slug.into(),
            environment: environment.into(),
            secret: secret.clone(),
            code: code.clone(),
            expires: now + LIFETIME,
            label: format!("{browser} · {}", chrono::Local::now().format("%H:%M:%S")),
        });
        Ok((secret, code))
    }

    pub(super) fn approve(&mut self, environment: &str, input: &str) -> Result<(), Error> {
        let now = Instant::now();
        self.prune(now);
        let code = input.split_whitespace().collect::<String>();
        if code.len() != 6 || !code.bytes().all(|c| c.is_ascii_digit()) {
            return Err(Error::Validation(
                "Enter the six digits from your browser.".into(),
            ));
        }
        if self.failures.len() >= 5 {
            return Err(Error::Conflict(
                "Too many attempts. Wait a minute and get a new code.".into(),
            ));
        }
        let Some(index) = self
            .pending
            .iter()
            .position(|p| p.environment == environment && p.code == code)
        else {
            self.failures.push(now + LIFETIME);
            return Err(Error::Validation(
                "Invalid or expired code. Check the environment and try again.".into(),
            ));
        };
        if self
            .browsers
            .iter()
            .filter(|b| b.environment == environment)
            .count()
            + self
                .pending
                .iter()
                .filter(|p| p.environment == environment && p.code.is_empty())
                .count()
            >= MAX_BROWSERS
        {
            return Err(Error::Conflict("Revoke a paired browser first.".into()));
        }
        self.pending[index].code.clear();
        Ok(())
    }

    pub(super) fn poll(&mut self, slug: &str, secret: &str, cancel: bool) -> Poll {
        self.prune(Instant::now());
        let Some(index) = self
            .pending
            .iter()
            .position(|p| p.slug == slug && p.secret == secret)
        else {
            return Poll::Gone;
        };
        if !cancel && !self.pending[index].code.is_empty() {
            return Poll::Pending;
        }
        let request = self.pending.swap_remove(index);
        if cancel {
            return Poll::Gone;
        }
        let token = random_secret(32);
        self.browsers.push(Browser {
            environment: request.environment,
            secret: token.clone(),
            info: PairedBrowser {
                id: random_secret(16),
                label: request.label,
            },
        });
        Poll::Granted(token)
    }

    pub(super) fn allows(&self, environment: &str, token: &str) -> bool {
        self.browsers
            .iter()
            .any(|b| b.environment == environment && b.secret == token)
    }

    pub(super) fn list(&self, environment: &str) -> Vec<PairedBrowser> {
        self.browsers
            .iter()
            .filter(|b| b.environment == environment)
            .map(|b| b.info.clone())
            .collect()
    }

    pub(super) fn revoke(&mut self, id: &str) {
        self.browsers.retain(|b| b.info.id != id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiry_cancellation_and_rate_limits_fail_closed() {
        let mut pairs = Pairings::default();
        let (secret, code) = pairs.begin("greendale", "portal", "").unwrap();
        pairs.pending[0].expires = Instant::now();
        assert!(pairs.approve("greendale", &code).is_err());
        assert!(matches!(pairs.poll("portal", &secret, false), Poll::Gone));
        let (secret, code) = pairs.begin("greendale", "portal", "").unwrap();
        assert!(matches!(pairs.poll("portal", &secret, true), Poll::Gone));
        assert!(pairs.approve("greendale", &code).is_err());
        let (secret, code) = pairs.begin("greendale", "portal", "").unwrap();
        for _ in 0..3 {
            assert!(pairs.approve("city-college", &code).is_err());
        }
        assert!(matches!(
            pairs.approve("greendale", &code),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            pairs.poll("portal", &secret, false),
            Poll::Pending
        ));
    }

    #[test]
    fn grant_is_scoped_single_use_and_revocable() {
        let mut pairs = Pairings::default();
        let (secret, code) = pairs.begin("greendale", "portal", "Safari/1").unwrap();
        pairs.approve("greendale", &code).unwrap();
        assert!(!pairs.allows("greendale", &secret));
        assert!(matches!(pairs.poll("other", &secret, false), Poll::Gone));
        let Poll::Granted(token) = pairs.poll("portal", &secret, false) else {
            panic!("expected browser grant")
        };
        assert!(matches!(pairs.poll("portal", &secret, false), Poll::Gone));
        assert!(pairs.allows("greendale", &token));
        assert!(!pairs.allows("city-college", &token));
        let browser = &pairs.list("greendale")[0];
        assert!(!pairs.allows("greendale", &browser.id));
        pairs.revoke(&browser.id);
        assert!(!pairs.allows("greendale", &token));
    }
}
