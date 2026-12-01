//! Shared HTTP client for Firefox Account authentication.
//!
//! All auth modules use the same Agent so connection pooling
//! and cookies are shared between requests.

use std::sync::OnceLock;
use ureq::Agent;

static AUTH_AGENT: OnceLock<Agent> = OnceLock::new();

/// Return a clone of the shared authentication HTTP agent.
///
/// Clones share the same connection pool and cookie store.
pub fn agent() -> Agent {
    AUTH_AGENT
        .get_or_init(|| {
            Agent::config_builder()
                .http_status_as_error(false)
                .build()
                .new_agent()
        })
        .clone()
}
