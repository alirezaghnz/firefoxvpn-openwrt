//! Firefox Account authentication and credential management.
//!
//! Handles OAuth authentication, token storage, and session management.

pub mod client;
pub mod credentials;
pub mod crypto;
pub mod flow;
pub mod http;
pub mod models;
pub mod oauth;
pub mod pending;
pub mod signin;
pub mod storage;
pub mod verification;
