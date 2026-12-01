//! Coordinates the complete Firefox Account authentication flow.
use crate::auth::{
    credentials::check_credential_format,
    crypto::{derive_auth_pw, encode_hex},
    models::SavedTokens,
    oauth,
    pending::{self, PendingSession},
    signin::{self, LoginResponse},
    storage, verification,
};
use std::path::{Path, PathBuf};

/// The next action required from the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthStep {
    AwaitingEmailLink,
    AwaitingEmailCode,
    AwaitingTotpCode,
    Ready,
}

/// Holds the temporary session while authentication is in progress.
///
/// Session tokens are intentionally not exposed through Debug.
pub struct AuthFlow {
    login: LoginResponse,
    token_path: PathBuf,
    pending_path: PathBuf,
    completed: bool,
}

impl AuthFlow {
    pub fn start(
        email: &str,
        password: &str,
        token_path: impl AsRef<Path>,
        pending_path: impl AsRef<Path>,
    ) -> Result<(Self, AuthStep), String> {
        // Detect the password credential format.
        let format = check_credential_format(email)?;

        // Derive the authentication password.
        let auth_pw = derive_auth_pw(email, password, &format)?;
        let auth_pw_hex = encode_hex(&auth_pw);

        // Authenticate with Firefox accnts.
        let login = signin::login(email, &auth_pw_hex)?;

        let mut flow = Self {
            login,
            token_path: token_path.as_ref().to_path_buf(),
            pending_path: pending_path.as_ref().to_path_buf(),
            completed: false,
        };

        // Save the session before checking its verification status.
        flow.persist_pending()?;

        //Check the actual server-side session state
        let step = flow.check_status()?;

        Ok((flow, step))
    }

    pub fn resume(
        token_path: impl AsRef<Path>,
        pending_path: impl AsRef<Path>,
    ) -> Result<(Self, AuthStep), String> {
        let saved = pending::load(pending_path.as_ref())?;

        let mut flow = Self {
            login: saved.into_login(),
            token_path: token_path.as_ref().to_path_buf(),
            pending_path: pending_path.as_ref().to_path_buf(),
            completed: false,
        };

        // Always ask FxA for the current state after a restart.
        let step = flow.check_status()?;

        Ok((flow, step))
    }

    /// Persist the current temporary session.
    fn persist_pending(&self) -> Result<(), String> {
        let saved = PendingSession::from_login(&self.login);
        pending::save(&self.pending_path, &saved)
    }

    /// Check the current server-side session state.
    pub fn check_status(&mut self) -> Result<AuthStep, String> {
        if self.completed {
            return Ok(AuthStep::Ready);
        }

        let status = verification::fetch_session_status(&self.login.session_token)?;

        if let Some(verified) = status.details.account_email_verified {
            self.login.email_verified = verified;
        }

        if let Some(verified) = status.details.session_verified {
            self.login.session_verified = verified;
        }

        if self.login.email_verified && self.login.session_verified {
            return self.finish();
        }

        // Save updated verification information before returning.
        self.persist_pending()?;

        // An unverified account email requires its email link.
        if !self.login.email_verified {
            return Ok(AuthStep::AwaitingEmailLink);
        }

        match self.login.verification_method.as_deref() {

            Some("email") => Ok(AuthStep::AwaitingEmailLink),

            Some("email-2fa") | Some("email-otp") => Ok(AuthStep::AwaitingEmailCode),

            Some("totp-2fa") => Ok(AuthStep::AwaitingTotpCode),

            Some("email-captcha") => Err(
                "Email CAPTCHA/unblock verification is not implemented yet"
                    .to_string(),
            ),

            _ => Err(
                "Session is not verified and Firefox Accounts did not provide a supported verification method"
                    .to_string(),
            ),
            
        }
    }

    /// Submit an email verification code.
    pub fn verify_email_code(&mut self, code: &str) -> Result<AuthStep, String> {
        if self.completed {
            return Ok(AuthStep::Ready);
        }

        verification::verify_email_code(&self.login.session_token, code)?;

        self.check_status()
    }

    /// Submit a TOTP authenticator code.
    pub fn verify_totp_code(&mut self, code: &str) -> Result<AuthStep, String> {
        if self.completed {
            return Ok(AuthStep::Ready);
        }

        verification::verify_totp_code(&self.login.session_token, code)?;

        self.check_status()
    }

    fn finish(&mut self) -> Result<AuthStep, String> {
        if !self.login.email_verified || !self.login.session_verified {
            return Err("Cannot exchange an unverified Firefox Acc session".to_string());
        }

        let tokens: SavedTokens = oauth::exchange_session(&self.login)?;

        storage::save_tokens(&self.token_path, &tokens)?;

        //Remove temp credentials only after token storage succeds.
        pending::remove(&self.pending_path)?;

        self.completed = true;

        Ok(AuthStep::Ready)
    }
}
