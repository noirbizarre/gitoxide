use std::path::PathBuf;

use russh::keys::PublicKey;

/// Policy for verifying SSH host keys.
///
/// This mirrors common SSH client behavior for `StrictHostKeyChecking`.
#[derive(Debug, Clone, Default)]
pub enum HostKeyVerificationPolicy {
    /// Strictly verify host keys against `~/.ssh/known_hosts`.
    ///
    /// - If the host key is found and matches, the connection proceeds.
    /// - If the host key is found but has changed, the connection is rejected.
    /// - If the host is not in `known_hosts`, the connection is rejected.
    ///
    /// This is the most secure option and the default.
    #[default]
    Strict,
    /// Accept unknown host keys and add them to `~/.ssh/known_hosts`,
    /// but reject connections if a previously recorded host key has changed.
    ///
    /// - If the host key is found and matches, the connection proceeds.
    /// - If the host key is found but has changed, the connection is rejected.
    /// - If the host is not in `known_hosts`, the key is accepted and appended.
    AcceptNew,
    /// Accept all host keys without verification.
    /// **Warning**: This is insecure and vulnerable to MITM attacks.
    None,
}

/// A [`russh::client::Handler`] implementation that verifies host keys
/// according to the configured [`HostKeyVerificationPolicy`].
pub(crate) struct HostKeyHandler {
    policy: HostKeyVerificationPolicy,
    /// The hostname used for `known_hosts` lookup.
    host: String,
    /// The port used for `known_hosts` lookup.
    port: u16,
    /// Optional custom path to the `known_hosts` file.
    /// When `None`, russh defaults to `~/.ssh/known_hosts`.
    known_hosts_path: Option<PathBuf>,
}

impl HostKeyHandler {
    /// Create a new handler with the given host key verification policy and connection target.
    pub fn new(policy: HostKeyVerificationPolicy, host: String, port: u16, known_hosts_path: Option<PathBuf>) -> Self {
        Self {
            policy,
            host,
            port,
            known_hosts_path,
        }
    }

    /// Check whether the given public key is in the known hosts file.
    ///
    /// Returns:
    /// - `Ok(true)` if the host is found and the key matches
    /// - `Ok(false)` if the host is not found
    /// - `Err(KeyChanged { line })` if the host is found but the key has changed
    fn check_known_hosts(&self, pubkey: &PublicKey) -> Result<bool, russh::keys::Error> {
        match &self.known_hosts_path {
            Some(path) => russh::keys::check_known_hosts_path(&self.host, self.port, pubkey, path),
            None => russh::keys::check_known_hosts(&self.host, self.port, pubkey),
        }
    }

    /// Record a host key in the known hosts file.
    fn learn_known_hosts(&self, pubkey: &PublicKey) -> Result<(), russh::keys::Error> {
        match &self.known_hosts_path {
            Some(path) => russh::keys::known_hosts::learn_known_hosts_path(&self.host, self.port, pubkey, path),
            None => russh::keys::known_hosts::learn_known_hosts(&self.host, self.port, pubkey),
        }
    }
}

impl russh::client::Handler for HostKeyHandler {
    type Error = russh::Error;

    fn check_server_key(
        &mut self,
        server_public_key: &PublicKey,
    ) -> impl std::future::Future<Output = Result<bool, Self::Error>> + Send {
        let result = match &self.policy {
            HostKeyVerificationPolicy::None => Ok(true),
            HostKeyVerificationPolicy::Strict => {
                match self.check_known_hosts(server_public_key) {
                    Ok(true) => Ok(true),
                    Ok(false) => {
                        // Host not in known_hosts — strict mode rejects unknown hosts
                        Ok(false)
                    }
                    Err(russh::keys::Error::KeyChanged { line: _line }) => {
                        gix_features::trace::warn!(
                            "REMOTE HOST IDENTIFICATION HAS CHANGED for {}:{} (known_hosts line {})",
                            self.host,
                            self.port,
                            _line
                        );
                        Ok(false)
                    }
                    Err(_) => {
                        // Other errors (e.g., no home dir, IO) — reject in strict mode
                        Ok(false)
                    }
                }
            }
            HostKeyVerificationPolicy::AcceptNew => {
                match self.check_known_hosts(server_public_key) {
                    Ok(true) => Ok(true),
                    Ok(false) => {
                        // Host not in known_hosts — accept and learn the key
                        if let Err(_e) = self.learn_known_hosts(server_public_key) {
                            gix_features::trace::warn!(
                                "failed to save host key for {}:{} to known_hosts: {}",
                                self.host,
                                self.port,
                                _e
                            );
                        }
                        Ok(true)
                    }
                    Err(russh::keys::Error::KeyChanged { line: _line }) => {
                        gix_features::trace::warn!(
                            "REMOTE HOST IDENTIFICATION HAS CHANGED for {}:{} (known_hosts line {})",
                            self.host,
                            self.port,
                            _line
                        );
                        Ok(false)
                    }
                    Err(_e) => {
                        // Other errors (e.g., IO error, permission denied) — reject
                        // to avoid silently bypassing verification when known_hosts
                        // is unreadable or corrupted.
                        gix_features::trace::warn!(
                            "failed to check known_hosts for {}:{}: {}, rejecting connection",
                            self.host,
                            self.port,
                            _e
                        );
                        Ok(false)
                    }
                }
            }
        };
        std::future::ready(result)
    }
}
