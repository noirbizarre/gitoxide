//! A pure Rust SSH transport using the `russh` crate.
//!
//! This module provides an async SSH transport for git protocol communication,
//! eliminating the need for an external `ssh` binary. It supports:
//!
//! - SSH agent authentication (via `SSH_AUTH_SOCK`)
//! - Key file authentication (Ed25519, ECDSA, RSA)
//! - SSH config parsing (`~/.ssh/config`) including `ProxyCommand`, hostname aliases, etc.
//! - Configurable host key verification policies
//!
//! # Limitations
//!
//! - Passphrase-protected key files are not supported; use an SSH agent instead.
//!
//! # Usage
//!
//! This transport is used automatically when the `async-native-ssh` feature is enabled
//! and an SSH URL is encountered. It can also be used directly via the
//! [`connect()`](crate::client::async_io::ssh::connect()) function.
//! Requires a `tokio` runtime.
//!
//! # Panics
//!
//! The SSH transport operations (particularly during
//! [`handshake()`][crate::client::async_io::Transport::handshake()])
//! will panic if no `tokio` runtime is available, as `russh` requires one internally.
//!
//! # Feature Flag
//!
//! This module is only available when the `async-native-ssh` feature is enabled.

/// Error types for the native SSH transport.
pub mod error;
pub(crate) mod host_key;
mod client;

pub use error::Error;
pub use host_key::HostKeyVerificationPolicy;

use std::borrow::Cow;

use async_trait::async_trait;
use bstr::BStr;

/// Options for the native SSH transport.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// The host key verification policy. Defaults to [`HostKeyVerificationPolicy::Strict`].
    pub host_key_policy: HostKeyVerificationPolicy,
    /// An optional path to the `known_hosts` file.
    ///
    /// When `None`, the default `~/.ssh/known_hosts` is used.
    /// This is primarily useful for testing or environments where the
    /// known hosts file is stored in a non-standard location.
    pub known_hosts_path: Option<std::path::PathBuf>,
    /// An optional inactivity timeout for the SSH connection.
    ///
    /// When set, the connection will be closed if no data is received
    /// for the specified duration. When `None`, no inactivity timeout
    /// is applied (the `russh` default).
    pub inactivity_timeout: Option<std::time::Duration>,
}

/// An SSH transport that lazily establishes the connection on [`handshake()`][crate::client::async_io::Transport::handshake()].
///
/// This follows the same pattern as the blocking SSH transport (`SpawnProcessOnDemand`):
/// the SSH connection is not established until the git protocol handshake is initiated,
/// because the `Service` (upload-pack vs receive-pack) determines which command to
/// execute on the remote.
pub struct SpawnProcessOnDemand {
    url: gix_url::Url,
    desired_version: crate::Protocol,
    options: Options,
    trace: bool,
    /// The inner git protocol connection, established lazily on first `handshake()` call.
    connection: Option<client::SshGitConnection>,
    /// The SSH session handle, kept alive for the duration of the connection.
    ///
    /// This must outlive the channel streams in `connection` — dropping it would
    /// tear down the underlying SSH session.
    session_handle: Option<client::SessionHandle>,
}

/// Create an SSH transport that will lazily connect to the given URL.
///
/// The actual SSH connection is deferred until [`handshake()`][crate::client::async_io::Transport::handshake()]
/// is called, since the `Service` parameter (which determines the remote command)
/// is only available at that point.
///
/// # Errors
///
/// Returns an error if the URL scheme is not SSH or if the host is missing.
#[allow(clippy::result_large_err)]
pub fn connect(url: gix_url::Url, options: Options, desired_version: crate::Protocol, trace: bool) -> Result<SpawnProcessOnDemand, Error> {
    if !matches!(url.scheme, gix_url::Scheme::Ssh) {
        return Err(Error::InvalidUrl {
            url: url.to_bstring(),
        });
    }
    if url.host().is_none() {
        return Err(Error::MissingHost);
    }
    Ok(SpawnProcessOnDemand {
        url,
        desired_version,
        options,
        trace,
        connection: None,
        session_handle: None,
    })
}

impl crate::client::TransportWithoutIO for SpawnProcessOnDemand {
    fn set_identity(&mut self, identity: gix_sec::identity::Account) -> Result<(), crate::client::Error> {
        self.url
            .set_user((!identity.username.is_empty()).then_some(identity.username));
        Ok(())
    }

    fn to_url(&self) -> Cow<'_, BStr> {
        Cow::Owned(self.url.to_bstring())
    }

    fn connection_persists_across_multiple_requests(&self) -> bool {
        true
    }

    fn configure(&mut self, config: &dyn std::any::Any) -> Result<(), Box<dyn std::error::Error + Send + Sync + 'static>> {
        if let Some(options) = config.downcast_ref::<Options>() {
            self.options = options.clone();
            Ok(())
        } else {
            Err("expected `ssh::Options`".into())
        }
    }
}

#[async_trait(?Send)]
impl crate::client::async_io::Transport for SpawnProcessOnDemand {
    async fn handshake<'a>(
        &mut self,
        service: crate::Service,
        extra_parameters: &'a [(&'a str, Option<&'a str>)],
    ) -> Result<crate::client::async_io::SetServiceResponse<'_>, crate::client::Error> {
        let (connection, session) = client::connect(
            &self.url,
            service,
            self.desired_version,
            self.options.host_key_policy.clone(),
            self.options.known_hosts_path.clone(),
            self.options.inactivity_timeout,
            self.trace,
        )
        .await
        .map_err(|e| crate::client::Error::Io(std::io::Error::other(e)))?;

        self.session_handle = Some(session);
        self.connection = Some(connection);
        self.connection
            .as_mut()
            .expect("connection was just set")
            .handshake(service, extra_parameters)
            .await
    }

    fn request(
        &mut self,
        write_mode: crate::client::WriteMode,
        on_into_read: crate::client::MessageKind,
        trace: bool,
    ) -> Result<crate::client::async_io::RequestWriter<'_>, crate::client::Error> {
        self.connection
            .as_mut()
            .ok_or(crate::client::Error::MissingHandshake)?
            .request(write_mode, on_into_read, trace)
    }
}
