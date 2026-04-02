use std::sync::Arc;

use bstr::{BString, ByteSlice};
use tokio_util::compat::{TokioAsyncReadCompatExt, TokioAsyncWriteCompatExt};

use super::{
    error::Error,
    host_key::{HostKeyHandler, HostKeyVerificationPolicy},
};

/// Type alias for the read half of a bridged channel stream.
type CompatRead = tokio_util::compat::Compat<tokio::io::ReadHalf<russh::ChannelStream<russh::client::Msg>>>;
/// Type alias for the write half of a bridged channel stream.
type CompatWrite = tokio_util::compat::Compat<tokio::io::WriteHalf<russh::ChannelStream<russh::client::Msg>>>;

/// The inner `git::Connection` type used once the SSH session is established.
pub(super) type SshGitConnection = crate::client::git::async_io::Connection<CompatRead, CompatWrite>;

/// Type alias for the russh session handle.
pub(super) type SessionHandle = russh::client::Handle<HostKeyHandler>;

/// Establish an SSH connection and return a `git::Connection` ready for the git protocol.
///
/// This function:
/// 1. Parses SSH config for the target host (using `~/.ssh/config` via `russh-config`)
/// 2. Connects via TCP (or ProxyCommand if configured in SSH config)
/// 3. Authenticates using the SSH agent, then falls back to key files
/// 4. Opens a session channel and executes the given git service command
/// 5. Returns a `git::Connection` wrapping the channel's I/O streams, along with
///    the SSH session handle to keep the session alive.
pub(super) async fn connect(
    url: &gix_url::Url,
    service: crate::Service,
    desired_version: crate::Protocol,
    host_key_policy: HostKeyVerificationPolicy,
    known_hosts_path: Option<std::path::PathBuf>,
    inactivity_timeout: Option<std::time::Duration>,
    trace: bool,
) -> Result<(SshGitConnection, SessionHandle), Error> {
    let host = url.host().ok_or(Error::MissingHost)?;

    // Parse SSH config for this host (falls back to defaults if ~/.ssh/config is missing)
    let ssh_config = russh_config::parse_home(host).unwrap_or_else(|_| russh_config::Config::default(host));
    let effective_host = ssh_config.host().to_string();
    // ssh_config.user() returns String, already defaults to system user internally;
    // but if the URL explicitly specifies a user, prefer it.
    let effective_user = url.user().map_or_else(
        || ssh_config.user(),
        str::to_string,
    );

    // Determine effective port (URL port > SSH config port > default 22)
    let effective_port = url.port.unwrap_or_else(|| ssh_config.port());

    // Build russh client config
    let mut client_config = russh::client::Config::default();
    if let Some(timeout) = inactivity_timeout {
        client_config.inactivity_timeout = Some(timeout);
    }
    let config = Arc::new(client_config);

    // Create handler with host key verification — pass host and port for known_hosts lookup
    let handler = HostKeyHandler::new(host_key_policy, effective_host.clone(), effective_port, known_hosts_path);

    // Connect to the SSH server.
    // If the URL specifies an explicit port that differs from what SSH config would use,
    // we connect directly via TCP to ensure we reach the right port.
    // Otherwise, use ssh_config.stream() which also handles ProxyCommand.
    let mut session: russh::client::Handle<HostKeyHandler> = if url.port.is_some()
        && url.port != Some(ssh_config.port())
    {
        // URL has an explicit port that differs from SSH config — connect directly
        russh::client::connect(config, (effective_host.as_str(), effective_port), handler)
            .await
            .map_err(|e| Error::Connect {
                host: effective_host.clone(),
                source: e,
            })?
    } else {
        // Use ssh_config.stream() which handles ProxyCommand and direct TCP
        let stream = ssh_config
            .stream()
            .await
            .map_err(Error::SshConfig)?;
        russh::client::connect_stream(config, stream, handler)
            .await
            .map_err(|e| Error::Connect {
                host: effective_host.clone(),
                source: e,
            })?
    };

    // Authenticate
    let config_identity_files = ssh_config.host_config.identity_file.as_deref().unwrap_or_default();
    let authenticated = try_authenticate(&mut session, &effective_user, config_identity_files).await?;
    if !authenticated {
        return Err(Error::Auth {
            user: effective_user.clone(),
            host: effective_host.clone(),
        });
    }

    // Build the git command to run on the remote
    let service_command = build_service_command(service, url)?;

    // Open a session channel and execute the git command
    let channel = session.channel_open_session().await.map_err(Error::ChannelOpen)?;
    channel
        .exec(true, &*service_command)
        .await
        .map_err(|e| Error::ChannelExec {
            command: service_command.clone(),
            source: e,
        })?;

    // Get a bidirectional stream from the channel
    let stream = channel.into_stream();

    // Split into read/write halves and wrap with futures_io compatibility
    let (read_half, write_half) = tokio::io::split(stream);
    let read = read_half.compat();
    let write = write_half.compat_write();

    // Build the URL for the connection
    let custom_url: BString = url.to_bstring();

    // Create a git::Connection using ConnectMode::Process (SSH behaves like a spawned process)
    let git_connection = crate::client::git::async_io::Connection::new(
        read,
        write,
        desired_version,
        url.path.clone(),
        Option::<(String, Option<u16>)>::None,
        crate::client::git::ConnectMode::Process,
        trace,
    )
    .custom_url(Some(custom_url));

    Ok((git_connection, session))
}

/// Try to authenticate with the SSH server.
///
/// Attempts authentication in the following order:
/// 1. SSH agent (if available via `SSH_AUTH_SOCK`)
/// 2. Key files from SSH config (`IdentityFile` directives in `~/.ssh/config`)
/// 3. Key files from default locations (~/.ssh/id_ed25519, ~/.ssh/id_ecdsa, ~/.ssh/id_rsa)
///
/// # Limitations
///
/// Passphrase-protected key files are not currently supported. If a key file
/// is encrypted, loading it will fail silently and the next key will be tried.
/// Users with passphrase-protected keys should use an SSH agent instead.
async fn try_authenticate(
    session: &mut russh::client::Handle<HostKeyHandler>,
    user: &str,
    config_identity_files: &[std::path::PathBuf],
) -> Result<bool, Error> {
    // Try SSH agent first
    match try_agent_auth(session, user).await {
        Ok(true) => return Ok(true),
        Ok(false) => { /* agent available but no identity matched — try key files */ }
        Err(_err) => {
            gix_features::trace::debug!("SSH agent authentication unavailable, falling back to key files: {_err}");
        }
    }

    // Try identity files from SSH config first, then default key paths.
    // Deduplicate so that keys appearing in both lists are only tried once.
    let default_paths = default_key_paths();
    let mut seen = std::collections::HashSet::new();
    let key_paths: Vec<&std::path::Path> = config_identity_files
        .iter()
        .chain(default_paths.iter())
        .filter(|p| seen.insert(p.as_path()))
        .map(std::path::PathBuf::as_path)
        .collect();

    for path in key_paths {
        if path.exists() {
            match try_key_file_auth(session, user, path).await {
                Ok(true) => return Ok(true),
                Ok(false) | Err(_) => continue,
            }
        }
    }

    Ok(false)
}

/// Attempt authentication via an SSH agent.
async fn try_agent_auth(
    session: &mut russh::client::Handle<HostKeyHandler>,
    user: &str,
) -> Result<bool, Error> {
    let mut agent = russh::keys::agent::client::AgentClient::connect_env()
        .await
        .map_err(Error::Agent)?;

    let identities = agent
        .request_identities()
        .await
        .map_err(Error::Agent)?;

    for identity in identities {
        let result = session
            .authenticate_publickey_with(user, identity.public_key().into_owned(), None, &mut agent)
            .await;
        match result {
            Ok(auth_result) if auth_result.success() => return Ok(true),
            _ => continue,
        }
    }
    Ok(false)
}

/// Attempt authentication using a private key file.
///
/// Note: passphrase-protected keys are not supported — `None` is passed
/// as the passphrase, so encrypted keys will fail to load.
async fn try_key_file_auth(
    session: &mut russh::client::Handle<HostKeyHandler>,
    user: &str,
    path: &std::path::Path,
) -> Result<bool, Error> {
    let private_key =
        russh::keys::load_secret_key(path, None).map_err(|e| Error::KeyLoad {
            path: path.to_owned(),
            source: e,
        })?;
    let key = russh::keys::PrivateKeyWithHashAlg::new(Arc::new(private_key), None);
    let result = session
        .authenticate_publickey(user, key)
        .await
        .map_err(Error::Protocol)?;
    Ok(result.success())
}

/// Get default SSH key file paths.
fn default_key_paths() -> Vec<std::path::PathBuf> {
    let Some(home) = home::home_dir() else {
        return Vec::new();
    };
    let ssh_dir = home.join(".ssh");
    vec![
        ssh_dir.join("id_ed25519"),
        ssh_dir.join("id_ecdsa"),
        ssh_dir.join("id_rsa"),
    ]
}

/// Build the service command string to execute on the remote.
///
/// For example: `git-upload-pack '/path/to/repo.git'`
///
/// The path is properly shell-escaped using [`gix_quote::single()`] to prevent
/// injection attacks, and paths starting with `-` are rejected to avoid
/// ambiguity with command-line arguments.
fn build_service_command(service: crate::Service, url: &gix_url::Url) -> Result<String, Error> {
    let path = gix_url::expand_path::for_shell(url.path.clone());
    if path.trim().first() == Some(&b'-') {
        return Err(Error::AmbiguousPath { path });
    }
    let quoted_path = gix_quote::single(path.as_ref());
    let quoted_path_str = quoted_path.to_str().map_err(|_| Error::InvalidUrl {
        url: url.to_bstring(),
    })?;
    Ok(format!("{} {quoted_path_str}", service.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_url(path: &[u8]) -> gix_url::Url {
        gix_url::Url {
            scheme: gix_url::Scheme::Ssh,
            host: Some("example.com".into()),
            port: None,
            path: path.into(),
            ..Default::default()
        }
    }

    mod build_service_command_fn {
        use super::*;

        #[test]
        fn upload_pack_with_normal_path() {
            let url = test_url(b"/repo.git");
            let cmd =
                build_service_command(crate::Service::UploadPack, &url).expect("valid command");
            assert_eq!(cmd, "git-upload-pack '/repo.git'");
        }

        #[test]
        fn receive_pack_with_normal_path() {
            let url = test_url(b"/repo.git");
            let cmd =
                build_service_command(crate::Service::ReceivePack, &url).expect("valid command");
            assert_eq!(cmd, "git-receive-pack '/repo.git'");
        }

        #[test]
        fn rejects_path_starting_with_dash() {
            let url = test_url(b"-malicious");
            let result = build_service_command(crate::Service::UploadPack, &url);
            assert!(
                result.is_err(),
                "paths starting with '-' should be rejected"
            );
        }

        #[test]
        fn path_with_spaces_is_quoted() {
            let url = test_url(b"/path with spaces/repo.git");
            let cmd =
                build_service_command(crate::Service::UploadPack, &url).expect("valid command");
            assert!(
                cmd.contains('\''),
                "path with spaces should be single-quoted: {cmd}"
            );
        }

        #[test]
        fn path_with_single_quotes_is_escaped() {
            let url = test_url(b"/it's/a/repo.git");
            let cmd =
                build_service_command(crate::Service::UploadPack, &url).expect("valid command");
            // gix_quote::single escapes single quotes, so the raw quote should not appear unescaped
            assert!(
                !cmd.contains("'/it's/"),
                "single quotes in path should be escaped: {cmd}"
            );
        }
    }

    mod default_key_paths_fn {
        use super::*;

        #[test]
        fn returns_expected_key_names() {
            let paths = default_key_paths();
            if home::home_dir().is_some() {
                assert_eq!(paths.len(), 3, "should return ed25519, ecdsa, rsa");
                let names: Vec<_> = paths
                    .iter()
                    .filter_map(|p| p.file_name())
                    .filter_map(|n| n.to_str())
                    .collect();
                assert!(names.contains(&"id_ed25519"));
                assert!(names.contains(&"id_ecdsa"));
                assert!(names.contains(&"id_rsa"));
            } else {
                assert!(paths.is_empty(), "no paths without HOME");
            }
        }
    }
}
