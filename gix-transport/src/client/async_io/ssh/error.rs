/// Errors that can occur when using the native SSH transport.
#[derive(Debug, thiserror::Error)]
#[allow(missing_docs)]
pub enum Error {
    #[error("SSH connection to '{host}' failed")]
    Connect { host: String, source: russh::Error },
    #[error("SSH authentication failed for user '{user}' on '{host}'")]
    Auth { user: String, host: String },
    #[error("Failed to open SSH channel")]
    ChannelOpen(#[source] russh::Error),
    #[error("Failed to execute command '{command}' on remote")]
    ChannelExec { command: String, source: russh::Error },
    #[error("Host key verification failed for '{host}'")]
    HostKeyVerification { host: String },
    #[error("Failed to parse SSH configuration")]
    Config(#[source] russh_config::Error),
    #[error("SSH protocol error")]
    Protocol(#[source] russh::Error),
    #[error("The URL '{url}' is not valid for SSH connections")]
    InvalidUrl { url: bstr::BString },
    #[error("No host specified in URL")]
    MissingHost,
    #[error("The repository path '{path}' could be mistaken for a command-line argument")]
    AmbiguousPath { path: bstr::BString },
    #[error("Failed to read known hosts file at '{path}'")]
    KnownHosts {
        path: std::path::PathBuf,
        source: std::io::Error,
    },
    #[error("IO error during SSH communication")]
    Io(#[from] std::io::Error),
}

impl crate::IsSpuriousError for Error {
    fn is_spurious(&self) -> bool {
        match self {
            Error::Io(err) => err.is_spurious(),
            Error::Connect { .. } | Error::Protocol(_) => true,
            _ => false,
        }
    }
}
