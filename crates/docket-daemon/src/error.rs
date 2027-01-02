use std::io;

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
};
use docket_vault::VaultError;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum DaemonError {
    #[error("invalid bearer token configuration")]
    Token,
    #[error("invalid request or configuration")]
    Invalid,
    #[error("vault conflict")]
    Conflict,
    #[error("invalid vault path")]
    Path,
    #[error("object exceeds size limit")]
    TooLarge,
    #[error("request body read timed out")]
    Timeout,
    #[error("service unavailable")]
    Unavailable,
    #[error("ciphertext verification failed")]
    Verification,
    #[error("storage error")]
    Io(#[from] io::Error),
    #[error("invalid JSON")]
    Json(#[source] serde_json::Error),
    #[error("invalid stored JSON")]
    Storage(#[from] serde_json::Error),
    #[error("invalid vault data")]
    Spec(#[from] docket_spec::SpecError),
    #[error("vault operation failed")]
    Vault(#[from] docket_vault::VaultError),
    #[error("index unavailable")]
    Index(#[from] docket_index::IndexError),
    #[error("secondary backend failed")]
    Secondary(#[from] opendal::Error),
    #[error("worker failed")]
    Worker(#[from] tokio::task::JoinError),
}

impl IntoResponse for DaemonError {
    fn into_response(self) -> Response {
        let status = match &self {
            Self::Invalid
            | Self::Json(_)
            | Self::Spec(_)
            | Self::Vault(VaultError::Spec(_) | VaultError::KeyDomainViolation(_)) => {
                StatusCode::BAD_REQUEST
            }
            Self::Path | Self::Conflict | Self::Vault(VaultError::Conflict(_)) => {
                StatusCode::CONFLICT
            }
            Self::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::Timeout => StatusCode::REQUEST_TIMEOUT,
            Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
            Self::Io(e) if e.kind() == io::ErrorKind::NotFound => StatusCode::NOT_FOUND,
            Self::Vault(VaultError::NotFound(_)) => StatusCode::NOT_FOUND,
            Self::Secondary(_)
            | Self::Verification
            | Self::Vault(VaultError::IntegrityMismatch { .. }) => StatusCode::BAD_GATEWAY,
            Self::Vault(_)
            | Self::Io(_)
            | Self::Storage(_)
            | Self::Index(_)
            | Self::Worker(_)
            | Self::Token => StatusCode::INTERNAL_SERVER_ERROR,
        };
        (status, self.to_string()).into_response()
    }
}
