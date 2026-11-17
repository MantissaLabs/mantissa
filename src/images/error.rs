use thiserror::Error;

/// Image failures distinguish retryable registry outages from rejected content or access.
#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum ImageError {
    #[error("image authorization failed: {0}")]
    Authorization(String),
    #[error("image registry is temporarily unavailable: {0}")]
    Transport(String),
    #[error("image verification failed: {0}")]
    Verification(String),
    #[error("unsupported image: {0}")]
    Unsupported(String),
    #[error("image resource limit exceeded: {0}")]
    Limit(String),
    #[error("image preparation capacity is unavailable: {0}")]
    Capacity(String),
    #[error("image preparation failed: {0}")]
    Preparation(String),
    #[error("image preparation cancelled")]
    Cancelled,
}

pub type ImageResult<T> = Result<T, ImageError>;

impl ImageError {
    /// Keeps a full disk or exhausted quota recoverable throughout download and preparation.
    pub(super) fn storage(error: std::io::Error, operation: &str) -> Self {
        let message = format!("{operation}: {error}");
        if matches!(error.raw_os_error(), Some(libc::ENOSPC | libc::EDQUOT)) {
            Self::Capacity(message)
        } else {
            Self::Preparation(message)
        }
    }

    /// Retries only failures that can change without changing the image, credentials, or policy.
    pub fn retryable(&self) -> bool {
        matches!(self, Self::Transport(_))
    }
}
