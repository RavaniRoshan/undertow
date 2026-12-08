use std::io;

use undertow_collector::CollectError;
use undertow_store::StoreError;

#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("{0}")]
    Usage(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Unsupported(String),
    #[error("{0}")]
    Storage(String),
    #[error("{0}")]
    Incomplete(String),
    #[error("{0}")]
    Tool(String),
}

impl AppError {
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Usage(_) => 2,
            Self::NotFound(_) | Self::Unsupported(_) => 3,
            Self::Storage(_) => 4,
            Self::Incomplete(_) => 5,
            Self::Tool(_) => 125,
        }
    }
}

impl From<StoreError> for AppError {
    fn from(err: StoreError) -> Self {
        match err {
            StoreError::NotFound(id) => Self::NotFound(format!("run not found: {id}")),
            StoreError::IncompatibleSchema(version) => Self::Unsupported(format!(
                "storage schema {version} is newer than this build; upgrade undertow"
            )),
            StoreError::ActiveRun(id) => Self::Usage(format!("run is still active: {id}")),
            other => Self::Storage(other.to_string()),
        }
    }
}

impl From<CollectError> for AppError {
    fn from(err: CollectError) -> Self {
        Self::Tool(err.to_string())
    }
}

impl From<io::Error> for AppError {
    fn from(err: io::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

impl From<serde_json::Error> for AppError {
    fn from(err: serde_json::Error) -> Self {
        Self::Storage(format!("JSON error: {err}"))
    }
}
