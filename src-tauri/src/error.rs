use och_core::OchError;
use serde::{Deserialize, Serialize};
use specta::Type;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum IpcErrorKind {
    Config,
    Cert,
    Tls,
    Proxy,
    Storage,
    Protocol,
    InvalidInput,
    Cancelled,
    Io,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct IpcError {
    pub kind: IpcErrorKind,
    pub message: String,
}

impl IpcError {
    pub fn invalid_input(message: impl Into<String>) -> Self {
        Self {
            kind: IpcErrorKind::InvalidInput,
            message: message.into(),
        }
    }

    pub fn cancelled(message: impl Into<String>) -> Self {
        Self {
            kind: IpcErrorKind::Cancelled,
            message: message.into(),
        }
    }

    pub fn io(message: impl Into<String>) -> Self {
        Self {
            kind: IpcErrorKind::Io,
            message: message.into(),
        }
    }
}

impl From<OchError> for IpcError {
    fn from(err: OchError) -> Self {
        let kind = match &err {
            OchError::Io(_) => IpcErrorKind::Io,
            OchError::Cert(_) => IpcErrorKind::Cert,
            OchError::Tls(_) => IpcErrorKind::Tls,
            OchError::Storage(_) => IpcErrorKind::Storage,
            OchError::Proxy(_) => IpcErrorKind::Proxy,
            OchError::Protocol(_) => IpcErrorKind::Protocol,
            OchError::Config(_) => IpcErrorKind::Config,
            OchError::InvalidInput(_) => IpcErrorKind::InvalidInput,
        };
        Self {
            kind,
            message: err.to_string(),
        }
    }
}
