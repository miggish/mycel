//! Error answers: `{"code": "…", "message": "…"}`.

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use tracing::error;

use super::{ErrorBody, ErrorCode};
use crate::store::StoreError;

/// An error response.
#[derive(Debug)]
pub struct ApiError {
    code: ErrorCode,
    message: String,
}

impl ApiError {
    pub(super) fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub(super) fn bad_request(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::BadRequest, message)
    }

    pub(super) fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Unauthorized, message)
    }

    pub(super) fn forbidden(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Forbidden, message)
    }

    pub(super) fn not_found(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::NotFound, message)
    }

    pub(super) fn too_large(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::TooLarge, message)
    }

    /// Logs `detail` and answers without it.
    pub(super) fn internal(detail: impl std::fmt::Display) -> Self {
        error!("API: {detail}");
        Self::new(ErrorCode::Internal, "internal error (see the server log)")
    }
}

impl From<StoreError> for ApiError {
    fn from(err: StoreError) -> Self {
        match err {
            StoreError::Invalid(message) => Self::bad_request(message),
            StoreError::NotFound(message) => Self::not_found(message),
            StoreError::Conflict(message) => Self::new(ErrorCode::Conflict, message),
            StoreError::OwnerFrozen(message) => Self::new(ErrorCode::OwnerFrozen, message),
            StoreError::OwnerPaused(message) => Self::new(ErrorCode::OwnerPaused, message),
            StoreError::LimitReached(message) => Self::new(ErrorCode::LimitReached, message),
            StoreError::CursorExpired(message) => Self::new(ErrorCode::CursorExpired, message),
            StoreError::TooLarge(message) => Self::too_large(message),
            StoreError::Unavailable(message) => Self::new(ErrorCode::Unavailable, message),
            other => Self::internal(other),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.code.status()).expect("a valid status");
        let body = ErrorBody {
            code: self.code.as_str().into(),
            message: self.message,
        };
        (status, Json(body)).into_response()
    }
}

pub(super) type ApiResult<T> = Result<T, ApiError>;
