//! The size limit on the answers the client reads.

use crate::error::ApiError;
use crate::request::{MAX_RESPONSE_BYTES, Response};

/// Refuses an answer longer than [`MAX_RESPONSE_BYTES`], before anything of it is parsed.
pub(crate) fn check_size(response: &Response) -> Result<(), ApiError> {
    let length = response.body().len();
    if length > MAX_RESPONSE_BYTES {
        return Err(ApiError::BadResponse {
            status: response.status(),
            detail: format!("the answer is {length} bytes; at most {MAX_RESPONSE_BYTES} are read"),
        });
    }
    Ok(())
}
