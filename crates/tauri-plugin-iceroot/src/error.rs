//! The refusals of the plugin's commands.

use iceroot_sdk_bindings::BindingError;
use serde::Serialize;
use serde_json::Value;

/// A refusal of a command, as the webview receives it: the stable code of the SDK error, its
/// message and its structured details. The TypeScript guest code turns it into the SDK's own
/// error class of that code, as the WebAssembly module's errors are.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Error {
    code: &'static str,
    message: String,
    details: Value,
}

impl Error {
    /// The stable code, one of the SDK's error codes.
    pub fn code(&self) -> &'static str {
        self.code
    }

    /// The human-readable message.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// The structured details, a JSON object.
    pub fn details(&self) -> &Value {
        &self.details
    }

    /// A call whose arguments do not have the documented shape.
    pub(crate) fn argument(message: impl Into<String>) -> Error {
        BindingError::argument(message).into()
    }

    /// A refusal with its own stable code and a fixed message, which never holds a secret, a
    /// value the page sent or text a node sent.
    pub(crate) fn coded(code: &'static str, message: &'static str) -> Error {
        BindingError::new(code, message).into()
    }

    /// A page that holds as many values of one kind as it may.
    pub(crate) fn too_many(what: &'static str) -> Error {
        BindingError::argument(format!("too many {what} are held: release some first")).into()
    }

    /// A key handle that was released, or never belonged to the calling webview.
    pub(crate) fn key_released() -> Error {
        iceroot_sdk::Error::KeyReleased.into()
    }
}

impl From<BindingError> for Error {
    fn from(error: BindingError) -> Error {
        Error {
            code: error.code(),
            message: error.message().to_owned(),
            details: error.details().clone(),
        }
    }
}

impl From<iceroot_sdk::Error> for Error {
    fn from(error: iceroot_sdk::Error) -> Error {
        BindingError::from(error).into()
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for Error {}

/// The result of every command.
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn errors_keep_the_core_code_and_details() {
        let error = Error::from(iceroot_sdk::Error::PhraseTooShort {
            words: 12,
            minimum: 18,
        });
        assert_eq!(error.code(), "PhraseTooShort");
        assert_eq!(error.details(), &json!({ "words": 12, "minimum": 18 }));
        let text = serde_json::to_value(&error).unwrap();
        assert_eq!(text["code"], "PhraseTooShort");
        assert_eq!(text["details"]["minimum"], 18);
        assert_eq!(Error::key_released().code(), "KeyReleased");
        assert_eq!(Error::argument("x").code(), "InvalidArgument");
    }
}
