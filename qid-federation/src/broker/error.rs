use qid_core::error::QidError;

use crate::coded_error;

pub(super) fn broker_error(code: &str, message: &str) -> QidError {
    coded_error(code, message)
}
