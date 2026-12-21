//! Cache adapter that namespaces every key with a deployment prefix.

use std::sync::Arc;

use qid_core::{QidResult, SharedCache};

pub(crate) struct PrefixedSharedCache {
    prefix: String,
    inner: Arc<dyn SharedCache>,
}

impl PrefixedSharedCache {
    pub(crate) fn new(prefix: &str, inner: Arc<dyn SharedCache>) -> Self {
        Self {
            prefix: prefix.trim_matches(':').to_string(),
            inner,
        }
    }

    fn key(&self, key: &str) -> String {
        if self.prefix.is_empty() {
            key.to_string()
        } else {
            format!("{}:{key}", self.prefix)
        }
    }
}

impl SharedCache for PrefixedSharedCache {
    fn get(&self, key: &str) -> Option<Vec<u8>> {
        self.inner.get(&self.key(key))
    }

    fn set(&self, key: &str, value: Vec<u8>, ttl_seconds: u64) -> QidResult<()> {
        self.inner.set(&self.key(key), value, ttl_seconds)
    }

    fn set_if_absent(&self, key: &str, value: Vec<u8>, ttl_seconds: u64) -> QidResult<bool> {
        self.inner.set_if_absent(&self.key(key), value, ttl_seconds)
    }

    fn delete(&self, key: &str) {
        self.inner.delete(&self.key(key));
    }

    fn take(&self, key: &str) -> Option<Vec<u8>> {
        self.inner.take(&self.key(key))
    }

    fn take_and_replace_if_matches(
        &self,
        take_key: &str,
        match_key: &str,
        expected_match_value: &[u8],
        replacement_value: Vec<u8>,
        replacement_ttl_seconds: u64,
    ) -> QidResult<bool> {
        self.inner.take_and_replace_if_matches(
            &self.key(take_key),
            &self.key(match_key),
            expected_match_value,
            replacement_value,
            replacement_ttl_seconds,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn reserve_counter_pair(
        &self,
        first_key: &str,
        first_max: u32,
        second_key: &str,
        second_max: u32,
        window_seconds: u64,
        first_candidate: qid_core::Ulid,
        second_candidate: qid_core::Ulid,
    ) -> QidResult<Option<qid_core::CounterPairWindows>> {
        self.inner.reserve_counter_pair(
            &self.key(first_key),
            first_max,
            &self.key(second_key),
            second_max,
            window_seconds,
            first_candidate,
            second_candidate,
        )
    }

    fn release_counter_pair(
        &self,
        first_key: &str,
        first_generation: qid_core::Ulid,
        second_key: &str,
        second_generation: qid_core::Ulid,
        window_seconds: u64,
    ) -> QidResult<()> {
        self.inner.release_counter_pair(
            &self.key(first_key),
            first_generation,
            &self.key(second_key),
            second_generation,
            window_seconds,
        )
    }
}
