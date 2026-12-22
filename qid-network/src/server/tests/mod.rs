use super::*;
use std::sync::Mutex;

struct CapturingSink {
    records: Arc<std::sync::Mutex<Vec<String>>>,
}

impl CapturingSink {
    fn new() -> Self {
        Self {
            records: Arc::default(),
        }
    }
}

impl AccountingLineSink for CapturingSink {
    fn record(
        &self,
        line: String,
    ) -> std::pin::Pin<Box<dyn Future<Output = qid_core::QidResult<()>> + Send + '_>> {
        self.records
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(line);
        Box::pin(std::future::ready(Ok(())))
    }
}

struct FailingSink;

impl AccountingLineSink for FailingSink {
    fn record(
        &self,
        _: String,
    ) -> std::pin::Pin<Box<dyn Future<Output = qid_core::QidResult<()>> + Send + '_>> {
        Box::pin(std::future::ready(Err(qid_core::QidError::Internal {
            message: "test sink failure".into(),
        })))
    }
}

struct VecWriter {
    shared: std::sync::Arc<Mutex<Vec<u8>>>,
}

impl std::io::Write for VecWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self.shared.lock() {
            Ok(mut shared) => shared.extend_from_slice(buf),
            Err(_) => return Err(std::io::Error::other("test writer lock poisoned")),
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct FailingWriter;

impl std::io::Write for FailingWriter {
    fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("test write failure"))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Err(std::io::Error::other("test flush failure"))
    }
}

mod access;
mod accounting;
mod udp;
