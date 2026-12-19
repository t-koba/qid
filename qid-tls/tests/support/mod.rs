//! Helpers shared by the TLS interop tests.

use std::io::{self, Read, Write};

/// In-memory, directional byte pipe: writes append, reads consume from a cursor.
#[derive(Debug, Default)]
pub struct BytePipe {
    bytes: Vec<u8>,
    read_at: usize,
}

impl Read for BytePipe {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let count = output.len().min(self.bytes.len() - self.read_at);
        output[..count].copy_from_slice(&self.bytes[self.read_at..self.read_at + count]);
        self.read_at += count;
        Ok(count)
    }
}

impl Write for BytePipe {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        self.bytes.extend_from_slice(input);
        Ok(input.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
