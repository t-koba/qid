//! Minimal in-memory TLS 1.3 record-layer driver for the TLS-POK client.
//!
//! [`super::client::ClientHandshake`] consumes one framed handshake message at
//! a time; this module supplies the record framing and traffic protection
//! around it. The ServerHello arrives in a plaintext handshake record; the
//! rest of the server flight arrives in application-data records protected
//! under the server handshake traffic secret. The client's final flight is
//! emitted as one protected record per handshake message.
//!
//! There is no socket, I/O trait, buffering across records or async here: the
//! caller passes exactly one complete record at a time. The caller also keeps
//! the client BSK signing key and supplies only its DER signature.

use super::client::{self, ApplicationSecrets, ClientHandshake, ClientHandshakeParams};
use super::transcript;
use super::{ReadEpoch, RecordError, WriteEpoch};
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

const HEADER_LEN: usize = 5;
// RFC 8446 §5.1: a plaintext fragment must fit in one record; fragmentation
// across records is outside this minimal driver.
const MAX_PLAINTEXT_FRAGMENT: usize = 1 << 14;
const LEGACY_VERSION: [u8; 2] = [0x03, 0x03];
const HANDSHAKE: u8 = 0x16;
const APPLICATION_DATA: u8 = 0x17;
// RFC 8446 Appendix D.4: a TLS 1.3 peer may send a dummy ChangeCipherSpec
// for middlebox compatibility. It carries only 0x01 and is not part of the
// handshake transcript, so the receiver must ignore it.
const CHANGE_CIPHER_SPEC: u8 = 0x14;
const SERVER_HELLO: u8 = 0x02;
const ENCRYPTED_EXTENSIONS: u8 = 0x08;
const CERTIFICATE: u8 = 0x0b;
const CERTIFICATE_REQUEST: u8 = 0x0d;
const CERTIFICATE_VERIFY: u8 = 0x0f;
const FINISHED: u8 = 0x14;
const TRAFFIC_SECRET_LEN: usize = 32;

/// Progress of the record-layer handshake.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecordStage {
    AwaitServerHello,
    AwaitServerFlight,
    AwaitClientSignature,
    AwaitClientFlight,
    Complete,
    /// A framing or authentication failure is terminal for this driver.
    Failed,
}

/// An invalid record, handshake message or call order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Error {
    /// The record or method is not valid for the current stage.
    State,
    /// The outer record type or the inner content type is not the required one.
    WrongRecordType,
    /// A handshake message was not the next expected server message.
    UnexpectedHandshakeMessage,
    /// A ClientHello cannot fit in a TLS record length field.
    RecordTooLarge,
    Handshake(client::Error),
    Record(RecordError),
    Framing(transcript::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::State => "TLS 1.3 record operation is invalid in this state",
            Self::WrongRecordType => "unexpected TLS 1.3 record or inner content type",
            Self::UnexpectedHandshakeMessage => "unexpected TLS 1.3 handshake message",
            Self::RecordTooLarge => "TLS 1.3 record exceeds the length field",
            Self::Handshake(_) => "TLS-POK handshake message was rejected",
            Self::Record(_) => "TLS 1.3 record protection failed",
            Self::Framing(_) => "invalid TLS 1.3 handshake framing",
        })
    }
}

impl std::error::Error for Error {}

impl From<client::Error> for Error {
    fn from(error: client::Error) -> Self {
        Self::Handshake(error)
    }
}

impl From<RecordError> for Error {
    fn from(error: RecordError) -> Self {
        Self::Record(error)
    }
}

impl From<transcript::Error> for Error {
    fn from(error: transcript::Error) -> Self {
        Self::Framing(error)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ServerMessage {
    EncryptedExtensions,
    CertificateRequest,
    Certificate,
    CertificateVerify,
    Finished,
}

/// Application-direction epochs derived only after the handshake completes.
/// Both start at record sequence zero and are independent of the handshake
/// epochs, which are discarded on completion.
pub struct ApplicationEpochs {
    pub client_write: WriteEpoch,
    pub server_read: ReadEpoch,
}

impl fmt::Debug for ApplicationEpochs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApplicationEpochs { client_write: [redacted], server_read: [redacted] }")
    }
}

/// One TLS-POK client handshake driven by complete TLS 1.3 records.
///
/// A failure is terminal: the driver enters [`RecordStage::Failed`], drops its
/// epochs and rejects every later call. Secrets are never included in `Debug`.
pub struct TlsPokClient {
    handshake: ClientHandshake,
    stage: RecordStage,
    next_server_message: ServerMessage,
    server_handshake_read: Option<ReadEpoch>,
    client_handshake_write: Option<WriteEpoch>,
    client_certificate: Option<Vec<u8>>,
    application_epochs_issued: bool,
}

impl fmt::Debug for TlsPokClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsPokClient")
            .field("stage", &self.stage)
            .finish_non_exhaustive()
    }
}

impl TlsPokClient {
    /// Wrap a fresh offline TLS-POK handshake for a peer pinned to `peer_bsk_spki`.
    pub fn new(params: ClientHandshakeParams<'_>, peer_bsk_spki: &[u8]) -> Result<Self, Error> {
        Ok(Self {
            handshake: ClientHandshake::new(params, peer_bsk_spki)?,
            stage: RecordStage::AwaitServerHello,
            next_server_message: ServerMessage::EncryptedExtensions,
            server_handshake_read: None,
            client_handshake_write: None,
            client_certificate: None,
            application_epochs_issued: false,
        })
    }

    /// Current record-layer stage.
    pub fn stage(&self) -> RecordStage {
        self.stage
    }

    /// The complete plaintext ClientHello record to send first.
    pub fn client_hello_record(&self) -> Result<Vec<u8>, Error> {
        let hello = self.handshake.client_hello();
        if hello.len() > MAX_PLAINTEXT_FRAGMENT {
            return Err(Error::RecordTooLarge);
        }
        let length = u16::try_from(hello.len()).map_err(|_| Error::RecordTooLarge)?;
        let [high, low] = length.to_be_bytes();
        let mut record = Vec::with_capacity(HEADER_LEN + hello.len());
        record.extend_from_slice(&[HANDSHAKE, LEGACY_VERSION[0], LEGACY_VERSION[1], high, low]);
        record.extend_from_slice(hello);
        Ok(record)
    }

    /// A middlebox-compatibility ChangeCipherSpec has a TLS record header and a
    /// single-byte 0x01 payload. Anything else is not ignored.
    fn is_change_cipher_spec(record: &[u8]) -> bool {
        record
            == [
                CHANGE_CIPHER_SPEC,
                LEGACY_VERSION[0],
                LEGACY_VERSION[1],
                0x00,
                0x01,
                0x01,
            ]
    }

    /// Consume exactly one complete record from the server.
    ///
    /// The whole buffer is zeroized on every error, including framing errors
    /// that the epoch itself does not classify as an authentication failure.
    pub fn receive_record(&mut self, record: &mut [u8]) -> Result<(), Error> {
        if matches!(
            self.stage,
            RecordStage::AwaitServerHello | RecordStage::AwaitServerFlight
        ) && Self::is_change_cipher_spec(record)
        {
            return Ok(());
        }
        match self.stage {
            RecordStage::AwaitServerHello => self.receive_server_hello_record(record),
            RecordStage::AwaitServerFlight => self.receive_server_flight_record(record),
            _ => {
                record.zeroize();
                Err(Error::State)
            }
        }
    }

    fn receive_server_hello_record(&mut self, record: &mut [u8]) -> Result<(), Error> {
        let epochs = (|| -> Result<(ReadEpoch, WriteEpoch), Error> {
            if record.len() < HEADER_LEN
                || record[..3] != [HANDSHAKE, LEGACY_VERSION[0], LEGACY_VERSION[1]]
            {
                return Err(Error::WrongRecordType);
            }
            let length = usize::from(u16::from_be_bytes([record[3], record[4]]));
            let available = record.len() - HEADER_LEN;
            if length > available {
                return Err(Error::Framing(transcript::Error::TruncatedBody));
            }
            if length < available {
                return Err(Error::Framing(transcript::Error::TrailingBytes));
            }
            let (message, remaining) = transcript::split_message(&record[HEADER_LEN..])?;
            if !remaining.is_empty() {
                return Err(Error::Framing(transcript::Error::TrailingBytes));
            }
            if message.msg_type != SERVER_HELLO {
                return Err(Error::UnexpectedHandshakeMessage);
            }
            self.handshake.receive_server_hello(message.encoded)?;
            let secrets = self.handshake.handshake_secrets().ok_or(Error::State)?;
            let client_traffic: Zeroizing<[u8; TRAFFIC_SECRET_LEN]> =
                Zeroizing::new(*secrets.client_traffic);
            let server_traffic: Zeroizing<[u8; TRAFFIC_SECRET_LEN]> =
                Zeroizing::new(*secrets.server_traffic);
            Ok((
                ReadEpoch::aes_128_gcm_sha256(&server_traffic)?,
                WriteEpoch::aes_128_gcm_sha256(&client_traffic)?,
            ))
        })();
        match epochs {
            Ok((server_read, client_write)) => {
                self.server_handshake_read = Some(server_read);
                self.client_handshake_write = Some(client_write);
                self.stage = RecordStage::AwaitServerFlight;
                Ok(())
            }
            Err(error) => Err(self.fail(record, error)),
        }
    }

    fn receive_server_flight_record(&mut self, record: &mut [u8]) -> Result<(), Error> {
        if record.len() < HEADER_LEN || record[0] != APPLICATION_DATA {
            return Err(self.fail(record, Error::WrongRecordType));
        }
        let Some(reader) = self.server_handshake_read.as_mut() else {
            return Err(self.fail(record, Error::State));
        };
        let opened = reader.open(record);
        let (content_type, content) = match opened {
            Ok(inner) => (inner.content_type, inner.content.to_vec()),
            Err(error) => return Err(self.fail(record, error.into())),
        };
        if content_type != HANDSHAKE {
            return Err(self.fail(record, Error::WrongRecordType));
        }
        let mut messages = Vec::new();
        let mut remaining = content.as_slice();
        while !remaining.is_empty() {
            match transcript::split_message(remaining) {
                Ok((message, rest)) => {
                    messages.push((message.msg_type, message.encoded.to_vec()));
                    remaining = rest;
                }
                Err(error) => return Err(self.fail(record, error.into())),
            }
        }
        for (kind, encoded) in messages {
            if let Err(error) = self.dispatch(kind, &encoded) {
                return Err(self.fail(record, error));
            }
        }
        Ok(())
    }

    fn dispatch(&mut self, kind: u8, encoded: &[u8]) -> Result<(), Error> {
        let expected = match self.next_server_message {
            ServerMessage::EncryptedExtensions => ENCRYPTED_EXTENSIONS,
            ServerMessage::CertificateRequest => CERTIFICATE_REQUEST,
            ServerMessage::Certificate => CERTIFICATE,
            ServerMessage::CertificateVerify => CERTIFICATE_VERIFY,
            ServerMessage::Finished => FINISHED,
        };
        if kind != expected {
            return Err(Error::UnexpectedHandshakeMessage);
        }
        match self.next_server_message {
            ServerMessage::EncryptedExtensions => {
                self.handshake.receive_encrypted_extensions(encoded)?;
                self.next_server_message = ServerMessage::CertificateRequest;
            }
            ServerMessage::CertificateRequest => {
                self.handshake.receive_certificate_request(encoded)?;
                self.next_server_message = ServerMessage::Certificate;
            }
            ServerMessage::Certificate => {
                self.handshake.receive_certificate(encoded)?;
                self.next_server_message = ServerMessage::CertificateVerify;
            }
            ServerMessage::CertificateVerify => {
                self.handshake.receive_certificate_verify(encoded)?;
                self.next_server_message = ServerMessage::Finished;
            }
            ServerMessage::Finished => {
                self.handshake.receive_finished(encoded)?;
                self.stage = RecordStage::AwaitClientSignature;
            }
        }
        Ok(())
    }

    /// Frame the client Certificate and return what the client BSK key signs.
    ///
    /// Called once, after the server Finished. The framed certificate is held
    /// until [`Self::complete_client_flight`] protects it.
    pub fn pending_client_signature_content(&mut self) -> Result<Vec<u8>, Error> {
        if self.stage != RecordStage::AwaitClientSignature {
            return Err(Error::State);
        }
        let certificate = match self.handshake.client_certificate() {
            Ok(certificate) => certificate,
            Err(error) => {
                self.discard();
                return Err(error.into());
            }
        };
        self.client_certificate = Some(certificate);
        match self.handshake.client_certificate_verify_content() {
            Ok(content) => {
                self.stage = RecordStage::AwaitClientFlight;
                Ok(content)
            }
            Err(error) => {
                self.discard();
                Err(error.into())
            }
        }
    }

    /// Protect the client Certificate, CertificateVerify and Finished, each in
    /// its own record, and return them in wire order.
    pub fn complete_client_flight(&mut self, der_signature: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
        if self.stage != RecordStage::AwaitClientFlight {
            return Err(Error::State);
        }
        let Some(certificate) = self.client_certificate.take() else {
            self.discard();
            return Err(Error::State);
        };
        let verify = match self.handshake.client_certificate_verify(der_signature) {
            Ok(verify) => verify,
            Err(error) => {
                self.discard();
                return Err(error.into());
            }
        };
        let finished = match self.handshake.client_finished() {
            Ok(finished) => finished,
            Err(error) => {
                self.discard();
                return Err(error.into());
            }
        };
        let Some(mut writer) = self.client_handshake_write.take() else {
            self.discard();
            return Err(Error::State);
        };
        let mut records = Vec::with_capacity(3);
        for message in [&certificate, &verify, &finished] {
            let mut record = Vec::new();
            if let Err(error) = writer.protect(HANDSHAKE, message, &mut record) {
                Self::zeroize_outputs(&mut records);
                record.zeroize();
                self.discard();
                return Err(error.into());
            }
            records.push(record);
        }
        if self.handshake.application_secrets().is_none() {
            Self::zeroize_outputs(&mut records);
            self.discard();
            return Err(Error::State);
        }
        self.server_handshake_read.take();
        self.stage = RecordStage::Complete;
        Ok(records)
    }

    /// Application secrets, available only once the handshake completed.
    pub fn application_secrets(&self) -> Option<&ApplicationSecrets> {
        if self.stage == RecordStage::Complete {
            self.handshake.application_secrets()
        } else {
            None
        }
    }

    /// Application epochs at sequence zero, issued only once after completion.
    /// A second call fails so the same nonces are never handed out twice.
    pub fn application_epochs(&mut self) -> Result<ApplicationEpochs, Error> {
        if self.stage != RecordStage::Complete || self.application_epochs_issued {
            return Err(Error::State);
        }
        let secrets = self.handshake.application_secrets().ok_or(Error::State)?;
        let epochs = ApplicationEpochs {
            client_write: WriteEpoch::aes_128_gcm_sha256(&secrets.client)?,
            server_read: ReadEpoch::aes_128_gcm_sha256(&secrets.server)?,
        };
        self.application_epochs_issued = true;
        Ok(epochs)
    }

    fn fail(&mut self, record: &mut [u8], error: Error) -> Error {
        record.zeroize();
        self.discard();
        error
    }

    fn discard(&mut self) {
        self.stage = RecordStage::Failed;
        self.server_handshake_read.take();
        self.client_handshake_write.take();
        self.client_certificate.take();
    }

    fn zeroize_outputs(outputs: &mut [Vec<u8>]) {
        for output in outputs {
            output.zeroize();
        }
    }
}

#[cfg(test)]
#[path = "record_client/tests.rs"]
mod tests;
