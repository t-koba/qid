use qid_network::parse_radius_packet;
use std::sync::Arc;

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

impl qid_network::server::AccountingLineSink for CapturingSink {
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

impl qid_network::server::AccountingLineSink for FailingSink {
    fn record(
        &self,
        _: String,
    ) -> std::pin::Pin<Box<dyn Future<Output = qid_core::QidResult<()>> + Send + '_>> {
        Box::pin(std::future::ready(Err(qid_core::QidError::Internal {
            message: "test sink failure".into(),
        })))
    }
}

fn accepting_sink() -> std::sync::Arc<dyn qid_network::server::AccountingLineSink> {
    std::sync::Arc::new(CapturingSink::new())
}

// Fixed synthetic wire packets calculated with Python hashlib.md5 and hmac.digest
// from RFC 2865 §3/§4.1, RFC 2866 §4.1-4.2, RFC 3579 §3.1-3.2, and RFC 5176 §§2.3/3.4/3.5.
const SECRET: &[u8] = b"testing123";

const ACCESS: &str = "0117001b0f7a1c632d985be4a063db5979c2841f0107616c696365";

const ACCESS_MA: &str = concat!(
    "0117002d0f7a1c632d985be4a063db5979c2841f0107616c696365",
    "5012920eb12935a39cc2057e4e613ff0e631",
);

const ACCESS_ACCEPT: &str = "02170030a3caa33b41f49db1e22641d372c3c6c0501235b509687f5e9f6e4bc435f01392e24f1b0600000e1012046f6b";

const EAP_ACCEPT: &str = "02170032e1ed771f5ef08e8621bd19820078e45d50128f7663ff9aa7bf153131b67011dddc8d1b0600000e104f0603090004";

const EAP_REJECT: &str =
    "0317002caeeaaa6a50e12c76cc1c47fe378c591650122c820a0281fd48f00f42bab39b7f1c454f0604090004";

const ACCOUNTING: &str = "04280020494504f973b4bccb32641b7f94e4fdb62806000000012c0673657373";

fn wire(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16))
        .collect::<Result<_, _>>()
        .unwrap_or_else(|err| panic!("invalid hex fixture: {err}"))
}

fn attributes(packet: &[u8]) -> Vec<(u8, Vec<u8>)> {
    parse_radius_packet(packet)
        .unwrap_or_else(|err| panic!("invalid response fixture: {err}"))
        .attributes
        .iter()
        .map(|attr| (attr.kind, attr.value.to_vec()))
        .collect()
}

#[path = "radius_authenticators/access.rs"]
mod access;
#[path = "radius_authenticators/accounting.rs"]
mod accounting;
#[path = "radius_authenticators/coa.rs"]
mod coa;
#[path = "radius_authenticators/response.rs"]
mod response;
#[path = "radius_authenticators/udp.rs"]
mod udp;
