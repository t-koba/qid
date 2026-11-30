use super::{OutboundScimHttpRequest, OutboundScimHttpResponse, remote::invalid};
use async_trait::async_trait;
use qid_core::error::QidResult;
use serde_json::Value;

#[async_trait]
pub trait OutboundScimTransport {
    async fn send(&self, request: OutboundScimHttpRequest) -> QidResult<OutboundScimHttpResponse>;
}
pub struct ReqwestOutboundScimTransport {
    client: reqwest::Client,
    max_response_bytes: usize,
}
impl ReqwestOutboundScimTransport {
    /// Default response budget is 1 MiB; redirects never forward credentials.
    pub fn new() -> QidResult<Self> {
        Self::with_response_limit(1_048_576)
    }
    pub fn with_response_limit(max_response_bytes: usize) -> QidResult<Self> {
        if max_response_bytes == 0 {
            return Err(invalid("response limit must be positive"));
        }
        Ok(Self {
            client: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(std::time::Duration::from_secs(30))
                .build()
                .map_err(|_| invalid("HTTP client initialization failed"))?,
            max_response_bytes,
        })
    }
}
#[async_trait]
impl OutboundScimTransport for ReqwestOutboundScimTransport {
    async fn send(&self, request: OutboundScimHttpRequest) -> QidResult<OutboundScimHttpResponse> {
        let method = request
            .method
            .parse::<reqwest::Method>()
            .map_err(|_| invalid("invalid HTTP method"))?;
        let mut req = self.client.request(method, &request.url);
        for (name, value) in &request.headers {
            req = req.header(name, value);
        }
        if let Some(body) = request.body {
            req = req.json(&body);
        }
        let mut response = req
            .send()
            .await
            .map_err(|_| invalid("HTTP request failed"))?;
        let status = response.status().as_u16();
        // Do not parse, retain or expose remote error bodies.
        if !(200..300).contains(&status) {
            return Ok(OutboundScimHttpResponse { status, body: None });
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| invalid("response read failed"))?
        {
            if chunk.len() > self.max_response_bytes.saturating_sub(bytes.len()) {
                return Err(invalid("response exceeds byte limit"));
            }
            bytes.extend_from_slice(&chunk);
        }
        let body = if bytes.is_empty() {
            None
        } else {
            Some(parse_response_body(&bytes)?)
        };
        Ok(OutboundScimHttpResponse { status, body })
    }
}

/// Parse a remote response once, rejecting duplicate object members at any
/// depth. Plain `serde_json` would keep one of the competing values, which
/// could make reconciliation decisions disagree with the remote server.
fn parse_response_body(bytes: &[u8]) -> QidResult<Value> {
    qid_core::web::parse_strict_json_value(bytes).map_err(|_| invalid("invalid response JSON"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_response_body_rejects_duplicate_members() {
        let error = parse_response_body(br#"{"id":"one","id":"two"}"#)
            .expect_err("duplicate member must be rejected");
        assert!(error.message().contains("invalid response JSON"));
        assert!(parse_response_body(br#"{"id":"one","meta":{"version":"v1"}}"#).is_ok());
    }
}
