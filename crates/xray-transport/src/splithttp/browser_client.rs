//! Browser dialer implementation of XHTTP's dialer client
//! (`splithttp/browser_client.go`).

use crate::browser_dialer;
use http::{HeaderMap, Method};
use xray_common::{BoxedStream, Result, XrayError};

/// Sends XHTTP GET streams and packet POSTs through the browser bridge.
pub(super) struct BrowserDialerClient;

impl BrowserDialerClient {
    pub(super) fn IsClosed(&self) -> bool {
        false
    }

    /// Open a streamed GET response. The browser bridge cannot supply a
    /// bidirectional request body.
    pub(super) async fn OpenStream(
        url: &str,
        headers: &HeaderMap,
        has_body: bool,
    ) -> Result<BoxedStream> {
        if has_body {
            return Err(XrayError::Unsupported(
                "bidirectional streaming for browser dialer not implemented yet".into(),
            ));
        }
        let cookies = browser_dialer::cookies_from_request_headers(headers);
        let conn = browser_dialer::DialGet(url, headers, &cookies).await?;
        Ok(Box::new(conn))
    }

    /// Send one sequenced packet POST through the browser.
    pub(super) async fn PostPacket(
        method: &Method,
        url: &str,
        headers: &HeaderMap,
        payload: &[u8],
    ) -> Result<()> {
        let cookies = browser_dialer::cookies_from_request_headers(headers);
        browser_dialer::DialPacket(method.as_str(), url, headers, &cookies, payload).await
    }
}
