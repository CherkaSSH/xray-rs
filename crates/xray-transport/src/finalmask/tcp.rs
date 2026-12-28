//! TCP finalmask chain composition.
//!
//! Upstream `internet.NewFinalMask` reverses the configured TCP mask list and
//! wraps the connection in that order, so the last configured mask sits closest
//! to the socket and the first configured mask is outermost at the application.

#![allow(non_snake_case)]

use super::proxy_protocol;
#[cfg(feature = "extra-transports")]
use super::{filter, fragment, header_custom, sudoku, xmc};
use serde_json::Value;
use xray_common::{BoxedStream, Result, XrayError};
use xray_config::Mask;

fn empty_value() -> Value {
    Value::Object(Default::default())
}

fn settings(mask: &Mask) -> &Value {
    if mask.Settings.is_null() {
        static EMPTY: std::sync::LazyLock<Value> = std::sync::LazyLock::new(empty_value);
        &EMPTY
    } else {
        &mask.Settings
    }
}

fn validate_mask(mask: &Mask) -> Result<()> {
    match mask.Type.to_ascii_lowercase().as_str() {
        "proxy-protocol" => proxy_protocol::Validate(&mask.Settings),
        #[cfg(feature = "extra-transports")]
        "filter" => filter::Validate(&mask.Settings),
        #[cfg(feature = "extra-transports")]
        "header-custom" => header_custom::Validate(&mask.Settings),
        #[cfg(feature = "extra-transports")]
        "fragment" => fragment::Validate(&mask.Settings),
        #[cfg(feature = "extra-transports")]
        "sudoku" => sudoku::Validate(&mask.Settings),
        #[cfg(feature = "extra-transports")]
        "xmc" => xmc::Validate(&mask.Settings),
        _ => Err(XrayError::Config(format!(
            "unknown finalmask tcp type: {}",
            mask.Type
        ))),
    }
}

fn wrap_client(stream: BoxedStream, mask: &Mask) -> Result<BoxedStream> {
    let settings = settings(mask);
    match mask.Type.to_ascii_lowercase().as_str() {
        "proxy-protocol" => proxy_protocol::WrapClient(stream, settings),
        #[cfg(feature = "extra-transports")]
        "filter" => filter::WrapClient(stream, settings),
        #[cfg(feature = "extra-transports")]
        "header-custom" => header_custom::WrapClient(stream, settings),
        #[cfg(feature = "extra-transports")]
        "fragment" => fragment::WrapClient(stream, settings),
        #[cfg(feature = "extra-transports")]
        "sudoku" => sudoku::WrapClient(stream, settings),
        #[cfg(feature = "extra-transports")]
        "xmc" => xmc::WrapClient(stream, settings),
        _ => Err(XrayError::Config(format!(
            "unknown finalmask tcp type: {}",
            mask.Type
        ))),
    }
}

fn wrap_server(stream: BoxedStream, mask: &Mask) -> Result<BoxedStream> {
    let settings = settings(mask);
    match mask.Type.to_ascii_lowercase().as_str() {
        "proxy-protocol" => proxy_protocol::WrapServer(stream, settings),
        #[cfg(feature = "extra-transports")]
        "filter" => filter::WrapServer(stream, settings),
        #[cfg(feature = "extra-transports")]
        "header-custom" => header_custom::WrapServer(stream, settings),
        #[cfg(feature = "extra-transports")]
        "fragment" => fragment::WrapServer(stream, settings),
        #[cfg(feature = "extra-transports")]
        "sudoku" => sudoku::WrapServer(stream, settings),
        #[cfg(feature = "extra-transports")]
        "xmc" => xmc::WrapServer(stream, settings),
        _ => Err(XrayError::Config(format!(
            "unknown finalmask tcp type: {}",
            mask.Type
        ))),
    }
}

pub fn ValidateTcpMasks(masks: &[Mask]) -> Result<()> {
    for mask in masks {
        validate_mask(mask)?;
    }
    Ok(())
}

pub fn ApplyTcpClient(stream: BoxedStream, masks: &[Mask]) -> Result<BoxedStream> {
    ValidateTcpMasks(masks)?;
    let mut stream = stream;
    for mask in masks.iter().rev() {
        stream = wrap_client(stream, mask)?;
    }
    Ok(stream)
}

pub fn ApplyTcpServer(stream: BoxedStream, masks: &[Mask]) -> Result<BoxedStream> {
    ValidateTcpMasks(masks)?;
    let mut stream = stream;
    for mask in masks.iter().rev() {
        stream = wrap_server(stream, mask)?;
    }
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn mask(kind: &str, settings: Value) -> Mask {
        Mask {
            Type: kind.into(),
            Settings: settings,
        }
    }

    #[test]
    fn rejects_unknown_tcp_mask_kinds() {
        let masks = vec![mask("bogus", json!({}))];
        let err = ValidateTcpMasks(&masks).unwrap_err();
        assert!(
            err.to_string()
                .contains("unknown finalmask tcp type: bogus")
        );
        let (a, _b) = tokio::io::duplex(16);
        let err = match ApplyTcpClient(Box::new(a), &masks) {
            Ok(_) => panic!("expected unknown mask error"),
            Err(err) => err,
        };
        assert!(err.to_string().contains("bogus"));
    }

    #[tokio::test]
    async fn chains_masks_in_upstream_order() {
        let masks = vec![
            mask("fragment", json!({"length": 3, "delay": "0-0"})),
            mask("proxy-protocol", json!({"version": 1})),
        ];
        ValidateTcpMasks(&masks).unwrap();
        let (a, b) = tokio::io::duplex(1024);
        let mut client = ApplyTcpClient(Box::new(a), &masks).unwrap();
        let server_masks = vec![mask("proxy-protocol", json!({"version": 1}))];
        let mut server = ApplyTcpServer(Box::new(b), &server_masks).unwrap();
        let server_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 16];
            server.read_exact(&mut buf).await.unwrap();
            buf
        });
        client.write_all(b"0123456789abcdef").await.unwrap();
        client.flush().await.unwrap();
        let got = server_task.await.unwrap();
        assert_eq!(&got, b"0123456789abcdef");
    }
}
