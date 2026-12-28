#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]
//! MASQUE over HTTP/2 supported by the `h2` crate (Extended CONNECT).

use super::config;
use super::connectip;
use super::stream::{H2Recv, H2Send};
use super::tunnel::{
    AcceptSink, Dialed, ServerConn, Stage, build_meta_request, status_response, validate_request,
};
use crate::SystemDialer;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use xray_common::{BoxedStream, Destination, Network, Result, XrayError};
use xray_config::StreamConfig;

const STREAM_WINDOW: u32 = 6 << 20;
const CONNECTION_WINDOW: u32 = 15 << 20;

pub(crate) async fn dial(
    stream: &StreamConfig,
    base: &Arc<dyn SystemDialer>,
    dest: &Destination,
    mut request: http::Request<()>,
    server_name: &str,
    warp: Option<&config::Warp>,
) -> Result<Dialed> {
    let tls = stream
        .TLSSettings
        .as_ref()
        .ok_or_else(|| XrayError::Config("tls config is nil".into()))?;
    let tcp_dest = Destination {
        Network: Network::TCP,
        Address: dest.Address.clone(),
        Port: dest.Port,
    };
    let io = base
        .DialTCP(&tcp_dest, stream.SocketSettings.as_ref())
        .await?;
    let local = io.local_addr();
    let peer = io.peer_addr().or_else(|| dest.socket_addr());
    let io = config::h2_connect(tls, warp, io, server_name).await?;
    let (mut sender, connection) = h2::client::Builder::new()
        .enable_push(false)
        .initial_window_size(STREAM_WINDOW)
        .initial_connection_window_size(CONNECTION_WINDOW)
        .handshake(io)
        .await
        .map_err(io::Error::other)?;
    tokio::spawn(async move {
        if let Err(error) = connection.await {
            tracing::debug!(%error, "MASQUE HTTP/2 client connection ended");
        }
    });
    let cloudflare = warp.is_some();
    if cloudflare {
        connectip::request::applyCloudflareHTTP2(&mut request)?;
    } else {
        request
            .extensions_mut()
            .insert(h2::ext::Protocol::from_static("connect-ip"));
    }
    let (response, send) = sender.send_request(request, false).map_err(|error| {
        XrayError::Protocol(format!("connect-ip: failed to send request: {error}"))
    })?;
    let response = response.await.map_err(|error| {
        XrayError::Protocol(format!("connect-ip: failed to read response: {error}"))
    })?;
    let status = response.status().as_u16();
    if !(200..300).contains(&status) {
        return Err(XrayError::Protocol(format!(
            "connect-ip: server responded with {status}"
        )));
    }
    let recv = response.into_body();
    let conn = connectip::Conn::new(
        Box::new(H2Recv::new(recv)),
        Box::new(H2Send::new(send)),
        None,
        cloudflare,
    );
    Ok(Dialed {
        conn,
        local,
        peer,
        endpoint: None,
        driver: None,
        keep: Some(Box::new(sender)),
    })
}

pub(crate) async fn serve_connection(
    io: BoxedStream,
    peer: SocketAddr,
    local: SocketAddr,
    tls: crate::tls::TlsServer,
    sink: Arc<AcceptSink>,
) {
    let io = match tls.accept(io, false).await {
        Ok(io) => io,
        Err(error) => {
            tracing::debug!(%error, "MASQUE: TLS handshake failed");
            return;
        }
    };
    if let Some(alpn) = io.alpn()
        && alpn != b"h2"
    {
        tracing::debug!(
            protocol = %String::from_utf8_lossy(alpn),
            "MASQUE: the client negotiated a protocol instead of h2"
        );
        return;
    }
    let mut builder = h2::server::Builder::new();
    builder
        .enable_connect_protocol()
        .initial_window_size(STREAM_WINDOW)
        .initial_connection_window_size(CONNECTION_WINDOW)
        .max_concurrent_streams(100);
    let mut connection = match builder.handshake(io).await {
        Ok(connection) => connection,
        Err(error) => {
            tracing::debug!(%error, "MASQUE HTTP/2 handshake failed");
            return;
        }
    };
    loop {
        let incoming = match connection.accept().await {
            Some(Ok(incoming)) => incoming,
            Some(Err(error)) => {
                tracing::debug!(%error, "MASQUE HTTP/2 connection ended");
                break;
            }
            None => break,
        };
        let (request, mut respond) = incoming;
        let (parts, body) = request.into_parts();
        let protocol = parts
            .extensions
            .get::<h2::ext::Protocol>()
            .map(|p| p.as_str().to_string());
        let meta = build_meta_request(parts);
        if let Err(status) = validate_request(&sink, &meta, protocol.as_deref(), 2) {
            let _ = respond.send_response(status_response(status), true);
            continue;
        }
        let conn = ServerConn::new(
            meta,
            protocol,
            local,
            peer,
            Stage::H2 {
                respond,
                recv: body,
            },
        );
        if sink.tx.send(conn).is_err() {
            break;
        }
    }
}
