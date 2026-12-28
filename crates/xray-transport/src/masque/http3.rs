#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]
//! MASQUE over HTTP/3 supported by `quinn`, `h3` and `h3-quinn` datagrams.

use super::config;
use super::connectip;
use super::stream::{H3ClientRecv, H3ClientSend, H3Datagrams};
use super::tunnel::{AcceptSink, Dialed, ServerConn, Stage, status_response, validate_request};
use bytes::Bytes;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use xray_common::{Destination, Network, Result, XrayError};
use xray_config::StreamConfig;

use crate::SystemDialer;

pub(crate) async fn dial(
    stream: &StreamConfig,
    base: &Arc<dyn SystemDialer>,
    dest: &Destination,
    request: http::Request<()>,
    server_name: &str,
    keep_alive_secs: i64,
    warp: Option<&config::Warp>,
) -> Result<Dialed> {
    let tls = stream
        .TLSSettings
        .as_ref()
        .ok_or_else(|| XrayError::Config("tls config is nil".into()))?;
    let udp_dest = Destination {
        Network: Network::UDP,
        Address: dest.Address.clone(),
        Port: dest.Port,
    };
    let udp = base
        .DialUDP(&udp_dest, stream.SocketSettings.as_ref())
        .await?;
    let local = udp.local_addr().ok();
    let peer = udp.peer_addr()?;
    let masks = config::udp_masks(stream)?;
    let endpoint_config = super::warp::endpoint_config(warp.is_some());
    let endpoint = if masks.is_empty() {
        let std_udp = udp.into_std()?;
        quinn::Endpoint::new(
            endpoint_config,
            None,
            std_udp,
            Arc::new(quinn::TokioRuntime),
        )
        .map_err(io::Error::other)?
    } else {
        let local_addr = local.ok_or_else(|| {
            XrayError::Io(io::Error::other("MASQUE: UDP socket has no local address"))
        })?;
        let socket = Arc::new(udp);
        let base = Box::new(crate::hysteria::socket::UdpSocketPacketConn::new(
            Arc::clone(&socket),
            local_addr,
            Some(peer),
        ));
        let masked = crate::finalmask::udp::ApplyUdpClient(base, &masks)?;
        let sock = Arc::new(crate::hysteria::socket::PacketConnSocket::new(
            masked, local_addr,
        ));
        quinn::Endpoint::new_with_abstract_socket(
            endpoint_config,
            None,
            sock,
            Arc::new(quinn::TokioRuntime),
        )
        .map_err(io::Error::other)?
    };
    let quic = crate::splithttp::quic_params(stream)?;
    let client_config = config::h3_client_config(tls, quic.as_ref(), keep_alive_secs, warp)?;
    let mut endpoint = endpoint;
    endpoint.set_default_client_config(client_config);
    let connection = endpoint
        .connect(peer, server_name)
        .map_err(io::Error::other)?
        .await
        .map_err(|error| match error {
            quinn::ConnectionError::TimedOut => XrayError::Timeout,
            other => XrayError::Io(io::Error::other(other)),
        })?;
    let (conn, driver, keep) = if warp.is_some() {
        let h3_conn = super::cloudflare_h3::Connection::new(connection.clone());
        run_h3(h3_conn, connection, request).await?
    } else {
        let h3_conn = h3_quinn::Connection::new(connection.clone());
        run_h3(h3_conn, connection, request).await?
    };
    Ok(Dialed {
        conn,
        local,
        peer: Some(peer),
        endpoint: Some(Arc::new(endpoint)),
        driver: Some(driver),
        keep: Some(keep),
    })
}

async fn run_h3<C, O>(
    h3_conn: C,
    quinn_conn: quinn::Connection,
    mut request: http::Request<()>,
) -> Result<(
    connectip::Conn,
    tokio_util::task::AbortOnDropHandle<()>,
    Box<dyn Send + Sync>,
)>
where
    C: h3::quic::Connection<Bytes, OpenStreams = O> + Send + 'static,
    O: h3::quic::OpenStreams<Bytes> + Send + Sync + 'static,
    C::SendStream: h3::quic::SendStream<Bytes> + Send + 'static,
    C::RecvStream: h3::quic::RecvStream + Send + 'static,
    C::BidiStream: h3::quic::BidiStream<Bytes>,
    O::BidiStream: h3::quic::BidiStream<Bytes>,
    <C::BidiStream as h3::quic::BidiStream<Bytes>>::SendStream:
        h3::quic::SendStream<Bytes> + Send + 'static,
    <C::BidiStream as h3::quic::BidiStream<Bytes>>::RecvStream:
        h3::quic::RecvStream + Send + 'static,
    <O::BidiStream as h3::quic::BidiStream<Bytes>>::SendStream:
        h3::quic::SendStream<Bytes> + Send + 'static,
    <O::BidiStream as h3::quic::BidiStream<Bytes>>::RecvStream:
        h3::quic::RecvStream + Send + 'static,
{
    let mut builder = h3::client::builder();
    builder.enable_extended_connect(true).enable_datagram(true);
    let (mut driver, mut send_request) =
        builder
            .build::<C, O, Bytes>(h3_conn)
            .await
            .map_err(|error| {
                XrayError::Protocol(format!("connect-ip: HTTP/3 setup failed: {error}"))
            })?;
    let driver_task = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    request
        .extensions_mut()
        .insert(h3::ext::Protocol::CONNECT_IP);
    let mut stream = send_request.send_request(request).await.map_err(|error| {
        XrayError::Protocol(format!("connect-ip: failed to send request: {error}"))
    })?;
    let response = stream.recv_response().await.map_err(|error| {
        XrayError::Protocol(format!("connect-ip: failed to read response: {error}"))
    })?;
    let status = response.status().as_u16();
    if !(200..300).contains(&status) {
        quinn_conn.close(quinn::VarInt::from_u32(0), b"");
        return Err(XrayError::Protocol(format!(
            "connect-ip: server responded with {status}"
        )));
    }
    let stream_id = stream.id().into_inner();
    let (send, recv) = stream.split();
    let datagrams = Arc::new(H3Datagrams::new(quinn_conn, stream_id));
    let conn = connectip::Conn::new(
        Box::new(H3ClientRecv::new(recv)),
        Box::new(H3ClientSend::new(send)),
        Some(datagrams),
        false,
    );
    Ok((
        conn,
        tokio_util::task::AbortOnDropHandle::new(driver_task),
        Box::new(send_request),
    ))
}

pub(crate) async fn serve_connection(
    connection: quinn::Connection,
    local: SocketAddr,
    sink: Arc<AcceptSink>,
) {
    let remote = connection.remote_address();
    let quinn_conn = connection.clone();
    let h3_io = h3_quinn::Connection::new(connection);
    let mut builder = h3::server::builder();
    builder.enable_extended_connect(true).enable_datagram(true);
    let mut connection: h3::server::Connection<h3_quinn::Connection, Bytes> =
        match builder.build(h3_io).await {
            Ok(connection) => connection,
            Err(error) => {
                tracing::debug!(%error, "failed to serve MASQUE over HTTP/3");
                return;
            }
        };
    loop {
        let resolver = match connection.accept().await {
            Ok(Some(resolver)) => resolver,
            Ok(None) => break,
            Err(error) => {
                tracing::debug!(%error, "MASQUE HTTP/3 connection ended");
                break;
            }
        };
        let (request, mut stream) = match resolver.resolve_request().await {
            Ok(value) => value,
            Err(_) => continue,
        };
        let protocol = request
            .extensions()
            .get::<h3::ext::Protocol>()
            .map(|p| p.as_str().to_string());
        if let Err(status) = validate_request(&sink, &request, protocol.as_deref(), 3) {
            let _ = stream.send_response(status_response(status)).await;
            let _ = stream.finish().await;
            continue;
        }
        let conn = ServerConn::new(
            request,
            protocol,
            local,
            remote,
            Stage::H3 {
                stream: Box::new(stream),
                quinn: quinn_conn.clone(),
            },
        );
        if sink.tx.send(conn).is_err() {
            break;
        }
    }
}
