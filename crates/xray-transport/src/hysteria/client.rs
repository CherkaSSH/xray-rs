#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]
use std::{io, net::SocketAddr, sync::Arc};

use bytes::Bytes;
use http::{Method, Request};
use tokio_util::task::AbortOnDropHandle;
use xray_common::{BoxedStream, Destination, Network, Result, XrayError};

use super::{
    AuthRequestPadding, CloseErrCodeOK, CommonHeaderCCRX, CommonHeaderPadding,
    HysteriaTransportSettings, RequestHeaderAuth, StatusAuthOK, URLHost, URLPath,
    conn::{QuicStream, UdpSessionManager},
};

struct ClientState {
    conn: quinn::Connection,
    endpoint: quinn::Endpoint,
    local: SocketAddr,
    remote: SocketAddr,
    sessions: Arc<UdpSessionManager>,
    _udp_tasks: Vec<AbortOnDropHandle<()>>,
    _h3_driver: AbortOnDropHandle<()>,
    _h3_send: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
}

impl Drop for ClientState {
    fn drop(&mut self) {
        self.conn
            .close(quinn::VarInt::from_u32(CloseErrCodeOK), b"");
        self.endpoint
            .close(quinn::VarInt::from_u32(CloseErrCodeOK), b"");
    }
}

pub struct Client {
    settings: Arc<HysteriaTransportSettings>,
    dest: Destination,
    base: Arc<dyn crate::SystemDialer>,
    state: tokio::sync::Mutex<Option<ClientState>>,
}

impl Client {
    pub(crate) fn new(
        settings: Arc<HysteriaTransportSettings>,
        dest: Destination,
        base: Arc<dyn crate::SystemDialer>,
    ) -> Self {
        Self {
            settings,
            dest: Destination {
                Network: Network::UDP,
                ..dest
            },
            base,
            state: tokio::sync::Mutex::new(None),
        }
    }

    async fn connection(
        &self,
    ) -> Result<(
        quinn::Connection,
        SocketAddr,
        SocketAddr,
        Arc<UdpSessionManager>,
    )> {
        let mut guard = self.state.lock().await;
        if let Some(state) = guard.as_ref()
            && state.conn.close_reason().is_none()
        {
            return Ok((
                state.conn.clone(),
                state.local,
                state.remote,
                state.sessions.clone(),
            ));
        }
        guard.take();
        let state = self.dial_state().await?;
        let result = (
            state.conn.clone(),
            state.local,
            state.remote,
            state.sessions.clone(),
        );
        *guard = Some(state);
        Ok(result)
    }

    async fn dial_state(&self) -> Result<ClientState> {
        let (client_config, congestion) =
            super::h3_client_quic_config_with_control(&self.settings)?;
        let udp = self
            .base
            .DialUDP(&self.dest, self.settings.sockopt.as_ref())
            .await?;
        let local = udp.local_addr()?;
        let remote = udp.peer_addr()?;
        let endpoint = if self.settings.udp_masks.is_empty() {
            let std_udp = udp.into_std()?;
            let mut endpoint = quinn::Endpoint::new(
                quinn::EndpointConfig::default(),
                None,
                std_udp,
                Arc::new(quinn::TokioRuntime),
            )
            .map_err(io::Error::other)?;
            endpoint.set_default_client_config(client_config);
            endpoint
        } else {
            let socket = Arc::new(udp);
            let base: Box<dyn xray_common::PacketConn> = Box::new(
                super::socket::UdpSocketPacketConn::new(Arc::clone(&socket), local, Some(remote)),
            );
            let masked = crate::finalmask::udp::ApplyUdpClient(base, &self.settings.udp_masks)?;
            let sock = Arc::new(super::socket::PacketConnSocket::new(masked, local));
            let mut endpoint = quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                None,
                sock,
                Arc::new(quinn::TokioRuntime),
            )
            .map_err(io::Error::other)?;
            endpoint.set_default_client_config(client_config);
            endpoint
        };
        let server_name = if !self.settings.tls.ServerName.is_empty()
            && !self
                .settings
                .tls
                .ServerName
                .eq_ignore_ascii_case("fromMitm")
        {
            self.settings.tls.ServerName.clone()
        } else {
            self.dest.Address.host().into_owned()
        };
        let conn = endpoint
            .connect(remote, &server_name)
            .map_err(|e| XrayError::Config(format!("hysteria connect: {e}")))?
            .await
            .map_err(map_connection_error)?;
        let h3_quinn_conn = h3_quinn::Connection::new(conn.clone());
        let (mut driver, mut send_request) = h3::client::builder()
            .build::<h3_quinn::Connection, h3_quinn::OpenStreams, Bytes>(h3_quinn_conn)
            .await
            .map_err(|e| XrayError::Protocol(format!("hysteria h3 client: {e}")))?;
        let driver = AbortOnDropHandle::new(tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        }));
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!("https://{URLHost}{URLPath}"))
            .header(RequestHeaderAuth, self.settings.config.Auth.clone())
            .header(CommonHeaderCCRX, self.settings.brutal_down.to_string())
            .header(CommonHeaderPadding, AuthRequestPadding.r#gen())
            .body(())
            .map_err(|e| XrayError::Config(format!("hysteria auth request: {e}")))?;
        let mut stream = send_request
            .send_request(request)
            .await
            .map_err(|e| XrayError::Protocol(format!("hysteria auth send: {e}")))?;
        stream
            .finish()
            .await
            .map_err(|e| XrayError::Protocol(format!("hysteria auth finish: {e}")))?;
        let response = stream
            .recv_response()
            .await
            .map_err(|e| XrayError::Protocol(format!("hysteria auth response: {e}")))?;
        let status = response.status().as_u16();
        if status != StatusAuthOK {
            conn.close(
                quinn::VarInt::from_u32(super::CloseErrCodeProtocolError),
                b"",
            );
            endpoint.close(quinn::VarInt::from_u32(CloseErrCodeOK), b"");
            return Err(XrayError::Auth(format!("auth failed code {status}")));
        }
        let remote_rx = super::congestion::parse_cc_rx(
            response
                .headers()
                .get(CommonHeaderCCRX)
                .and_then(|value| value.to_str().ok()),
        );
        congestion.apply_client_auth(&self.settings, remote_rx);
        let sessions = UdpSessionManager::client(conn.clone(), local, remote);
        let udp_tasks = sessions.spawn();
        Ok(ClientState {
            conn,
            endpoint,
            local,
            remote,
            sessions,
            _udp_tasks: udp_tasks,
            _h3_driver: driver,
            _h3_send: send_request,
        })
    }

    pub async fn tcp(&self) -> Result<BoxedStream> {
        let (conn, local, remote, _sessions) = self.connection().await?;
        let (send, recv) = conn.open_bi().await.map_err(map_connection_error)?;
        Ok(Box::new(QuicStream::new(send, recv, local, remote, true)))
    }

    pub async fn udp(&self) -> Result<BoxedStream> {
        let (_conn, _local, _remote, sessions) = self.connection().await?;
        sessions.udp()
    }
}

fn map_connection_error(error: quinn::ConnectionError) -> XrayError {
    match error {
        quinn::ConnectionError::TimedOut => XrayError::Timeout,
        quinn::ConnectionError::LocallyClosed | quinn::ConnectionError::ApplicationClosed(_) => {
            XrayError::Closed
        }
        other => XrayError::Protocol(format!("hysteria QUIC connection: {other}")),
    }
}
