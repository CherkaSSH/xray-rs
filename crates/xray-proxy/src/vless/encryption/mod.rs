//! VLESS `mlkem768x25519plus` wire encryption (`proxy/vless/encryption`).
//!
//! The wire format is a TLS 1.3-style record prefix (`17 3 3 len`) around AEAD
//! frames, with an X25519/ML-KEM-768 key exchange and optional 0-RTT PFS ticket.
#![allow(non_snake_case, non_upper_case_globals)]

pub mod client;
pub mod common;
pub mod server;
pub mod xor;

pub use client::{ClientInstance, NfsPKey};
pub use common::{
    AEAD, CommonConn, CreatPadding, DecodeHeader, DecodeLength, EncodeHeader, EncodeLength,
    IncreaseNonce, MaxNonce, NewAEAD, NewCommonConn, ParsePadding,
};
pub use server::{NfsSKey, ServerInstance, ServerSession};
pub use xor::{Ctr, NewCTR, NewXorConn, XorConn};

#[cfg(test)]
mod tests {
    use super::*;
    use ml_kem::{
        MlKem768,
        kem::{Kem, KeyExport},
    };
    use rand::{RngCore, rngs::OsRng};
    use std::{
        sync::Arc,
        time::{Duration, SystemTime},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use x25519_dalek::{PublicKey, StaticSecret};
    use xray_common::{Result, XrayError};

    const PAD: &str = "100-35-35.100-0-0.100-0-0";

    fn x25519_keys() -> (Vec<u8>, Vec<u8>) {
        let mut private = [0u8; 32];
        OsRng.fill_bytes(&mut private);
        let public = PublicKey::from(&StaticSecret::from(private)).to_bytes();
        (private.to_vec(), public.to_vec())
    }

    fn mlkem_keys() -> (Vec<u8>, Vec<u8>) {
        let (dk, ek) = MlKem768::generate_keypair();
        (
            dk.to_bytes().as_slice().to_vec(),
            ek.to_bytes().as_slice().to_vec(),
        )
    }

    fn client(keys: Vec<u8>, xor_mode: u32, seconds: u32, padding: &str) -> Arc<ClientInstance> {
        let mut instance = ClientInstance::default();
        instance
            .Init(vec![keys], xor_mode, seconds, padding)
            .unwrap();
        Arc::new(instance)
    }

    fn server(
        keys: Vec<u8>,
        xor_mode: u32,
        from: i64,
        to: i64,
        padding: &str,
    ) -> Arc<ServerInstance> {
        let mut instance = ServerInstance::default();
        instance
            .Init(vec![keys], xor_mode, from, to, padding)
            .unwrap();
        Arc::new(instance)
    }

    async fn handshake_pair(
        client_instance: Arc<ClientInstance>,
        server_instance: Arc<ServerInstance>,
    ) -> Result<(CommonConn, CommonConn)> {
        let (client_wire, server_wire) = duplex(64 * 1024);
        let client_task =
            tokio::spawn(async move { client_instance.Handshake(Box::new(client_wire)).await });
        let server_task =
            tokio::spawn(
                async move { server_instance.Handshake(Box::new(server_wire), None).await },
            );
        let (client_result, server_result) = tokio::join!(client_task, server_task);
        let client = client_result.map_err(|e| XrayError::Protocol(e.to_string()))?;
        let server = server_result.map_err(|e| XrayError::Protocol(e.to_string()))?;
        Ok((client?, server?))
    }

    async fn exchange(client: &mut CommonConn, server: &mut CommonConn, size: usize) -> Result<()> {
        let mut payload = vec![0u8; size];
        for (i, byte) in payload.iter_mut().enumerate() {
            *byte = (i % 251) as u8;
        }
        let mut expected = payload.clone();
        let (write_result, read_result) = tokio::join!(
            async {
                client.write_all(&payload).await?;
                client.flush().await?;
                Ok::<_, xray_common::XrayError>(())
            },
            async {
                let mut received = vec![0u8; size];
                server.read_exact(&mut received).await?;
                Ok::<_, xray_common::XrayError>(received)
            }
        );
        write_result?;
        assert_eq!(read_result?, expected);
        payload.reverse();
        expected = payload.clone();
        let (write_result, read_result) = tokio::join!(
            async {
                server.write_all(&payload).await?;
                server.flush().await?;
                Ok::<_, xray_common::XrayError>(())
            },
            async {
                let mut received = vec![0u8; size];
                client.read_exact(&mut received).await?;
                Ok::<_, xray_common::XrayError>(received)
            }
        );
        write_result?;
        assert_eq!(read_result?, expected);
        Ok(())
    }

    #[tokio::test]
    async fn x25519_auth_roundtrip_all_modes_and_chunking() -> Result<()> {
        for xor_mode in [0, 1, 2] {
            let (server_private, client_public) = x25519_keys();
            let client_instance = client(client_public, xor_mode, 0, PAD);
            let server_instance = server(server_private, xor_mode, 0, 0, PAD);
            let (mut client, mut server) = handshake_pair(client_instance, server_instance).await?;
            exchange(&mut client, &mut server, 20_000).await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn mlkem768_auth_roundtrip_all_modes() -> Result<()> {
        for xor_mode in [0, 1, 2] {
            let (server_private, client_public) = mlkem_keys();
            let client_instance = client(client_public, xor_mode, 0, PAD);
            let server_instance = server(server_private, xor_mode, 0, 0, PAD);
            let (mut client, mut server) = handshake_pair(client_instance, server_instance).await?;
            exchange(&mut client, &mut server, 4096).await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn zero_rtt_ticket_and_expired_rehandshake_signal() -> Result<()> {
        let (server_private, client_public) = x25519_keys();
        let client_instance = client(client_public, 0, 1, PAD);
        let server_instance = server(server_private, 0, 30, 30, PAD);

        // First connection is 1-RTT and learns a PFS ticket.
        let (mut client, mut server) =
            handshake_pair(client_instance.clone(), server_instance.clone()).await?;
        assert!(client.PreWrite.is_empty());
        exchange(&mut client, &mut server, 64).await?;
        {
            let lock = client_instance.RWLock.lock().unwrap();
            assert_eq!(lock.PfsKey.len(), 64);
            assert_eq!(lock.Ticket.len(), 16);
            assert!(lock.Expire > SystemTime::now());
        }
        assert_eq!(server_instance.RWLock.lock().unwrap().Sessions.len(), 1);

        // Second connection uses 0-RTT with the cached ticket. The client
        // handshake returns before the server has received the ticket, so the
        // first application write carries PreWrite concurrently.
        let (client_wire, server_wire) = duplex(64 * 1024);
        let server_task = {
            let server_instance = server_instance.clone();
            tokio::spawn(
                async move { server_instance.Handshake(Box::new(server_wire), None).await },
            )
        };
        let mut client = client_instance.Handshake(Box::new(client_wire)).await?;
        assert!(!client.PreWrite.is_empty());
        let write_task = tokio::spawn(async move {
            client.write_all(b"zero-rtt").await?;
            client.flush().await?;
            Ok::<_, xray_common::XrayError>(client)
        });
        let mut server = server_task
            .await
            .map_err(|e| XrayError::Protocol(e.to_string()))??;
        assert_eq!(server.PreWrite.len(), 16);
        let mut client = write_task
            .await
            .map_err(|e| XrayError::Protocol(e.to_string()))??;
        let mut received = [0u8; 8];
        server.read_exact(&mut received).await?;
        assert_eq!(&received, b"zero-rtt");
        server.write_all(b"ok").await?;
        server.flush().await?;
        let mut ok = [0u8; 2];
        client.read_exact(&mut ok).await?;
        assert_eq!(&ok, b"ok");

        // Force the server-side ticket to expire and verify the client gets the
        // "new handshake needed" signal and expires its cached ticket.
        server_instance.RWLock.lock().unwrap().Sessions.clear();
        let (client_wire, server_wire) = duplex(64 * 1024);
        let server_task = {
            let server_instance = server_instance.clone();
            tokio::spawn(
                async move { server_instance.Handshake(Box::new(server_wire), None).await },
            )
        };
        let mut expired_client = client_instance.Handshake(Box::new(client_wire)).await?;
        assert!(!expired_client.PreWrite.is_empty());
        expired_client.write_all(b"expired").await?;
        expired_client.flush().await?;
        let server_result = server_task
            .await
            .map_err(|e| XrayError::Protocol(e.to_string()))?;
        assert!(matches!(server_result, Err(XrayError::Auth(_))));
        let mut reply = [0u8; 16];
        let error = expired_client.read_exact(&mut reply).await.unwrap_err();
        assert!(
            error.to_string().contains("new handshake needed"),
            "unexpected client read error: {error}"
        );
        assert!(client_instance.RWLock.lock().unwrap().Expire <= SystemTime::now());

        // The next connection must be a fresh 1-RTT handshake and work end to end.
        let (mut client, mut server) =
            handshake_pair(client_instance.clone(), server_instance.clone()).await?;
        assert!(client.PreWrite.is_empty());
        exchange(&mut client, &mut server, 128).await?;
        Ok(())
    }

    #[tokio::test]
    async fn max_nonce_rekeys_both_directions() -> Result<()> {
        let (server_private, client_public) = x25519_keys();
        let client_instance = client(client_public, 2, 0, PAD);
        let server_instance = server(server_private, 2, 0, 0, PAD);
        let (mut client, mut server) = handshake_pair(client_instance, server_instance).await?;

        // Consume the 1-RTT server padding before forcing the nonce counter.
        exchange(&mut client, &mut server, 32).await?;

        client.AEAD.as_mut().unwrap().Nonce = MaxNonce;
        server.PeerAEAD.as_mut().unwrap().Nonce = MaxNonce;
        let (write_result, read_result) = tokio::join!(
            async {
                client.write_all(b"first-frame").await?;
                client.flush().await?;
                Ok::<_, xray_common::XrayError>(())
            },
            async {
                let mut received = [0u8; 11];
                server.read_exact(&mut received).await?;
                Ok::<_, xray_common::XrayError>(received)
            }
        );
        write_result?;
        assert_eq!(&read_result?, b"first-frame");
        let (write_result, read_result) = tokio::join!(
            async {
                client.write_all(b"second-frame").await?;
                client.flush().await?;
                Ok::<_, xray_common::XrayError>(())
            },
            async {
                let mut received = [0u8; 12];
                server.read_exact(&mut received).await?;
                Ok::<_, xray_common::XrayError>(received)
            }
        );
        write_result?;
        assert_eq!(&read_result?, b"second-frame");

        server.AEAD.as_mut().unwrap().Nonce = MaxNonce;
        client.PeerAEAD.as_mut().unwrap().Nonce = MaxNonce;
        let (write_result, read_result) = tokio::join!(
            async {
                server.write_all(b"downlink").await?;
                server.flush().await?;
                Ok::<_, xray_common::XrayError>(())
            },
            async {
                let mut received = [0u8; 8];
                client.read_exact(&mut received).await?;
                Ok::<_, xray_common::XrayError>(received)
            }
        );
        write_result?;
        assert_eq!(&read_result?, b"downlink");
        Ok(())
    }

    #[tokio::test]
    async fn custom_padding_with_gaps_handshakes() -> Result<()> {
        let padding = "100-35-35.100-1-2.100-35-35.100-0-0";
        let (server_private, client_public) = x25519_keys();
        let client_instance = client(client_public, 2, 0, padding);
        let server_instance = server(server_private, 2, 0, 0, padding);
        let (mut client, mut server) = tokio::time::timeout(
            Duration::from_secs(2),
            handshake_pair(client_instance, server_instance),
        )
        .await
        .map_err(|_| XrayError::Timeout)??;
        exchange(&mut client, &mut server, 256).await?;
        Ok(())
    }

    #[tokio::test]
    async fn invalid_keys_and_mismatched_auth_are_rejected() -> Result<()> {
        let mut empty_client = ClientInstance::default();
        assert!(empty_client.Init(Vec::new(), 0, 0, "").is_err());
        assert!(empty_client.Init(vec![vec![1u8; 31]], 0, 0, "").is_err());
        assert!(empty_client.Init(vec![vec![1u8; 100]], 0, 0, "").is_err());
        let mut valid_client = ClientInstance::default();
        valid_client.Init(vec![vec![2u8; 32]], 0, 0, "")?;
        assert!(valid_client.Init(vec![vec![2u8; 32]], 0, 0, "").is_err());

        let mut empty_server = ServerInstance::default();
        assert!(empty_server.Init(Vec::new(), 0, 0, 0, "").is_err());
        assert!(empty_server.Init(vec![vec![1u8; 33]], 0, 0, 0, "").is_err());
        assert!(empty_server.Init(vec![vec![1u8; 65]], 0, 0, 0, "").is_err());
        let mut valid_server = ServerInstance::default();
        valid_server.Init(vec![vec![3u8; 32]], 0, 0, 0, "")?;
        assert!(valid_server.Init(vec![vec![3u8; 32]], 0, 0, 0, "").is_err());

        let uninitialized_client = Arc::new(ClientInstance::default());
        let uninitialized_server = Arc::new(ServerInstance::default());
        let (client_wire, server_wire) = duplex(4096);
        let client_result = uninitialized_client.Handshake(Box::new(client_wire)).await;
        assert!(client_result.is_err());
        let server_result = uninitialized_server
            .Handshake(Box::new(server_wire), None)
            .await;
        assert!(server_result.is_err());

        // Mismatched X25519 key material must fail the handshake.
        let (server_private, _) = x25519_keys();
        let (_, client_public) = x25519_keys();
        let client_instance = client(client_public, 0, 0, PAD);
        let server_instance = server(server_private, 0, 0, 0, PAD);
        let mismatched = tokio::time::timeout(
            Duration::from_secs(2),
            handshake_pair(client_instance, server_instance),
        )
        .await
        .map_err(|_| XrayError::Timeout)?;
        assert!(mismatched.is_err());
        Ok(())
    }
}
