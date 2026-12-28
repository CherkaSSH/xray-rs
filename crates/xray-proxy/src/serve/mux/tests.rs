use super::*;
use tokio::time::timeout;

// proxy/vless/multiplex/multiplex_test.go: TestReaderWriter. Inject a split
// metadata length while the second session is admitted on the same connection.
#[tokio::test]
async fn interleaved_children_survive_a_split_frame() {
    timeout(Duration::from_secs(3), async {
        let pool = Pool::new(2, 2);
        let (carrier, mut wire) = tokio::io::duplex(8192);
        let a = "example.com:80".parse().unwrap();
        let b = "127.0.0.1:443".parse().unwrap();
        let mut first = pool
            .tcp(&a, || async { Ok(Box::new(carrier) as BoxedStream) })
            .await
            .unwrap();
        let one = FrameMetadata::Unmarshal(&mut wire, false).await.unwrap();
        assert_eq!(one.SessionID, 1);
        assert_eq!(one.Target, Some(a));
        wire.write_all(&[0]).await.unwrap();
        tokio::task::yield_now().await;
        let mut second = pool
            .tcp(&b, || async { Err(XrayError::Closed) })
            .await
            .unwrap();
        let two = FrameMetadata::Unmarshal(&mut wire, false).await.unwrap();
        assert_eq!(two.SessionID, 2);
        assert_eq!(two.Target.as_ref(), Some(&b));
        wire.write_all(b"\x04\x00\x02\x02\x01\x00\x01y\x00\x04\x00\x01\x02\x01\x00\x04abcd")
            .await
            .unwrap();
        let mut buf = [0; 4];
        first.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"abcd");
        assert_eq!(second.read_u8().await.unwrap(), b'y');
        first.write_all(b"efg").await.unwrap();
        let next = FrameMetadata::Unmarshal(&mut wire, false).await.unwrap();
        assert_eq!(next.SessionID, 1);
        assert_eq!(next.data.as_deref(), Some(&b"efg"[..]));
        drop(first);
        let end = FrameMetadata::Unmarshal(&mut wire, false).await.unwrap();
        assert_eq!(end.SessionStatus, SessionStatus::End);
        assert_eq!(end.SessionID, 1);
        let (replacement, mut other) = tokio::io::duplex(512);
        let _third = pool
            .tcp(&b, || async { Ok(Box::new(replacement) as BoxedStream) })
            .await
            .unwrap();
        let third = FrameMetadata::Unmarshal(&mut other, false).await.unwrap();
        assert_eq!(third.Target, Some(b));
        assert_eq!(third.SessionID, 1);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn xudp_opens_with_first_payload_and_preserves_return_address() {
    timeout(Duration::from_secs(3), async {
        let (carrier, mut wire) = tokio::io::duplex(2048);
        let mut client = Client::new(Box::new(carrier), 1);
        let dest = "udp:example.com:53".parse().unwrap();
        let mut udp = client.udp(&dest, [9; 8]).await.unwrap();
        udp.write_packet(UdpPacket {
            destination: dest,
            payload: Bytes::from_static(b"query"),
            source: None,
        })
        .await
        .unwrap();
        let first = FrameMetadata::Unmarshal(&mut wire, false).await.unwrap();
        assert_eq!(first.SessionStatus, SessionStatus::New);
        assert_eq!(first.GlobalID, Some([9; 8]));
        assert_eq!(first.data.as_deref(), Some(&b"query"[..]));
        wire.write_all(b"\x00\x0c\x00\x01\x02\x01\x02\x00\x35\x01\x7f\x00\x00\x01\x00\x06answer")
            .await
            .unwrap();
        let response = udp.read_packet().await.unwrap();
        assert_eq!(response.destination.to_string(), "udp:127.0.0.1:53");
        assert_eq!(response.payload, &b"answer"[..]);
    })
    .await
    .unwrap();
}
