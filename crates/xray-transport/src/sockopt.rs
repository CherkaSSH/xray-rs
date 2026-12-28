//! Socket settings applied before bind, connect, or listen.

use socket2::{Domain, Protocol, Socket, TcpKeepalive, Type};
use std::{net::SocketAddr, sync::LazyLock, time::Duration};
#[cfg(target_os = "linux")]
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::fd::RawFd,
};
use xray_common::{Result, XrayError};
use xray_config::SocketConfig;

static DEFAULTS: LazyLock<SocketConfig> = LazyLock::new(SocketConfig::default);

/// Apply outbound settings to an existing TCP or UDP socket.
pub fn apply_sockopt(socket: &Socket, cfg: &SocketConfig) -> Result<()> {
    configure(socket, cfg, socket.r#type()? == Type::STREAM, false)
}

pub(crate) fn new_socket(
    addr: SocketAddr,
    tcp: bool,
    inbound: bool,
    cfg: Option<&SocketConfig>,
) -> Result<Socket> {
    let cfg = cfg.unwrap_or(&DEFAULTS);
    let domain = Domain::for_address(addr);
    let socket = if tcp {
        #[cfg(target_os = "linux")]
        if cfg.TcpMptcp {
            match Socket::new(
                domain,
                Type::STREAM,
                Some(Protocol::from(libc::IPPROTO_MPTCP)),
            ) {
                Ok(socket) => socket,
                // Like Go's SetMultipathTCP, retain TCP on kernels without MPTCP.
                Err(err)
                    if matches!(
                        err.raw_os_error(),
                        Some(
                            libc::EPROTONOSUPPORT | libc::ENOPROTOOPT | libc::EINVAL | libc::ENOSYS
                        )
                    ) =>
                {
                    Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?
                }
                Err(err) => return Err(err.into()),
            }
        } else {
            Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?
        }
        #[cfg(not(target_os = "linux"))]
        Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?
    } else {
        Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?
    };
    socket.set_nonblocking(true)?;
    if inbound {
        socket.set_reuse_address(true)?;
        #[cfg(target_os = "linux")]
        socket.set_reuse_port(true)?;
        if addr.is_ipv6() {
            socket.set_only_v6(cfg.V6only)?;
        }
    }
    configure(&socket, cfg, tcp, inbound)?;
    Ok(socket)
}

fn configure(socket: &Socket, cfg: &SocketConfig, tcp: bool, inbound: bool) -> Result<()> {
    if tcp {
        socket.set_nodelay(cfg.tcp_no_delay.unwrap_or(true))?;
        let idle = cfg.TCPKeepAliveIdle;
        let interval = cfg.TCPKeepAliveInterval;
        if idle.signum() * interval.signum() < 0 {
            return Err(XrayError::Config(
                "conflicting TCP keepalive idle and interval".into(),
            ));
        }
        if idle < 0 || interval < 0 || (inbound && idle == 0 && interval == 0) {
            socket.set_keepalive(false)?;
        } else {
            let mut keepalive = TcpKeepalive::new();
            // System dialer defaults to 45s. An omitted listener value stays at its OS default.
            if idle > 0 || !inbound {
                keepalive = keepalive.with_time(seconds(idle));
            }
            #[cfg(not(any(target_os = "openbsd", target_os = "redox", target_os = "solaris")))]
            if interval > 0 || !inbound {
                keepalive = keepalive.with_interval(seconds(interval));
            }
            socket.set_tcp_keepalive(&keepalive)?;
        }
    }
    #[cfg(target_os = "linux")]
    linux::apply(socket, cfg, tcp, inbound)?;
    #[cfg(not(target_os = "linux"))]
    if cfg.mark != 0
        || cfg.ReceiveOriginalDestAddress
        || !cfg.interface.is_empty()
        || !cfg.custom_sockopt.is_empty()
        || (tcp
            && (cfg.tcp_fast_open != 0
                || !cfg.tcp_congestion.is_empty()
                || cfg.tcp_max_seg > 0
                || cfg.tcp_window_clamp > 0
                || cfg.tcp_user_timeout > 0))
    {
        return Err(XrayError::Unsupported(
            "Linux socket options on this platform".into(),
        ));
    }
    Ok(())
}

fn seconds(setting: i32) -> Duration {
    Duration::from_secs(if setting == 0 { 45 } else { setting as u64 })
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::{io, os::fd::AsRawFd};

    fn set(socket: &Socket, level: i32, opt: i32, data: &[u8]) -> Result<()> {
        let len = data
            .len()
            .try_into()
            .map_err(|_| XrayError::Config("socket option too long".into()))?;
        // SAFETY: the live socket owns the fd, and data stays readable for len bytes throughout the call.
        if unsafe { libc::setsockopt(socket.as_raw_fd(), level, opt, data.as_ptr().cast(), len) }
            == -1
        {
            return Err(io::Error::last_os_error().into());
        }
        Ok(())
    }

    fn number(value: &str) -> Result<i32> {
        value
            .parse()
            .map_err(|_| XrayError::Config("invalid custom socket option integer".into()))
    }

    pub(super) fn apply(
        socket: &Socket,
        cfg: &SocketConfig,
        tcp: bool,
        inbound: bool,
    ) -> Result<()> {
        if cfg.Mark != 0 {
            socket.set_mark(cfg.Mark as u32)?;
        }
        if !cfg.Interface.is_empty() && !inbound {
            socket.bind_device(Some(cfg.Interface.as_bytes()))?;
        }
        if tcp {
            if cfg.TFO != 0 {
                let (opt, value) = if inbound {
                    (libc::TCP_FASTOPEN, cfg.TFO.max(0))
                } else {
                    (libc::TCP_FASTOPEN_CONNECT, i32::from(cfg.TFO > 0))
                };
                set(socket, libc::IPPROTO_TCP, opt, &value.to_ne_bytes())?;
            }
            if !cfg.TCPCongestion.is_empty() {
                set(
                    socket,
                    libc::IPPROTO_TCP,
                    libc::TCP_CONGESTION,
                    cfg.TCPCongestion.as_bytes(),
                )?;
            }
            for (opt, value) in [
                (libc::TCP_WINDOW_CLAMP, cfg.TCPWindowClamp),
                (libc::TCP_USER_TIMEOUT, cfg.TCPUserTimeout),
                (libc::TCP_MAXSEG, cfg.TCPMaxSeg),
            ] {
                if value > 0 {
                    set(socket, libc::IPPROTO_TCP, opt, &value.to_ne_bytes())?;
                }
            }
        }
        if cfg.ReceiveOriginalDestAddress && !tcp {
            // Go tries both families and only fails when neither option is accepted.
            let v6 = set(
                socket,
                libc::IPPROTO_IPV6,
                libc::IPV6_RECVORIGDSTADDR,
                &1_i32.to_ne_bytes(),
            );
            let v4 = set(
                socket,
                libc::IPPROTO_IP,
                libc::IP_RECVORIGDSTADDR,
                &1_i32.to_ne_bytes(),
            );
            if let (Err(v6), Err(_)) = (v6, v4) {
                return Err(v6);
            }
        }
        if !cfg.CustomSockopt.is_empty() {
            let network = match (tcp, socket.domain()? == Domain::IPV6) {
                (true, false) => "tcp4",
                (true, true) => "tcp6",
                (false, false) => "udp4",
                (false, true) => "udp6",
            };
            for custom in &cfg.CustomSockopt {
                if (!custom.System.is_empty() && custom.System != "linux")
                    || !network.starts_with(&custom.Network)
                {
                    continue;
                }
                let level = if custom.Level.is_empty() {
                    libc::IPPROTO_TCP
                } else {
                    number(&custom.Level)?
                };
                let opt = number(&custom.Opt)?;
                match custom.Type.as_str() {
                    "int" => set(socket, level, opt, &number(&custom.Value)?.to_ne_bytes())?,
                    "str" => set(socket, level, opt, custom.Value.as_bytes())?,
                    _ => {
                        return Err(XrayError::Config(
                            "custom socket option type must be int or str".into(),
                        ));
                    }
                }
            }
        }
        if cfg.TProxy.eq_ignore_ascii_case("tproxy") || cfg.TProxy.eq_ignore_ascii_case("redirect")
        {
            set(
                socket,
                libc::IPPROTO_IP,
                libc::IP_TRANSPARENT,
                &1_i32.to_ne_bytes(),
            )?;
        }
        Ok(())
    }
}

/// Parse UDP ancillary data for the original destination address.
#[cfg(target_os = "linux")]
pub fn RetrieveOriginalDest(oob: &[u8]) -> Option<SocketAddr> {
    use std::mem::size_of;
    let header = size_of::<libc::cmsghdr>();
    let mut offset = 0;
    while offset + header <= oob.len() {
        // SAFETY: the bounds check above guarantees the header bytes exist; read_unaligned
        // avoids requiring the arbitrary oob byte slice to be aligned.
        let cmsg =
            unsafe { std::ptr::read_unaligned(oob.as_ptr().add(offset).cast::<libc::cmsghdr>()) };
        let len = cmsg.cmsg_len;
        if len < header || offset + len > oob.len() {
            break;
        }
        let data = &oob[offset + header..offset + len];
        if cmsg.cmsg_level == libc::SOL_IP
            && cmsg.cmsg_type == libc::IP_RECVORIGDSTADDR
            && data.len() >= 8
        {
            let port = u16::from_be_bytes([data[2], data[3]]);
            return Some(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(data[4], data[5], data[6], data[7])),
                port,
            ));
        }
        if cmsg.cmsg_level == libc::SOL_IPV6
            && cmsg.cmsg_type == libc::IPV6_RECVORIGDSTADDR
            && data.len() >= 24
        {
            let port = u16::from_be_bytes([data[2], data[3]]);
            let ip = <[u8; 16]>::try_from(&data[8..24]).ok()?;
            return Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), port));
        }
        let align = size_of::<usize>();
        offset += (len + align - 1) & !(align - 1);
    }
    None
}

/// Read the original TCP destination (`SO_ORIGINAL_DST` / `IP6T_SO_ORIGINAL_DST`).
#[cfg(target_os = "linux")]
pub fn GetOriginalDestination(fd: RawFd, ipv6: bool) -> Result<Option<SocketAddr>> {
    let level = if ipv6 {
        libc::IPPROTO_IPV6
    } else {
        libc::IPPROTO_IP
    };
    let option = if ipv6 {
        libc::IP6T_SO_ORIGINAL_DST
    } else {
        libc::SO_ORIGINAL_DST
    };
    let mut buf = [0u8; 64];
    let mut len = buf.len() as libc::socklen_t;
    // SAFETY: buf is writable for len bytes and fd is provided by the caller's live socket.
    if unsafe { libc::getsockopt(fd, level, option, buf.as_mut_ptr().cast(), &mut len) } == -1 {
        return Err(std::io::Error::last_os_error().into());
    }
    if len < 4 {
        return Ok(None);
    }
    let port = u16::from_be_bytes([buf[2], buf[3]]);
    if ipv6 {
        if len < 24 {
            return Ok(None);
        }
        let ip = <[u8; 16]>::try_from(&buf[8..24]).expect("slice length checked above");
        Ok(Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), port)))
    } else {
        if len < 8 {
            return Ok(None);
        }
        Ok(Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7])),
            port,
        )))
    }
}

#[cfg(not(target_os = "linux"))]
pub fn RetrieveOriginalDest(_oob: &[u8]) -> Option<SocketAddr> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_keepalive_and_nodelay() -> Result<()> {
        let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
        let mut cfg = SocketConfig::default();
        apply_sockopt(&socket, &cfg)?;
        assert!(socket.nodelay()? && socket.keepalive()?);
        cfg.tcp_no_delay = Some(false);
        cfg.TCPKeepAliveIdle = -1;
        apply_sockopt(&socket, &cfg)?;
        assert!(!socket.nodelay()? && !socket.keepalive()?);
        cfg.TCPKeepAliveInterval = 10;
        assert!(matches!(
            apply_sockopt(&socket, &cfg),
            Err(XrayError::Config(_))
        ));
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn mark_is_applied_or_reports_missing_capability() -> Result<()> {
        let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
        let cfg = SocketConfig {
            Mark: 1,
            ..Default::default()
        };
        match apply_sockopt(&socket, &cfg) {
            Ok(()) => assert_eq!(socket.mark()?, 1),
            Err(XrayError::Io(e)) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                assert_eq!(socket.mark()?, 0)
            }
            Err(err) => return Err(err),
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn receive_original_dest_address_sets_udp_option() -> Result<()> {
        let cfg = SocketConfig {
            ReceiveOriginalDestAddress: true,
            ..Default::default()
        };
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        apply_sockopt(&socket, &cfg)?;
        let mut value: i32 = 0;
        let mut len = std::mem::size_of::<i32>() as libc::socklen_t;
        // SAFETY: value/len are valid outputs for getsockopt on the live socket.
        let rc = unsafe {
            libc::getsockopt(
                std::os::fd::AsRawFd::as_raw_fd(&socket),
                libc::IPPROTO_IP,
                libc::IP_RECVORIGDSTADDR,
                (&mut value as *mut i32).cast(),
                &mut len,
            )
        };
        assert_eq!(rc, 0);
        assert_eq!(value, 1);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn retrieve_original_dest_parses_cmsg() {
        // cmsghdr (16 bytes on 64-bit) followed by sockaddr_in (16 bytes).
        let mut oob = vec![0u8; std::mem::size_of::<libc::cmsghdr>() + 16];
        let header = std::mem::size_of::<libc::cmsghdr>();
        let data = &mut oob[header..header + 16];
        data[0] = 16;
        data[1] = 2; // AF_INET
        data[2..4].copy_from_slice(&8080u16.to_be_bytes());
        data[4..8].copy_from_slice(&[192, 0, 2, 10]);
        // SAFETY: oob is aligned by malloc? Vec<u8> alignment is 1; write_unaligned avoids UB.
        unsafe {
            std::ptr::write_unaligned(
                oob.as_mut_ptr().cast::<libc::cmsghdr>(),
                libc::cmsghdr {
                    cmsg_len: (header + 16) as _,
                    cmsg_level: libc::SOL_IP,
                    cmsg_type: libc::IP_RECVORIGDSTADDR,
                },
            );
        }
        assert_eq!(
            RetrieveOriginalDest(&oob),
            Some("192.0.2.10:8080".parse().unwrap())
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn custom_options_filter_family_and_protocol() -> Result<()> {
        let cfg = SocketConfig {
            CustomSockopt: vec![xray_config::CustomSockoptConfig {
                Network: "tcp4".into(),
                Type: "int".into(),
                Opt: libc::TCP_NODELAY.to_string(),
                Value: "0".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
        apply_sockopt(&socket, &cfg)?;
        assert!(!socket.nodelay()?);
        let udp = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        apply_sockopt(&udp, &cfg)?;
        assert!(!udp.keepalive()?);
        Ok(())
    }
}
