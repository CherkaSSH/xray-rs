//! TUN device backends: Linux `/dev/net/tun`, injected file descriptors, and interface setup.
use super::Config;
use async_trait::async_trait;
use std::{
    ffi::{CString, c_char, c_int, c_void},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};
use xray_common::{Result, XrayError};

use xray_common::log::{RecordGeneral, Severity};

pub(crate) const PACKET_ROOM: usize = 16;
#[cfg(target_os = "linux")]
const VNET_SIZE: usize = 10;

const CALLER: &str = "proxy/tun";

/// Port of `proxy/tun.Tun`.
#[allow(non_snake_case)]
#[async_trait]
pub trait Tun: Send + Sync + 'static {
    async fn Start(&self) -> Result<()>;
    async fn Close(&self) -> Result<()>;
    fn Name(&self) -> Result<String>;
    fn Index(&self) -> Result<u32>;
    fn MTU(&self) -> usize;
    async fn ReadPacket(&self, b: &mut [u8]) -> Result<usize>;
    async fn WritePacket(&self, header: &[u8], payload: &[u8]) -> Result<()>;
    async fn configure_system_dns(
        &self,
        _enabled: bool,
        _gateway: &[String],
        _inbound_tag: &str,
        _dispatcher: &dyn crate::Dispatcher,
    ) -> Result<()> {
        Ok(())
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use crate::tun::{log_general, log_inner};
    use tokio::io::unix::AsyncFd;

    const IFF_TUN: i16 = 0x0001;
    const IFF_NO_PI: i16 = 0x1000;
    const IFF_VNET_HDR: i16 = 0x4000;
    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
    const TUNGETIFF: libc::c_ulong = 0x8004_54d2;
    const TUNGETVNETHDRSZ: libc::c_ulong = 0x8004_54d7;

    const SIOCGIFFLAGS: libc::c_ulong = 0x8913;
    const SIOCSIFFLAGS: libc::c_ulong = 0x8914;
    const SIOCSIFMTU: libc::c_ulong = 0x8922;

    const NLMSG_ERROR: u16 = 2;
    const NLM_F_REQUEST: u16 = 0x01;
    const NLM_F_ACK: u16 = 0x04;
    const NLM_F_EXCL: u16 = 0x200;
    const NLM_F_CREATE: u16 = 0x400;

    const RTM_NEWADDR: u16 = 20;
    const RTM_DELADDR: u16 = 21;
    const RTM_NEWROUTE: u16 = 24;
    const RTM_DELROUTE: u16 = 25;
    const RTM_NEWRULE: u16 = 32;
    const RTM_DELRULE: u16 = 33;

    const IFA_ADDRESS: u16 = 1;
    const IFA_LOCAL: u16 = 2;

    const RTA_DST: u16 = 1;
    const RTA_OIF: u16 = 4;
    const RTA_PRIORITY: u16 = 6;
    const RTA_TABLE: u16 = 15;

    const FRA_SRC: u16 = 2;
    const FRA_OIFNAME: u16 = 17;
    const FRA_TABLE: u16 = 15;
    const FR_ACT_TO_TBL: u8 = 1;

    const RT_TABLE_MAIN: u32 = 254;
    const RTPROT_BOOT: u8 = 3;
    const RT_SCOPE_LINK: u8 = 253;
    const RTN_UNICAST: u8 = 1;

    #[repr(C)]
    struct IfReq {
        name: [c_char; libc::IFNAMSIZ],
        data: [u8; 24],
    }

    impl IfReq {
        fn new(name: &str) -> Result<Self> {
            let bytes = name.as_bytes();
            if bytes.len() >= libc::IFNAMSIZ || bytes.contains(&0) {
                return Err(XrayError::Config(format!("invalid tun name: {name}")));
            }
            let mut req = Self {
                name: [0; libc::IFNAMSIZ],
                data: [0; 24],
            };
            for (slot, byte) in req.name.iter_mut().zip(bytes) {
                *slot = *byte as c_char;
            }
            Ok(req)
        }

        fn name(&self) -> String {
            let bytes: Vec<u8> = self
                .name
                .iter()
                .take_while(|c| **c != 0)
                .map(|c| *c as u8)
                .collect();
            String::from_utf8_lossy(&bytes).into_owned()
        }

        fn flags(&self) -> i16 {
            i16::from_ne_bytes([self.data[0], self.data[1]])
        }

        fn set_flags(&mut self, flags: i16) {
            self.data[0..2].copy_from_slice(&flags.to_ne_bytes());
        }

        fn set_mtu(&mut self, mtu: i32) {
            self.data[0..4].copy_from_slice(&mtu.to_ne_bytes());
        }
    }

    fn check(ret: c_int, what: &str) -> std::io::Result<()> {
        if ret < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            let _ = what;
            Ok(())
        }
    }

    fn set_nonblocking(fd: RawFd) -> std::io::Result<()> {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let ret = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
        check(ret, "fcntl")
    }

    /// A TUN device backed by a file descriptor. Supports the Linux virtio_net_hdr
    /// prefix that a TUN created with `IFF_VNET_HDR` (or an injected fd) may use.
    pub(super) struct FdTun {
        fd: AsyncFd<OwnedFd>,
        vnet: usize,
        name: String,
        index: u32,
        mtu: usize,
        closed: AtomicBool,
    }

    impl FdTun {
        pub(super) fn new(
            fd: RawFd,
            vnet: usize,
            name: String,
            index: u32,
            mtu: usize,
        ) -> Result<Self> {
            if vnet > PACKET_ROOM {
                return Err(XrayError::Config(format!(
                    "virtio_net_hdr of {vnet} bytes does not fit in packet room"
                )));
            }
            if fd < 0 {
                return Err(XrayError::Config(format!("invalid file descriptor {fd}")));
            }
            set_nonblocking(fd)?;
            let owned = unsafe { OwnedFd::from_raw_fd(fd) };
            // SAFETY: `owned` is kept alive inside the returned `AsyncFd` for
            // its entire lifetime and never replaced.
            let async_fd = unsafe { AsyncFd::register(owned) }.map_err(std::io::Error::from)?;
            Ok(Self {
                fd: async_fd,
                vnet,
                name,
                index,
                mtu,
                closed: AtomicBool::new(false),
            })
        }

        fn raw_fd(&self) -> RawFd {
            self.fd.get_ref().as_raw_fd()
        }

        async fn read_packet(&self, out: &mut [u8]) -> Result<usize> {
            if self.closed.load(Ordering::Acquire) {
                return Err(XrayError::Closed);
            }
            loop {
                let mut guard = self.fd.readable().await?;
                let vnet = self.vnet;
                let fd = self.raw_fd();
                match guard.try_io(|_| read_fd(fd, vnet, out)) {
                    Ok(Ok(0)) => return Err(XrayError::Closed),
                    Ok(Ok(n)) => return Ok(n),
                    Ok(Err(err)) => return Err(err.into()),
                    Err(_would_block) => continue,
                }
            }
        }

        async fn write_packet(&self, header: &[u8], payload: &[u8]) -> Result<()> {
            if self.closed.load(Ordering::Acquire) {
                return Err(XrayError::Closed);
            }
            loop {
                let mut guard = self.fd.writable().await?;
                let vnet = self.vnet;
                let fd = self.raw_fd();
                match guard.try_io(|_| write_fd(fd, vnet, header, payload)) {
                    Ok(Ok(())) => return Ok(()),
                    Ok(Err(err)) => return Err(err.into()),
                    Err(_would_block) => continue,
                }
            }
        }
    }

    fn read_fd(fd: RawFd, vnet: usize, out: &mut [u8]) -> std::io::Result<usize> {
        let mut header = [0u8; PACKET_ROOM];
        let mut iovs = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        }; 2];
        let mut count = 0;
        if vnet > 0 {
            iovs[0] = libc::iovec {
                iov_base: header.as_mut_ptr().cast::<c_void>(),
                iov_len: vnet,
            };
            count = 1;
        }
        iovs[count] = libc::iovec {
            iov_base: out.as_mut_ptr().cast::<c_void>(),
            iov_len: out.len(),
        };
        count += 1;
        loop {
            let n = unsafe { libc::readv(fd, iovs.as_ptr(), count as c_int) };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            let n = n as usize;
            return Ok(n.saturating_sub(vnet));
        }
    }

    fn write_fd(fd: RawFd, vnet: usize, header: &[u8], payload: &[u8]) -> std::io::Result<()> {
        let zeros = [0u8; PACKET_ROOM];
        let mut iovs = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        }; 3];
        let mut count = 0;
        if vnet > 0 {
            iovs[count] = libc::iovec {
                iov_base: zeros.as_ptr() as *mut c_void,
                iov_len: vnet,
            };
            count += 1;
        }
        if !header.is_empty() {
            iovs[count] = libc::iovec {
                iov_base: header.as_ptr() as *mut c_void,
                iov_len: header.len(),
            };
            count += 1;
        }
        if !payload.is_empty() {
            iovs[count] = libc::iovec {
                iov_base: payload.as_ptr() as *mut c_void,
                iov_len: payload.len(),
            };
            count += 1;
        }
        let total = vnet + header.len() + payload.len();
        loop {
            let n = unsafe { libc::writev(fd, iovs.as_ptr(), count as c_int) };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if n as usize != total {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "short tun write",
                ));
            }
            return Ok(());
        }
    }

    #[async_trait]
    impl Tun for FdTun {
        async fn Start(&self) -> Result<()> {
            Ok(())
        }

        async fn Close(&self) -> Result<()> {
            if !self.closed.swap(true, Ordering::AcqRel) {
                unsafe {
                    libc::shutdown(self.raw_fd(), libc::SHUT_RDWR);
                }
            }
            Ok(())
        }

        fn Name(&self) -> Result<String> {
            Ok(self.name.clone())
        }

        fn Index(&self) -> Result<u32> {
            Ok(self.index)
        }

        fn MTU(&self) -> usize {
            self.mtu
        }

        async fn ReadPacket(&self, b: &mut [u8]) -> Result<usize> {
            self.read_packet(b).await
        }

        async fn WritePacket(&self, header: &[u8], payload: &[u8]) -> Result<()> {
            self.write_packet(header, payload).await
        }
    }

    /// Creates a `Tun` from an already-open TUN file descriptor (tests and `xray.tun.fd`).
    pub fn from_fd(fd: RawFd, vnet: usize) -> Result<Arc<dyn Tun>> {
        Ok(Arc::new(FdTun::new(fd, vnet, "tun".into(), 0, 1500)?))
    }

    fn env_flag(name: &str, alt: &str) -> Option<String> {
        std::env::var(name)
            .ok()
            .or_else(|| std::env::var(alt).ok())
            .filter(|s| !s.is_empty())
    }

    /// The `xray.tun.fd` / `XRAY_TUN_FD` environment flag.
    pub(super) fn fd_from_env(expected_name: &str) -> Result<Option<FdTun>> {
        let Some(value) = env_flag("xray.tun.fd", "XRAY_TUN_FD") else {
            return Ok(None);
        };
        let key = "xray.tun.fd";
        let fd = value
            .parse::<RawFd>()
            .map_err(|e| XrayError::Config(format!("{CALLER}: invalid {key} > {e}")))?;
        if fd < 3 {
            return Err(XrayError::Config(format!(
                "{CALLER}: invalid {key}: file descriptor must be >= 3"
            )));
        }
        let mut req = IfReq::new("")?;
        if unsafe { libc::ioctl(fd, TUNGETIFF as _, &mut req) } < 0 {
            let err = std::io::Error::last_os_error();
            return Err(XrayError::Config(format!("{CALLER}: {err}")));
        }
        let flags = req.flags();
        if flags & IFF_TUN == 0 {
            return Err(XrayError::Config(format!(
                "{CALLER}: invalid {key}: file descriptor is not a TUN device"
            )));
        }
        if flags & IFF_NO_PI == 0 {
            return Err(XrayError::Config(format!(
                "{CALLER}: invalid {key}: TUN device must use IFF_NO_PI"
            )));
        }
        let vnet = if flags & IFF_VNET_HDR != 0 {
            let mut size: c_int = 0;
            if unsafe { libc::ioctl(fd, TUNGETVNETHDRSZ as _, &mut size) } < 0
                || size < VNET_SIZE as c_int
                || size as usize > PACKET_ROOM
            {
                return Err(XrayError::Config(format!(
                    "{CALLER}: invalid {key}: virtio_net_hdr of {size} bytes"
                )));
            }
            size as usize
        } else {
            0
        };
        let actual_name = req.name();
        if !expected_name.is_empty() && actual_name != expected_name {
            return Err(XrayError::Config(format!(
                "{CALLER}: invalid {key}: TUN device name {actual_name} does not match configured name {expected_name}"
            )));
        }
        set_nonblocking(fd).map_err(|e| XrayError::Config(format!("{CALLER}: {e}")))?;
        let index = ifindex(&actual_name).unwrap_or(0);
        Ok(Some(FdTun::new(fd, vnet, actual_name, index, 1500)?))
    }

    /// Checks whether the current process holds `CAP_NET_ADMIN`.
    pub fn KernelTunSupported() -> std::result::Result<bool, String> {
        let status = std::fs::read_to_string("/proc/self/status")
            .map_err(|e| format!("failed to get capabilities: {e}"))?;
        let value = status
            .lines()
            .find_map(|line| line.strip_prefix("CapEff:"))
            .ok_or_else(|| "failed to get capabilities: CapEff missing".to_owned())?
            .trim();
        let caps = u64::from_str_radix(value, 16)
            .map_err(|e| format!("failed to get capabilities: {e}"))?;
        const CAP_NET_ADMIN: u64 = 12;
        Ok(caps & (1 << CAP_NET_ADMIN) != 0)
    }

    pub(super) fn has_net_admin() -> bool {
        KernelTunSupported().unwrap_or(false)
    }

    fn open_tun(name: &str) -> Result<(FdTun, String, u32, bool)> {
        let path = CString::new("/dev/net/tun").expect("static path");
        let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(XrayError::Io(std::io::Error::last_os_error()));
        }
        let mut req = IfReq::new(name)?;
        req.set_flags(IFF_TUN | IFF_NO_PI);
        if unsafe { libc::ioctl(fd, TUNSETIFF as _, &mut req) } < 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(XrayError::Io(err));
        }
        let actual = req.name();
        let actual = if actual.is_empty() {
            name.to_owned()
        } else {
            actual
        };
        set_nonblocking(fd)?;
        let index = ifindex(&actual)?;
        let tun = FdTun::new(fd, 0, actual.clone(), index, 1500)?;
        Ok((tun, actual, index, true))
    }

    pub(super) fn ifindex(name: &str) -> Result<u32> {
        let cname =
            CString::new(name).map_err(|_| XrayError::Config("invalid interface name".into()))?;
        let index = unsafe { libc::if_nametoindex(cname.as_ptr()) };
        if index == 0 {
            return Err(XrayError::Io(std::io::Error::last_os_error()));
        }
        Ok(index)
    }

    fn ctl_socket() -> std::io::Result<RawFd> {
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(fd)
        }
    }

    fn set_mtu(name: &str, mtu: usize) -> Result<()> {
        let fd = ctl_socket()?;
        let mut req = IfReq::new(name)?;
        req.set_mtu(mtu as i32);
        let result = unsafe { libc::ioctl(fd, SIOCSIFMTU as _, &mut req) };
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        if result < 0 {
            Err(XrayError::Io(err))
        } else {
            Ok(())
        }
    }

    fn set_link_up(name: &str) -> Result<()> {
        let fd = ctl_socket()?;
        let mut req = IfReq::new(name)?;
        if unsafe { libc::ioctl(fd, SIOCGIFFLAGS as _, &mut req) } < 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(XrayError::Io(err));
        }
        req.set_flags(req.flags() | libc::IFF_UP as i16);
        let result = unsafe { libc::ioctl(fd, SIOCSIFFLAGS as _, &mut req) };
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        if result < 0 {
            Err(XrayError::Io(err))
        } else {
            Ok(())
        }
    }

    fn set_link_down(name: &str) {
        if let Ok(fd) = ctl_socket() {
            if let Ok(mut req) = IfReq::new(name)
                && unsafe { libc::ioctl(fd, SIOCGIFFLAGS as _, &mut req) } >= 0
            {
                req.set_flags(req.flags() & !(libc::IFF_UP as i16));
                unsafe { libc::ioctl(fd, SIOCSIFFLAGS as _, &mut req) };
            }
            unsafe { libc::close(fd) };
        }
    }

    fn push_attr(buf: &mut Vec<u8>, kind: u16, data: &[u8]) {
        let len = 4 + data.len();
        buf.extend_from_slice(&(len as u16).to_ne_bytes());
        buf.extend_from_slice(&kind.to_ne_bytes());
        buf.extend_from_slice(data);
        while !buf.len().is_multiple_of(4) {
            buf.push(0);
        }
    }

    struct Netlink {
        fd: RawFd,
        seq: u32,
    }

    impl Netlink {
        fn open() -> std::io::Result<Self> {
            let fd = unsafe {
                libc::socket(
                    libc::AF_NETLINK,
                    libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                    libc::NETLINK_ROUTE,
                )
            };
            if fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let timeout = libc::timeval {
                tv_sec: 2,
                tv_usec: 0,
            };
            unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_RCVTIMEO,
                    (&timeout as *const libc::timeval).cast(),
                    std::mem::size_of::<libc::timeval>() as libc::socklen_t,
                );
            }
            let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            addr.nl_family = libc::AF_NETLINK as u16;
            let ret = unsafe {
                libc::bind(
                    fd,
                    (&addr as *const libc::sockaddr_nl).cast(),
                    std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                )
            };
            if ret < 0 {
                let err = std::io::Error::last_os_error();
                unsafe { libc::close(fd) };
                return Err(err);
            }
            Ok(Self { fd, seq: 0 })
        }

        fn call(&mut self, ty: u16, flags: u16, payload: &[u8]) -> std::io::Result<()> {
            self.seq = self.seq.wrapping_add(1);
            let len = 16 + payload.len();
            let mut msg = Vec::with_capacity(len + 4);
            msg.extend_from_slice(&(len as u32).to_ne_bytes());
            msg.extend_from_slice(&ty.to_ne_bytes());
            msg.extend_from_slice(&(NLM_F_REQUEST | NLM_F_ACK | flags).to_ne_bytes());
            msg.extend_from_slice(&self.seq.to_ne_bytes());
            msg.extend_from_slice(&0u32.to_ne_bytes());
            msg.extend_from_slice(payload);
            let sent = unsafe { libc::send(self.fd, msg.as_ptr().cast(), msg.len(), 0) };
            if sent < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let mut buf = [0u8; 4096];
            loop {
                let n = unsafe { libc::recv(self.fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
                if n < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }
                let n = n as usize;
                let mut off = 0;
                while off + 16 <= n {
                    let len = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
                    if len < 16 || off + len > n {
                        break;
                    }
                    let ty = u16::from_ne_bytes(buf[off + 4..off + 6].try_into().unwrap());
                    let seq = u32::from_ne_bytes(buf[off + 8..off + 12].try_into().unwrap());
                    if seq == self.seq && ty == NLMSG_ERROR && len >= 20 {
                        let err = i32::from_ne_bytes(buf[off + 16..off + 20].try_into().unwrap());
                        if err == 0 {
                            return Ok(());
                        }
                        return Err(std::io::Error::from_raw_os_error(-err));
                    }
                    off += (len + 3) & !3;
                }
            }
        }
    }

    impl Drop for Netlink {
        fn drop(&mut self) {
            unsafe { libc::close(self.fd) };
        }
    }

    fn addr_payload(ifindex: u32, addr: IpAddr, prefix: u8) -> Vec<u8> {
        let family = if addr.is_ipv4() {
            libc::AF_INET as u8
        } else {
            libc::AF_INET6 as u8
        };
        let mut p = vec![family, prefix, 0, 0];
        p.extend_from_slice(&ifindex.to_ne_bytes());
        let bytes = match addr {
            IpAddr::V4(v) => v.octets().to_vec(),
            IpAddr::V6(v) => v.octets().to_vec(),
        };
        push_attr(&mut p, IFA_ADDRESS, &bytes);
        push_attr(&mut p, IFA_LOCAL, &bytes);
        p
    }

    pub(super) fn add_interface_address(
        ifindex: u32,
        addr: IpAddr,
        prefix: u8,
        add: bool,
    ) -> Result<()> {
        let mut nl = Netlink::open()?;
        let ty = if add { RTM_NEWADDR } else { RTM_DELADDR };
        let flags = if add { NLM_F_CREATE | NLM_F_EXCL } else { 0 };
        nl.call(ty, flags, &addr_payload(ifindex, addr, prefix))?;
        Ok(())
    }

    fn route_payload(
        ifindex: u32,
        dst: Option<(IpAddr, u8)>,
        table: u32,
        priority: u32,
    ) -> Vec<u8> {
        let family = match dst {
            Some((IpAddr::V4(_), _)) | None => libc::AF_INET as u8,
            Some((IpAddr::V6(_), _)) => libc::AF_INET6 as u8,
        };
        let family = match dst {
            Some((addr, _)) if addr.is_ipv6() => libc::AF_INET6 as u8,
            _ => family,
        };
        let dst_len = dst.map_or(0, |(_, len)| len);
        let mut p = Vec::new();
        p.push(family);
        p.push(dst_len);
        p.push(0);
        p.push(0);
        p.push(if table <= 255 { table as u8 } else { 0 });
        p.push(RTPROT_BOOT);
        p.push(RT_SCOPE_LINK);
        p.push(RTN_UNICAST);
        p.extend_from_slice(&0u32.to_ne_bytes());
        if let Some((addr, len)) = dst
            && len > 0
        {
            let bytes = match addr {
                IpAddr::V4(v) => v.octets().to_vec(),
                IpAddr::V6(v) => v.octets().to_vec(),
            };
            push_attr(&mut p, RTA_DST, &bytes);
        }
        push_attr(&mut p, RTA_OIF, &ifindex.to_ne_bytes());
        push_attr(&mut p, RTA_PRIORITY, &priority.to_ne_bytes());
        if table > 255 {
            push_attr(&mut p, RTA_TABLE, &table.to_ne_bytes());
        }
        p
    }

    pub(super) fn add_route(
        ifindex: u32,
        dst: Option<(IpAddr, u8)>,
        table: u32,
        priority: u32,
    ) -> Result<()> {
        let mut nl = Netlink::open()?;
        nl.call(
            RTM_NEWROUTE,
            NLM_F_CREATE | NLM_F_EXCL,
            &route_payload(ifindex, dst, table, priority),
        )?;
        Ok(())
    }

    pub(super) fn del_route(
        ifindex: u32,
        dst: Option<(IpAddr, u8)>,
        table: u32,
        priority: u32,
    ) -> Result<()> {
        let mut nl = Netlink::open()?;
        nl.call(
            RTM_DELROUTE,
            0,
            &route_payload(ifindex, dst, table, priority),
        )?;
        Ok(())
    }

    fn rule_payload(
        family: u8,
        src: Option<(IpAddr, u8)>,
        oif: Option<&str>,
        table: u32,
    ) -> Vec<u8> {
        let mut p = Vec::new();
        p.push(family);
        p.push(0);
        p.push(src.map_or(0, |(_, len)| len));
        p.push(0);
        p.push(if table <= 255 { table as u8 } else { 0 });
        p.push(0);
        p.push(0);
        p.push(FR_ACT_TO_TBL);
        p.extend_from_slice(&0u32.to_ne_bytes());
        if let Some((addr, _)) = src {
            let bytes = match addr {
                IpAddr::V4(v) => v.octets().to_vec(),
                IpAddr::V6(v) => v.octets().to_vec(),
            };
            push_attr(&mut p, FRA_SRC, &bytes);
        }
        if let Some(name) = oif {
            let mut bytes = name.as_bytes().to_vec();
            bytes.push(0);
            push_attr(&mut p, FRA_OIFNAME, &bytes);
        }
        if table > 255 {
            push_attr(&mut p, FRA_TABLE, &table.to_ne_bytes());
        }
        p
    }

    pub(super) fn add_rule(
        family: u8,
        src: Option<(IpAddr, u8)>,
        oif: Option<&str>,
        table: u32,
    ) -> Result<()> {
        let mut nl = Netlink::open()?;
        nl.call(
            RTM_NEWRULE,
            NLM_F_CREATE | NLM_F_EXCL,
            &rule_payload(family, src, oif, table),
        )?;
        Ok(())
    }

    pub(super) fn del_rule(
        family: u8,
        src: Option<(IpAddr, u8)>,
        oif: Option<&str>,
        table: u32,
    ) -> Result<()> {
        let mut nl = Netlink::open()?;
        nl.call(RTM_DELRULE, 0, &rule_payload(family, src, oif, table))?;
        Ok(())
    }

    pub(super) fn system_dns_addrs(gateway: &[String]) -> Option<(IpAddr, IpAddr)> {
        let mut first6 = None;
        for entry in gateway {
            let Ok((addr, _)) = parse_ip_prefix(entry) else {
                continue;
            };
            match addr {
                IpAddr::V4(v4) => {
                    let next = u32::from(v4).checked_add(1)?;
                    return Some((IpAddr::V4(v4), IpAddr::V4(Ipv4Addr::from(next))));
                }
                IpAddr::V6(v6) if first6.is_none() => {
                    let next = u128::from(v6).checked_add(1)?;
                    first6 = Some((IpAddr::V6(v6), IpAddr::V6(Ipv6Addr::from(next))));
                }
                IpAddr::V6(_) => {}
            }
        }
        first6
    }

    fn run_resolvectl(action: &str, iface: &str, extra: &[&str]) -> Result<()> {
        let output = std::process::Command::new("resolvectl")
            .arg(action)
            .arg(iface)
            .args(extra)
            .output()
            .map_err(|e| XrayError::Config(format!("resolvectl {action} failed > {e}")))?;
        if !output.status.success() {
            let detail = String::from_utf8_lossy(&output.stderr);
            let detail = detail.trim();
            return Err(XrayError::Config(if detail.is_empty() {
                format!("resolvectl {action} failed > exit {}", output.status)
            } else {
                format!("resolvectl {action} failed > {detail}")
            }));
        }
        Ok(())
    }

    pub(super) struct LinuxTun {
        fd: FdTun,
        name: String,
        index: u32,
        owns_tun: bool,
        addresses: Mutex<Vec<(IpAddr, u8)>>,
        routes: Mutex<Vec<(IpAddr, u8)>>,
        system_dns: Mutex<(bool, bool)>,
    }

    impl LinuxTun {
        pub(super) fn new(fd: FdTun, name: String, index: u32, owns_tun: bool) -> Self {
            Self {
                fd,
                name,
                index,
                owns_tun,
                addresses: Mutex::new(Vec::new()),
                routes: Mutex::new(Vec::new()),
                system_dns: Mutex::new((false, false)),
            }
        }

        fn revert_system_dns(&self) -> Result<()> {
            let res = run_resolvectl("revert", &self.name, &[]);
            let mut state = self.system_dns.lock().expect("system dns lock");
            state.1 = res.is_err();
            if res.is_ok() {
                state.0 = false;
            }
            res
        }

        fn rollback_system_dns(&self, cause: XrayError) -> XrayError {
            if let Err(revert_err) = run_resolvectl("revert", &self.name, &[]) {
                self.system_dns.lock().expect("system dns lock").1 = true;
                return XrayError::Config(format!(
                    "revert failed, per-link DNS settings may remain > {revert_err}; {cause}"
                ));
            }
            cause
        }

        fn unset_system_dns(&self) {
            let (set, dirty) = *self.system_dns.lock().expect("system dns lock");
            if !set && !dirty {
                return;
            }
            if self.name.is_empty() {
                *self.system_dns.lock().expect("system dns lock") = (false, false);
                return;
            }
            if let Err(err) = self.revert_system_dns() {
                log_inner(
                    Severity::Info,
                    "[tun] failed to revert system DNS; per-link settings may remain until revert succeeds",
                    err,
                );
            }
        }

        fn configure(&self, config: &Config) -> Result<()> {
            if !self.owns_tun {
                return Ok(());
            }
            if !has_net_admin() {
                return Ok(());
            }
            // Create the interface's addresses first, then routes, so a
            // partial setup can be rolled back in reverse order.
            let mut added = Vec::new();
            for address in &config.gateway {
                let (addr, prefix) = parse_ip_prefix(address)?;
                if let Err(err) = add_interface_address(self.index, addr, prefix, true) {
                    for (addr, prefix) in added.into_iter().rev() {
                        let _ = add_interface_address(self.index, addr, prefix, false);
                    }
                    return Err(err);
                }
                added.push((addr, prefix));
            }
            *self.addresses.lock().expect("address lock") = added;
            // Bring the link up before installing routes; Linux rejects routes on a down device.
            if let Err(err) = set_link_up(&self.name) {
                self.teardown_addresses();
                return Err(err);
            }
            let mut added_routes = Vec::new();
            for cidr in &config.auto_system_routing_table {
                let (addr, prefix) = parse_ip_prefix(cidr)?;
                let masked = mask_ip(addr, prefix);
                if let Err(err) = add_route(self.index, Some((masked, prefix)), RT_TABLE_MAIN, 1) {
                    for (addr, prefix) in added_routes.into_iter().rev() {
                        let _ = del_route(self.index, Some((addr, prefix)), RT_TABLE_MAIN, 1);
                    }
                    set_link_down(&self.name);
                    self.teardown_addresses();
                    return Err(err);
                }
                added_routes.push((masked, prefix));
            }
            *self.routes.lock().expect("route lock") = added_routes;
            Ok(())
        }

        fn teardown_addresses(&self) {
            let addrs = std::mem::take(&mut *self.addresses.lock().expect("address lock"));
            for (addr, prefix) in addrs.into_iter().rev() {
                let _ = add_interface_address(self.index, addr, prefix, false);
            }
        }

        fn teardown_routes(&self) {
            let routes = std::mem::take(&mut *self.routes.lock().expect("route lock"));
            for (addr, prefix) in routes.into_iter().rev() {
                let _ = del_route(self.index, Some((addr, prefix)), RT_TABLE_MAIN, 1);
            }
        }
    }

    #[async_trait]
    impl Tun for LinuxTun {
        async fn Start(&self) -> Result<()> {
            Ok(())
        }

        async fn Close(&self) -> Result<()> {
            self.unset_system_dns();
            self.teardown_routes();
            self.teardown_addresses();
            if self.owns_tun {
                set_link_down(&self.name);
            }
            self.fd.Close().await
        }

        async fn configure_system_dns(
            &self,
            enabled: bool,
            gateway: &[String],
            inbound_tag: &str,
            dispatcher: &dyn crate::Dispatcher,
        ) -> Result<()> {
            if !enabled {
                return Ok(());
            }
            let (set, dirty) = *self.system_dns.lock().expect("system dns lock");
            if set {
                return Ok(());
            }
            if dirty {
                self.revert_system_dns().map_err(|err| {
                    XrayError::Config(format!("previous system DNS revert still failing > {err}"))
                })?;
            }
            let Some((source, dns_ip)) = system_dns_addrs(gateway) else {
                return Err(XrayError::Config(
                    "no gateway, cannot derive a system DNS address".into(),
                ));
            };
            if self.name.is_empty() {
                return Err(XrayError::Config("interface not available".into()));
            }
            dispatcher
                .verify_dns_routing(inbound_tag, source, dns_ip)
                .await
                .map_err(|err| XrayError::Config(format!("no DNS path at {dns_ip}:53 > {err}")))?;
            let dns_str = dns_ip.to_string();
            run_resolvectl("dns", &self.name, &[&dns_str])?;
            if let Err(err) = run_resolvectl("domain", &self.name, &["~."]) {
                return Err(self.rollback_system_dns(err));
            }
            if let Err(err) = run_resolvectl("default-route", &self.name, &["true"]) {
                return Err(self.rollback_system_dns(err));
            }
            self.system_dns.lock().expect("system dns lock").0 = true;
            log_general(
                Severity::Info,
                &format!("[tun] system DNS set to {dns_str} on {}", self.name),
            );
            Ok(())
        }

        fn Name(&self) -> Result<String> {
            Ok(self.name.clone())
        }

        fn Index(&self) -> Result<u32> {
            Ok(self.index)
        }

        fn MTU(&self) -> usize {
            self.fd.MTU()
        }

        async fn ReadPacket(&self, b: &mut [u8]) -> Result<usize> {
            self.fd.ReadPacket(b).await
        }

        async fn WritePacket(&self, header: &[u8], payload: &[u8]) -> Result<()> {
            self.fd.WritePacket(header, payload).await
        }
    }

    pub(super) fn open_named_tun(name: &str, mtu: usize) -> Result<LinuxTun> {
        let (mut fd, actual, index, owns) = open_tun(name)?;
        set_mtu(&actual, mtu)?;
        fd.mtu = mtu;
        Ok(LinuxTun::new(fd, actual, index, owns))
    }

    pub(super) fn configure_device(tun: &LinuxTun, config: &Config) -> Result<()> {
        tun.configure(config)
    }

    pub(super) fn parse_ip_prefix(input: &str) -> Result<(IpAddr, u8)> {
        if let Ok(prefix) = input.parse::<ipnet::IpNet>() {
            return Ok((prefix.addr(), prefix.prefix_len()));
        }
        let addr = input
            .parse::<IpAddr>()
            .map_err(|e| XrayError::Config(format!("invalid interface address {input} > {e}")))?;
        Ok((addr, if addr.is_ipv4() { 32 } else { 128 }))
    }

    pub(super) fn mask_ip(addr: IpAddr, prefix: u8) -> IpAddr {
        match addr {
            IpAddr::V4(v) => {
                let raw = u32::from(v);
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - u32::from(prefix.min(32)))
                };
                IpAddr::V4(Ipv4Addr::from(raw & mask))
            }
            IpAddr::V6(v) => {
                let raw = u128::from(v);
                let mask = if prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - u32::from(prefix.min(128)))
                };
                IpAddr::V6(Ipv6Addr::from(raw & mask))
            }
        }
    }

    /// Creates a kernel TUN device for the WireGuard client (`noKernelTun == false`).
    pub(super) struct KernelTun {
        fd: FdTun,
        name: String,
        index: u32,
        addresses: Vec<(IpAddr, u8)>,
        route: Option<u32>,
        rules: Vec<(IpAddr, u8)>,
    }

    #[async_trait]
    impl Tun for KernelTun {
        async fn Start(&self) -> Result<()> {
            Ok(())
        }

        async fn Close(&self) -> Result<()> {
            if let Some(table) = self.route {
                for (addr, prefix) in &self.rules {
                    let _ = del_rule(libc::AF_INET6 as u8, Some((*addr, *prefix)), None, table);
                }
                if !self.rules.is_empty() {
                    let _ = del_rule(libc::AF_INET6 as u8, None, Some(&self.name), table);
                }
                let dst = (IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0u8);
                let _ = del_route(self.index, Some(dst), table, 0);
            }
            for (addr, prefix) in &self.addresses {
                let _ = add_interface_address(self.index, *addr, *prefix, false);
            }
            set_link_down(&self.name);
            self.fd.Close().await
        }

        fn Name(&self) -> Result<String> {
            Ok(self.name.clone())
        }

        fn Index(&self) -> Result<u32> {
            Ok(self.index)
        }

        fn MTU(&self) -> usize {
            self.fd.MTU()
        }

        async fn ReadPacket(&self, b: &mut [u8]) -> Result<usize> {
            self.fd.ReadPacket(b).await
        }

        async fn WritePacket(&self, header: &[u8], payload: &[u8]) -> Result<()> {
            self.fd.WritePacket(header, payload).await
        }
    }

    static NEXT_TABLE_INDEX: std::sync::atomic::AtomicU32 =
        std::sync::atomic::AtomicU32::new(10230);

    pub fn CalculateInterfaceName(prefix: &str) -> String {
        let mut index = 0u32;
        if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if let Some(rest) = name.strip_prefix(prefix)
                    && let Ok(value) = rest.parse::<u16>()
                {
                    index = u32::from(value) + 1;
                }
            }
        }
        format!("{prefix}{index}")
    }

    fn write_sysctl_zero(path: &str) -> Result<()> {
        if !std::path::Path::new(path).exists() {
            return Ok(());
        }
        std::fs::write(path, b"0").map_err(XrayError::Io)
    }

    pub(super) fn create_kernel_tun(
        name: &str,
        local_addresses: &[IpAddr],
        mtu: usize,
    ) -> Result<KernelTun> {
        let has_v4 = local_addresses.iter().any(|ip| ip.is_ipv4());
        let has_v6 = local_addresses.iter().any(|ip| ip.is_ipv6());
        if has_v4 {
            write_sysctl_zero("/proc/sys/net/ipv4/conf/all/rp_filter")?;
        }
        if has_v6 {
            write_sysctl_zero("/proc/sys/net/ipv6/conf/all/disable_ipv6")?;
            write_sysctl_zero("/proc/sys/net/ipv6/conf/all/rp_filter")?;
        }
        let (mut fd, actual, index, _owns) = open_tun(name)?;
        if has_v4 {
            write_sysctl_zero(&format!("/proc/sys/net/ipv4/conf/{actual}/rp_filter"))?;
        }
        if has_v6 {
            write_sysctl_zero(&format!("/proc/sys/net/ipv6/conf/{actual}/rp_filter"))?;
        }
        set_mtu(&actual, mtu)?;
        fd.mtu = mtu;
        let mut addresses = Vec::new();
        for ip in local_addresses {
            let prefix = if ip.is_ipv4() { 32 } else { 128 };
            if let Err(err) = add_interface_address(index, *ip, prefix, true) {
                for (addr, prefix) in addresses.into_iter().rev() {
                    let _ = add_interface_address(index, addr, prefix, false);
                }
                return Err(err);
            }
            addresses.push((*ip, prefix));
        }
        if let Err(err) = set_link_up(&actual) {
            for (addr, prefix) in addresses.iter().rev() {
                let _ = add_interface_address(index, *addr, *prefix, false);
            }
            return Err(err);
        }
        // IPv6 traffic has to be steered into a dedicated table through rules
        // as upstream does; IPv4 sockets are bound with SO_BINDTODEVICE.
        let v6: Vec<(IpAddr, u8)> = addresses
            .iter()
            .copied()
            .filter(|(ip, _)| ip.is_ipv6())
            .collect();
        let mut route = None;
        let mut rules = Vec::new();
        if !v6.is_empty() {
            let table = NEXT_TABLE_INDEX.fetch_add(1, Ordering::AcqRel);
            RecordGeneral(
                Severity::Info,
                None,
                "proxy/wireguard",
                &format!("allocate new ipv6 table index: {table}"),
            );
            let dst = (IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0u8);
            if let Err(err) = add_route(index, Some(dst), table, 0) {
                set_link_down(&actual);
                for (addr, prefix) in addresses.iter().rev() {
                    let _ = add_interface_address(index, *addr, *prefix, false);
                }
                return Err(err);
            }
            route = Some(table);
            for (addr, prefix) in &v6 {
                if let Err(err) =
                    add_rule(libc::AF_INET6 as u8, Some((*addr, *prefix)), None, table)
                {
                    for (a, p) in rules.iter().rev() {
                        let _ = del_rule(libc::AF_INET6 as u8, Some((*a, *p)), None, table);
                    }
                    let _ = del_route(index, Some(dst), table, 0);
                    set_link_down(&actual);
                    for (a, p) in addresses.iter().rev() {
                        let _ = add_interface_address(index, *a, *p, false);
                    }
                    return Err(err);
                }
                rules.push((*addr, *prefix));
            }
            if let Err(err) = add_rule(libc::AF_INET6 as u8, None, Some(&actual), table) {
                for (a, p) in rules.iter().rev() {
                    let _ = del_rule(libc::AF_INET6 as u8, Some((*a, *p)), None, table);
                }
                let _ = del_route(index, Some(dst), table, 0);
                set_link_down(&actual);
                for (a, p) in addresses.iter().rev() {
                    let _ = add_interface_address(index, *a, *p, false);
                }
                return Err(err);
            }
        }
        Ok(KernelTun {
            fd,
            name: actual,
            index,
            addresses,
            route,
            rules,
        })
    }

    pub(super) fn bind_to_device(fd: RawFd, interface: &str) -> std::io::Result<()> {
        let name = CString::new(interface).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid interface")
        })?;
        let ret = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                name.as_ptr().cast(),
                name.as_bytes().len() as libc::socklen_t,
            )
        };
        if ret < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

#[cfg(target_os = "linux")]
pub use imp::from_fd;
#[cfg(target_os = "linux")]
pub(crate) use imp::{CalculateInterfaceName, KernelTunSupported};

/// Opens the configured TUN: first an fd handed over by `xray.tun.fd`, then `/dev/net/tun`.
pub(super) fn new_tun(config: &Config) -> Result<Arc<dyn Tun>> {
    #[cfg(target_os = "linux")]
    {
        if let Some(fd) = imp::fd_from_env(&config.name)? {
            let name = fd.Name()?;
            let index = fd.Index()?;
            let tun = imp::LinuxTun::new(fd, name, index, false);
            return Ok(Arc::new(tun));
        }
        let tun = imp::open_named_tun(&config.name, config.mtu)?;
        imp::configure_device(&tun, config)?;
        Ok(Arc::new(tun))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = config;
        Err(XrayError::Unsupported(
            "Tun is not supported on your platform".into(),
        ))
    }
}

/// Unix fd helper for callers that need to read TUN packets from a non-Linux stub or tests.
#[cfg(not(target_os = "linux"))]
pub fn from_fd(_fd: RawFd, _vnet: usize) -> Result<Arc<dyn Tun>> {
    Err(XrayError::Unsupported(
        "Tun is not supported on your platform".into(),
    ))
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn KernelTunSupported() -> std::result::Result<bool, String> {
    Ok(false)
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn CalculateInterfaceName(prefix: &str) -> String {
    format!("{prefix}0")
}

#[cfg(target_os = "linux")]
pub(crate) fn create_wireguard_kernel_tun(
    name: &str,
    addrs: &[IpAddr],
    mtu: usize,
) -> Result<Arc<dyn Tun>> {
    Ok(Arc::new(imp::create_kernel_tun(name, addrs, mtu)?))
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn create_wireguard_kernel_tun(
    _name: &str,
    _addrs: &[IpAddr],
    _mtu: usize,
) -> Result<Arc<dyn Tun>> {
    Err(XrayError::Unsupported(
        "Tun is not supported on your platform".into(),
    ))
}

#[cfg(target_os = "linux")]
pub(crate) fn bind_socket_to_device(fd: RawFd, interface: &str) -> std::io::Result<()> {
    imp::bind_to_device(fd, interface)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::{os::fd::FromRawFd, time::Duration};

    fn socketpair() -> (i32, i32) {
        let mut fds = [0; 2];
        let ret = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        };
        assert_eq!(ret, 0, "socketpair: {}", std::io::Error::last_os_error());
        (fds[0], fds[1])
    }

    async fn read_peer(fd: i32, len: usize) -> Vec<u8> {
        let mut buf = vec![0u8; len];
        loop {
            let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n >= 0 {
                buf.truncate(n as usize);
                return buf;
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    #[tokio::test]
    async fn fd_tun_strips_and_adds_vnet_header() {
        let (fd, peer) = socketpair();
        let vnet = 10usize;
        let tun = from_fd(fd, vnet).unwrap();
        let mut msg = vec![0xeeu8; vnet];
        msg.extend_from_slice(b"packet");
        assert_eq!(
            unsafe { libc::write(peer, msg.as_ptr().cast(), msg.len()) },
            msg.len() as isize
        );
        let mut out = [0u8; 64];
        let n = tun.ReadPacket(&mut out).await.unwrap();
        assert_eq!(&out[..n], b"packet");

        tun.WritePacket(b"head", b"payload").await.unwrap();
        let got = read_peer(peer, 64).await;
        assert_eq!(&got[..vnet], &vec![0u8; vnet]);
        assert_eq!(&got[vnet..], b"headpayload");

        tun.Close().await.unwrap();
        assert!(matches!(
            tun.ReadPacket(&mut out).await,
            Err(XrayError::Closed)
        ));
        let _ = unsafe { std::os::unix::net::UnixDatagram::from_raw_fd(peer) };
    }

    #[tokio::test]
    async fn close_unblocks_pending_read() {
        let (fd, peer) = socketpair();
        let tun = from_fd(fd, 0).unwrap();
        let reader = {
            let tun = tun.clone();
            tokio::spawn(async move {
                let mut out = [0u8; 64];
                tun.ReadPacket(&mut out).await.map(|n| out[..n].to_vec())
            })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        tun.Close().await.unwrap();
        let result = tokio::time::timeout(Duration::from_secs(5), reader)
            .await
            .expect("read did not unblock")
            .unwrap();
        assert!(result.is_err(), "read after close succeeded");
        let _ = unsafe { std::os::unix::net::UnixDatagram::from_raw_fd(peer) };
    }

    #[test]
    fn system_dns_addrs_prefers_ipv4_and_falls_back_to_ipv6() {
        let v4 = vec!["fd00::1/64".into(), "10.203.0.1/24".into()];
        assert_eq!(
            imp::system_dns_addrs(&v4),
            Some(("10.203.0.1".parse().unwrap(), "10.203.0.2".parse().unwrap()))
        );
        let v6 = vec!["fd00:203::1/64".into()];
        assert_eq!(
            imp::system_dns_addrs(&v6),
            Some((
                "fd00:203::1".parse().unwrap(),
                "fd00:203::2".parse().unwrap()
            ))
        );
        assert_eq!(imp::system_dns_addrs(&[]), None);
    }
}
