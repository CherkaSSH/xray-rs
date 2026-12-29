use super::{types::decode, *};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD},
};
use ipnet::IpNet;
use serde::de::DeserializeOwned;
use std::{collections::HashSet, net::IpAddr};

fn require(condition: bool, message: &'static str) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(XrayError::Config(message.into()))
    }
}

fn networks(names: &[String]) -> Result<()> {
    require(
        names.iter().all(|n| {
            n.eq_ignore_ascii_case("tcp")
                || n.eq_ignore_ascii_case("udp")
                || n.eq_ignore_ascii_case("unix")
        }),
        "invalid network",
    )
}

fn strategy(name: &str) -> Result<()> {
    require(
        matches!(
            name.to_ascii_lowercase().as_str(),
            "" | "asis"
                | "useip"
                | "useipv4"
                | "useipv6"
                | "useipv4v6"
                | "useipv6v4"
                | "forceip"
                | "forceipv4"
                | "forceipv6"
                | "forceipv4v6"
                | "forceipv6v4"
        ),
        "unsupported domain strategy",
    )
}

fn host_port(text: &str) -> bool {
    text.rsplit_once(':').is_some_and(|(host, port)| {
        (!host.contains(':') || (host.starts_with('[') && host.ends_with(']')))
            && port.parse::<u16>().is_ok()
    })
}

fn check_id(id: &str) -> Result<()> {
    require(
        matches!(id.len(), 1..=30)
            || (matches!(id.len(), 32..=36) && uuid::Uuid::try_parse(id).is_ok()),
        "expected a UUID or 1 to 30 byte custom ID",
    )
}

const TLS_FINGERPRINTS: &[&str] = &[
    "chrome",
    "firefox",
    "safari",
    "ios",
    "android",
    "edge",
    "360",
    "qq",
    "random",
    "randomized",
    "randomizednoalpn",
    "hellofirefox_148",
    "hellochrome_131",
    "hellochrome_133",
    "hellochrome_155",
    "hellosafari_26_3",
    "hellogolang",
    "hellorandomized",
    "hellorandomizedalpn",
    "hellorandomizednoalpn",
    "hellofirefox_auto",
    "hellofirefox_55",
    "hellofirefox_56",
    "hellofirefox_63",
    "hellofirefox_65",
    "hellofirefox_99",
    "hellofirefox_102",
    "hellofirefox_105",
    "hellofirefox_120",
    "hellochrome_auto",
    "hellochrome_58",
    "hellochrome_62",
    "hellochrome_70",
    "hellochrome_72",
    "hellochrome_83",
    "hellochrome_87",
    "hellochrome_96",
    "hellochrome_100",
    "hellochrome_102",
    "hellochrome_106_shuffle",
    "hellochrome_120",
    "helloios_auto",
    "helloios_11_1",
    "helloios_12_1",
    "helloios_13",
    "helloios_14",
    "helloandroid_11_okhttp",
    "helloedge_85",
    "helloedge_106",
    "helloedge_auto",
    "hellosafari_16_0",
    "hellosafari_auto",
    "hello360_auto",
    "hello360_7_5",
    "hello360_11_0",
    "helloqq_auto",
    "helloqq_11_1",
    "hellochrome_100_psk",
    "hellochrome_112_psk_shuf",
    "hellochrome_114_padding_psk_shuf",
    "hellochrome_115_pq",
    "hellochrome_115_pq_psk",
    "hellochrome_120_pq",
];

fn valid_fingerprint(name: &str) -> bool {
    TLS_FINGERPRINTS.contains(&name)
}

impl TLSConfig {
    pub fn validate(&self) -> Result<()> {
        if self.AllowInsecure {
            return Err(XrayError::Config(
                "removed feature: \"allowInsecure\"; use \"pinnedPeerCertSha256\"(pcs) and \"verifyPeerCertByName\"(vcn)".into(),
            ));
        }
        let fingerprint = self.Fingerprint.trim().to_ascii_lowercase();
        if !fingerprint.is_empty() && (fingerprint == "unsafe" || !valid_fingerprint(&fingerprint))
        {
            return Err(XrayError::Config(format!(
                "unknown \"fingerprint\": {fingerprint}"
            )));
        }
        Ok(())
    }
}

fn check_encryption(text: &str, outbound: bool) -> Result<()> {
    if text == "none" {
        return Ok(());
    }
    let mut segments = text.split('.');
    require(
        segments.next() == Some("mlkem768x25519plus")
            && matches!(segments.next(), Some("native" | "xorpub" | "random")),
        "invalid VLESS encryption or decryption, set to none to disable",
    )?;
    let mode = segments.next().unwrap_or_default();
    if outbound {
        require(matches!(mode, "0rtt" | "1rtt"), "invalid VLESS rtt")?;
    } else {
        require(
            mode.trim_end_matches('s')
                .parse::<Int32Range>()
                .is_ok_and(|r| r.From >= 0)
                && !mode.is_empty(),
            "invalid VLESS seconds",
        )?;
    }
    let mut found = false;
    for key in segments.skip_while(|s| s.len() < 20) {
        require(
            URL_SAFE_NO_PAD
                .decode(key)
                .is_ok_and(|b| b.len() == 32 || b.len() == if outbound { 1184 } else { 64 }),
            "invalid VLESS key segment",
        )?;
        found = true;
    }
    require(found, "missing VLESS key segment")
}

fn vless_user(user: &VLessUser, outbound: bool) -> Result<()> {
    check_id(&user.Id)?;
    require(
        matches!(user.Flow.as_str(), "" | "xtls-rprx-vision")
            || (outbound && user.Flow == "xtls-rprx-vision-udp443"),
        "unsupported VLESS flow",
    )?;
    if let Some(reverse) = &user.Reverse {
        require(!reverse.Tag.is_empty(), "VLESS reverse requires tag")?;
        require(
            outbound || reverse.Sniffing.is_none(),
            "inbound VLESS reverse cannot have sniffing",
        )?;
    }
    if outbound {
        check_encryption(&user.Encryption, true)
    } else {
        require(
            user.Encryption.is_empty(),
            "encryption is not an inbound user setting",
        )
    }
}

fn fallbacks(items: &[FallbackConfig]) -> Result<()> {
    for fb in items {
        require(
            fb.Path.is_empty() || fb.Path.starts_with('/'),
            "fallback path must start with /",
        )?;
        require(
            !fb.Dest.is_empty() && (fb.transport() != "tcp" || host_port(&fb.Dest)),
            "invalid fallback destination",
        )?;
        require(fb.Xver <= 2, "fallback xver must be 0, 1 or 2")?;
    }
    Ok(())
}

impl InboundDetourConfig {
    pub fn settings_as<T: DeserializeOwned + Default>(&self) -> Result<T> {
        decode(&self.Settings)
    }

    pub fn validate(&self) -> Result<()> {
        if !matches!(
            self.Protocol.as_str(),
            "tun" | "fedarisha" | "s3bypass" | "s3-bypass"
        ) && !self.ListenOn.starts_with(['/', '@'])
        {
            require(!self.PortList.0.is_empty(), "missing inbound port")?;
            require(
                matches!(self.ListenOn.as_str(), "" | "localhost")
                    || self
                        .ListenOn
                        .trim_matches(['[', ']'])
                        .parse::<IpAddr>()
                        .is_ok(),
                "invalid listen address",
            )?;
        }
        if let Some(stream) = &self.StreamSetting {
            stream.validate(&self.Protocol)?;
        }
        match self.Protocol.as_str() {
            "socks" | "mixed" => {
                let c: SocksServerConfig = self.settings_as()?;
                require(
                    matches!(c.AuthMethod.as_str(), "" | "noauth" | "password"),
                    "invalid SOCKS auth method",
                )?;
                require(
                    c.AuthMethod != "password" || !c.Accounts.is_empty(),
                    "SOCKS password authentication requires accounts",
                )?;
            }
            "http" => {
                self.settings_as::<HTTPServerConfig>()?;
            }
            "dokodemo-door" | "tunnel" | "redirect" | "tproxy" => {
                let c: DokodemoConfig = self.settings_as()?;
                networks(&c.Network)?;
                require(
                    c.PortMap.values().all(|v| host_port(v)),
                    "invalid portMap destination",
                )?;
            }
            "vless" => {
                let c: VLessInboundConfig = self.settings_as()?;
                check_encryption(&c.Decryption, false)?;
                require(
                    c.Decryption == "none" || c.Fallbacks.is_empty(),
                    "VLESS fallbacks cannot be used with decryption",
                )?;
                require(
                    matches!(c.Flow.as_str(), "" | "xtls-rprx-vision"),
                    "invalid inbound VLESS flow",
                )?;
                for user in &c.Users {
                    vless_user(user, false)?;
                }
                fallbacks(&c.Fallbacks)?;
                if self
                    .StreamSetting
                    .as_ref()
                    .is_some_and(|s| s.Network == "xdrive")
                {
                    require(
                        c.Decryption != "none"
                            && c.Flow.is_empty()
                            && c.Users.iter().all(|u| u.Flow.is_empty()),
                        "xdrive requires VLESS decryption without flow",
                    )?;
                    require(
                        self.PortList.Ports().take(2).count() == 1,
                        "xdrive requires one port",
                    )?;
                }
            }
            "vmess" => {
                for user in self.settings_as::<VMessInboundConfig>()?.Users {
                    check_id(&user.ID)?;
                }
            }
            "trojan" => {
                let c: TrojanServerConfig = self.settings_as()?;
                require(
                    c.Users.iter().all(|u| !u.Password.is_empty()),
                    "missing Trojan password",
                )?;
                fallbacks(&c.Fallbacks)?;
            }
            "shadowsocks" | "shadowsocks-2022" | "shadowsocks_2022" => {
                self.settings_as::<ShadowsocksServerConfig>()?.validate()?
            }
            "wireguard" | "amneziawg" | "awg" => {
                self.settings_as::<WireGuardConfig>()?.validate()?
            }
            "phobos" => self.settings_as::<PhobosServerConfig>()?.validate()?,
            "fedarisha" | "s3bypass" | "s3-bypass" => {
                self.settings_as::<FedarishaServerConfig>()?.validate()?
            }
            "tun" => {
                self.settings_as::<TunConfig>()?;
            }
            "hysteria" | "hysteria2" => {
                let v = self.settings_as::<HysteriaServerConfig>()?.Version;
                require(v == 0 || v == 1 || v == 2, "Hysteria requires version 1 or 2")?;
            }
            "hysteria1" => {
                let _ = self.settings_as::<Hysteria1ServerConfig>()?;
            }
            "tuic" => {
                let c = self.settings_as::<TuicServerConfig>()?;
                require(!c.Users.is_empty(), "TUIC server requires at least one user")?;
                for u in &c.Users {
                    check_id(&u.UUID)?;
                }
            }
            "anytls" => {
                let c = self.settings_as::<AnyTlsServerConfig>()?;
                require(!c.Users.is_empty(), "AnyTLS server requires at least one user")?;
                require(
                    c.Users.iter().all(|u| !u.Password.is_empty()),
                    "AnyTLS user password required",
                )?;
            }
            "shadowtls" => {
                let c = self.settings_as::<ShadowTlsServerConfig>()?;
                let v = if c.Version == 0 { 3 } else { c.Version };
                require(matches!(v, 1..=3), "ShadowTLS version must be 1, 2, or 3")?;
                require(
                    !c.Handshake.Server.is_empty() && c.Handshake.Port != 0,
                    "ShadowTLS handshake server and port required",
                )?;
                if v >= 2 {
                    require(
                        !c.Password.is_empty() || !c.Users.is_empty(),
                        "ShadowTLS v2/v3 requires password or users",
                    )?;
                }
            }
            "naive" => {
                let _ = self.settings_as::<NaiveServerConfig>()?;
            }
            "trusttunnel" => {
                let _ = self.settings_as::<TrustTunnelServerConfig>()?;
            }
            "juicity" => {
                let c = self.settings_as::<JuicityServerConfig>()?;
                require(!c.Users.is_empty(), "Juicity server requires users")?;
                for u in &c.Users {
                    check_id(&u.UUID)?;
                }
            }
            "snell" => {
                let c = self.settings_as::<SnellServerConfig>()?;
                require(!c.PSK.is_empty(), "Snell server requires psk")?;
            }
            "shadowsocksr" | "ssr" => {
                let c = self.settings_as::<ShadowsocksRServerConfig>()?;
                require(!c.Password.is_empty(), "ShadowsocksR password required")?;
            }
            "ssh" => {
                let _ = self.settings_as::<SshServerConfig>()?;
            }
            "mieru" => {
                let c = self.settings_as::<MieruServerConfig>()?;
                require(
                    !c.Users.is_empty() || !c.Username.is_empty(),
                    "Mieru server requires users",
                )?;
            }
            "dnstt" | "vaydns" | "slipstream" | "masterdns" | "stormdns" | "cottendns"
            | "soar" => {
                let c: DnsTunnelServerConfig = self.settings_as()?;
                require(
                    !c.Domain.is_empty() || !c.Domains.is_empty(),
                    "DNS tunnel inbound requires domain or domains",
                )?;
                require(c.Encryption <= 5, "DNS tunnel encryption method must be 0..=5")?;
            }
            "mrtt" | "qwdtt" | "wdtt-plus" | "wdttplus" | "csqtt" | "freeturn" | "olcrtc"
            | "openflux" => {
                self.settings_as::<RtcTunnelServerConfig>()?;
            }
            "masque" => self.settings_as::<MasqueServerConfig>()?.validate()?,
            name => {
                return Err(XrayError::Config(format!(
                    "unknown inbound protocol: {name}"
                )));
            }
        }
        Ok(())
    }
}

fn private_address(host: &str) -> bool {
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
        return match ip.to_canonical() {
            IpAddr::V4(v) => v.is_private() || v.is_loopback() || v.is_link_local(),
            IpAddr::V6(v) => v.is_unique_local() || v.is_loopback() || v.is_unicast_link_local(),
        };
    }
    let host = host.trim_end_matches('.');
    if !host.contains('.') {
        return (1..=63).contains(&host.len())
            && host.as_bytes()[0].is_ascii_alphabetic()
            && !host.ends_with('-')
            && host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    }
    [
        "lan",
        "localdomain",
        "example",
        "invalid",
        "localhost",
        "test",
        "local",
        "home.arpa",
        "internal",
    ]
    .iter()
    .any(|suffix| {
        host.get(host.len().saturating_sub(suffix.len())..)
            .is_some_and(|s| s.eq_ignore_ascii_case(suffix))
            && (host.len() == suffix.len()
                || host.as_bytes()[host.len() - suffix.len() - 1] == b'.')
    })
}

fn setting_has(settings: &Value, key: &str) -> bool {
    settings
        .as_object()
        .is_some_and(|object| object.keys().any(|name| name.eq_ignore_ascii_case(key)))
}

impl OutboundDetourConfig {
    pub fn settings_as<T: DeserializeOwned + Default>(&self) -> Result<T> {
        decode(&self.Settings)
    }

    fn remotes<T: DeserializeOwned + Default>(
        &self,
        check: impl Fn(&str, &T) -> Result<()>,
    ) -> Result<()> {
        let mut c: RemoteConfig<T> = self.settings_as()?;
        let mux = c
            .Multiplex
            .take()
            .map(MultiplexConfig::normalized)
            .transpose()?
            .flatten();
        for server in c.endpoints() {
            require(
                !server.Address.is_empty() && server.Port != 0,
                "server address and port are required",
            )?;
            for user in server.accounts() {
                check(&server.Address, user)?;
            }
        }
        if self
            .StreamSetting
            .as_ref()
            .is_some_and(|s| s.Network == "xdrive")
        {
            require(
                mux.is_none_or(|m| m.XudpProxyUDP443 != "skip"),
                "xdrive cannot skip XUDP port 443",
            )?;
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        if self.ProxySettings.is_some() {
            return Err(XrayError::Config(
                "removed feature: outbound \"proxySettings\"; use \"streamSettings.sockopt.dialerProxy\"".into(),
            ));
        }
        if matches!(
            self.Protocol.as_str(),
            "vless"
                | "vmess"
                | "trojan"
                | "shadowsocks"
                | "shadowsocks-2022"
                | "shadowsocks_2022"
                | "socks"
                | "http"
        ) {
            for legacy in ["servers", "vnext"] {
                if setting_has(&self.Settings, legacy) {
                    return Err(XrayError::Config(format!(
                        "removed feature: {} outbound \"settings.{legacy}\"; use flat settings (\"address\", \"port\", ... directly in \"settings\")",
                        self.Protocol
                    )));
                }
            }
        }
        strategy(&self.TargetStrategy)?;
        if let Some(via) = &self.SendThrough {
            require(
                matches!(via.as_str(), "origin" | "srcip")
                    || via.parse::<IpAddr>().is_ok()
                    || via.parse::<IpNet>().is_ok(),
                "invalid sendThrough address",
            )?;
        }
        if let Some(stream) = &self.StreamSetting {
            stream.validate(&self.Protocol)?;
        }
        let secure = self
            .StreamSetting
            .as_ref()
            .is_some_and(|s| matches!(s.Security.as_str(), "tls" | "reality"));
        match self.Protocol.as_str() {
            "vless" => self.remotes(|host, user: &VLessUser| {
                vless_user(user, true)?;
                if self
                    .StreamSetting
                    .as_ref()
                    .is_some_and(|s| s.Network == "xdrive")
                {
                    require(
                        user.Encryption != "none" && user.Flow.is_empty() && user.Testpre == 0,
                        "xdrive requires VLESS encryption without flow or testpre",
                    )?;
                }
                require(
                    secure || user.Encryption != "none" || private_address(host),
                    "VLESS requires encryption for a public server",
                )
            }),
            "vmess" => self.remotes(|_, user: &VMessUser| check_id(&user.ID)),
            "trojan" => self.remotes(|host, user: &TrojanUserConfig| {
                require(!user.Password.is_empty(), "missing Trojan password")?;
                require(
                    secure || private_address(host),
                    "Trojan requires TLS for a public server",
                )
            }),
            "shadowsocks" | "shadowsocks-2022" | "shadowsocks_2022" => {
                self.remotes(|_, user: &ShadowsocksAccount| {
                    shadowsocks(&user.Cipher, &user.Password, true)
                })
            }
            "socks" | "http" => self.remotes(|_, _: &PasswordAccount| Ok(())),
            "wireguard" | "amneziawg" | "awg" => self.settings_as::<WireGuardConfig>()?.validate(),
            "phobos" => self.settings_as::<PhobosClientConfig>()?.validate(),
            "fedarisha" | "s3bypass" | "s3-bypass" => {
                self.settings_as::<FedarishaClientConfig>()?.validate()
            }
            "dns" => self.settings_as::<DNSOutboundConfig>()?.validate(),
            "freedom" | "direct" => self.settings_as::<FreedomConfig>()?.validate(),
            "blackhole" | "block" => {
                if let Some(reply) = self.settings_as::<BlackholeConfig>()?.Response {
                    reply.validate()?;
                }
                Ok(())
            }
            "loopback" => self.settings_as::<LoopbackConfig>().map(|_| ()),
            "hysteria" | "hysteria2" => {
                let v = self.settings_as::<HysteriaClientConfig>()?.Version;
                require(v == 0 || v == 1 || v == 2, "Hysteria requires version 1 or 2")
            }
            "hysteria1" => {
                let c = self.settings_as::<Hysteria1ClientConfig>()?;
                require(!c.Address.is_empty() && c.Port != 0, "Hysteria v1 requires address and port")
            }
            "tuic" => {
                let c = self.settings_as::<TuicClientConfig>()?;
                require(!c.Address.is_empty() && c.Port != 0, "TUIC requires address and port")?;
                check_id(&c.UUID)
            }
            "anytls" => {
                let c = self.settings_as::<AnyTlsClientConfig>()?;
                require(
                    !c.Address.is_empty() && c.Port != 0 && !c.Password.is_empty(),
                    "AnyTLS requires address, port, and password",
                )
            }
            "shadowtls" => {
                let c = self.settings_as::<ShadowTlsClientConfig>()?;
                let v = if c.Version == 0 { 3 } else { c.Version };
                require(matches!(v, 1..=3), "ShadowTLS version must be 1, 2, or 3")?;
                require(!c.Address.is_empty() && c.Port != 0, "ShadowTLS requires address and port")?;
                if v >= 2 {
                    require(!c.Password.is_empty(), "ShadowTLS v2/v3 requires password")?;
                }
                Ok(())
            }
            "naive" => {
                let c = self.settings_as::<NaiveClientConfig>()?;
                require(!c.Address.is_empty() && c.Port != 0, "NaiveProxy requires address and port")
            }
            "trusttunnel" => {
                let c = self.settings_as::<TrustTunnelClientConfig>()?;
                require(!c.Address.is_empty() && c.Port != 0, "TrustTunnel requires address and port")
            }
            "juicity" => {
                let c = self.settings_as::<JuicityClientConfig>()?;
                require(!c.Address.is_empty() && c.Port != 0, "Juicity requires address and port")?;
                check_id(&c.UUID)
            }
            "snell" => {
                let c = self.settings_as::<SnellClientConfig>()?;
                require(
                    !c.Address.is_empty() && c.Port != 0 && !c.PSK.is_empty(),
                    "Snell requires address, port, and psk",
                )
            }
            "shadowsocksr" | "ssr" => {
                let c = self.settings_as::<ShadowsocksRClientConfig>()?;
                require(
                    !c.Address.is_empty() && c.Port != 0 && !c.Password.is_empty(),
                    "ShadowsocksR requires address, port, and password",
                )
            }
            "ssh" => {
                let c = self.settings_as::<SshClientConfig>()?;
                require(!c.Address.is_empty() && c.Port != 0, "SSH requires address and port")
            }
            "mieru" => {
                let c = self.settings_as::<MieruClientConfig>()?;
                require(
                    !c.Address.is_empty() && c.Port != 0 && !c.Username.is_empty(),
                    "Mieru requires address, port, and username",
                )
            }
            "dnstt" | "vaydns" | "slipstream" | "masterdns" | "stormdns" | "cottendns"
            | "soar" => {
                let c: DnsTunnelClientConfig = self.settings_as()?;
                require(
                    !c.Domain.is_empty() || !c.Domains.is_empty(),
                    "DNS tunnel outbound requires domain or domains",
                )?;
                require(
                    !c.Resolvers.is_empty() || (!c.Address.is_empty() && c.Port != 0),
                    "DNS tunnel outbound requires resolvers or address+port",
                )?;
                require(c.Encryption <= 5, "DNS tunnel encryption method must be 0..=5")
            }
            "mrtt" | "qwdtt" | "wdtt-plus" | "wdttplus" | "csqtt" | "freeturn" | "olcrtc"
            | "openflux" => {
                let c: RtcTunnelClientConfig = self.settings_as()?;
                require(
                    (!c.Address.is_empty() && c.Port != 0) || !c.TurnServer.is_empty(),
                    "WebRTC/TURN tunnel outbound requires address+port or turnServer",
                )
            }
            "selector" => {
                let c: SelectorConfig = self.settings_as()?;
                require(!c.Outbounds.is_empty(), "selector requires at least one outbound")
            }
            "urltest" | "auto-selector" | "autoselector" => {
                let c: UrlTestConfig = self.settings_as()?;
                require(!c.Outbounds.is_empty(), "urltest requires at least one outbound")
            }
            "masque" => require(
                self.settings_as::<MasqueClientConfig>()?.Port != 0,
                "MASQUE requires port",
            ),
            name => Err(XrayError::Config(format!(
                "unknown outbound protocol: {name}"
            ))),
        }
    }
}

fn decode_key(s: &str) -> Option<Vec<u8>> {
    let raw = s.trim_end_matches('=');
    STANDARD_NO_PAD
        .decode(raw)
        .or_else(|_| URL_SAFE_NO_PAD.decode(raw))
        .ok()
}

fn shadowsocks(method: &str, password: &str, outbound: bool) -> Result<()> {
    let method = method.to_ascii_lowercase();
    if method == "none" || method == "plain" {
        return Ok(());
    }
    require(!password.is_empty(), "missing Shadowsocks password")?;
    let size = match method.as_str() {
        "aes-128-gcm"
        | "aead_aes_128_gcm"
        | "aes-256-gcm"
        | "aead_aes_256_gcm"
        | "chacha20-poly1305"
        | "aead_chacha20_poly1305"
        | "chacha20-ietf-poly1305"
        | "xchacha20-poly1305"
        | "aead_xchacha20_poly1305"
        | "xchacha20-ietf-poly1305" => return Ok(()),
        "2022-blake3-aes-128-gcm" => 16,
        "2022-blake3-aes-256-gcm" | "2022-blake3-chacha20-poly1305" => 32,
        _ => return Err(XrayError::Config("unsupported Shadowsocks cipher".into())),
    };
    require(
        !password.contains(':') || (outbound && method.contains("-aes-")),
        "identity keys require a Shadowsocks 2022 AES outbound",
    )?;
    require(
        password
            .split(':')
            .all(|p| decode_key(p).is_some_and(|key| key.len() == size)),
        "invalid Shadowsocks 2022 key length or encoding",
    )
}

impl ShadowsocksServerConfig {
    fn validate(&self) -> Result<()> {
        networks(&self.NetworkList)?;
        let method = self.account.Cipher.to_ascii_lowercase();
        let modern = method.starts_with("2022-");
        if self.Users.is_none() || modern {
            shadowsocks(&method, &self.account.Password, false)?;
        }
        let users = self.Users.as_deref().unwrap_or_default();
        let relay = users.first().is_some_and(|u| !u.Address.is_empty());
        for user in users {
            if modern {
                require(
                    method.contains("-aes-") && user.account.Cipher.is_empty(),
                    "multi-user Shadowsocks 2022 requires AES and no per-user method",
                )?;
                require(
                    relay == !user.Address.is_empty() && (!relay || user.Port != 0),
                    "all Shadowsocks relays require address and port",
                )?;
            }
            let cipher = if user.account.Cipher.is_empty() {
                &method
            } else {
                &user.account.Cipher
            };
            shadowsocks(cipher, &user.account.Password, false)?;
        }
        Ok(())
    }
}

pub(crate) fn decode_wg_key(k: &str) -> Option<[u8; 32]> {
    if k.len() == 64 {
        let mut out = [0u8; 32];
        hex::decode_to_slice(k, &mut out).ok()?;
        return Some(out);
    }
    let decoded = decode_key(k)?;
    decoded.try_into().ok()
}

fn validate_awg_ipacket_spec(spec: &str) -> Result<()> {
    if spec.is_empty() {
        return Ok(());
    }
    require(
        !spec.contains(['\r', '\n', '\0']),
        "invalid AmneziaWG signature packet",
    )?;
    let mut rest = spec;
    while let Some(start) = rest.find('<') {
        let after = &rest[start + 1..];
        let end = after
            .find('>')
            .ok_or_else(|| XrayError::Config("invalid AmneziaWG signature packet: missing '>'".into()))?;
        let tag = &after[..end];
        let mut parts = tag.split_whitespace();
        let kind = parts
            .next()
            .ok_or_else(|| XrayError::Config("invalid AmneziaWG signature packet: empty tag".into()))?;
        let arg = parts.next().unwrap_or("");
        match kind {
            "b" => {
                let hex_str = arg.strip_prefix("0x").unwrap_or(arg);
                require(
                    !hex_str.is_empty()
                        && hex_str.len().is_multiple_of(2)
                        && hex::decode(hex_str).is_ok(),
                    "invalid AmneziaWG <b> hex tag",
                )?;
            }
            "r" | "rc" | "rd" | "dz" => {
                arg.parse::<usize>()
                    .map_err(|_| XrayError::Config(format!("invalid AmneziaWG <{kind}> length")))?;
            }
            "t" | "c" | "d" | "ds" => {}
            other => {
                return Err(XrayError::Config(format!(
                    "unknown AmneziaWG signature tag <{other}>"
                )));
            }
        }
        rest = &after[end + 1..];
    }
    Ok(())
}

impl WireGuardConfig {
    fn validate(&self) -> Result<()> {
        require(
            decode_wg_key(&self.SecretKey).is_some(),
            "invalid WireGuard secret key",
        )?;
        require(
            matches!(self.Reserved.len(), 0 | 3),
            "reserved should be empty or three bytes",
        )?;
        let address = |s: &String| s.parse::<IpNet>().is_ok() || s.parse::<IpAddr>().is_ok();
        require(
            self.Address.iter().all(address),
            "invalid WireGuard address",
        )?;
        let jmin = self.Jmin.unwrap_or(0);
        let jmax = self.Jmax.unwrap_or(0);
        require(jmin <= jmax, "AmneziaWG jmin must not exceed jmax")?;
        let headers = [
            self.H1.unwrap_or(AwgUintRange::single(1)),
            self.H2.unwrap_or(AwgUintRange::single(2)),
            self.H3.unwrap_or(AwgUintRange::single(3)),
            self.H4.unwrap_or(AwgUintRange::single(4)),
        ];
        for i in 0..headers.len() {
            for j in (i + 1)..headers.len() {
                require(
                    !headers[i].overlaps(headers[j]),
                    "AmneziaWG h1-h4 ranges must not overlap",
                )?;
            }
        }
        if !self.HeaderProtectionKey.is_empty() {
            let hp_key = decode_wg_key(&self.HeaderProtectionKey)
                .ok_or_else(|| XrayError::Config("invalid AmneziaWG header_protection_key".into()))?;
            if hp_key != [0u8; 32] {
                for (idx, padding) in [self.S1, self.S2, self.S3, self.S4].iter().enumerate() {
                    if padding.unwrap_or(0) < 12 {
                        return Err(XrayError::Config(format!(
                            "AmneziaWG header protection requires s{} >= 12",
                            idx + 1
                        )));
                    }
                }
            }
        }
        for spec in [&self.I1, &self.I2, &self.I3, &self.I4, &self.I5] {
            validate_awg_ipacket_spec(spec)?;
        }
        for peer in &self.Peers {
            require(
                decode_wg_key(&peer.PublicKey).is_some(),
                "invalid WireGuard public key",
            )?;
            require(
                peer.PreSharedKey.is_empty() || decode_wg_key(&peer.PreSharedKey).is_some(),
                "invalid WireGuard pre-shared key",
            )?;
            require(
                peer.AllowedIPs.iter().all(address),
                "invalid WireGuard allowedIPs",
            )?;
            require(
                peer.Endpoint.is_empty() || host_port(&peer.Endpoint),
                "invalid WireGuard endpoint",
            )?;
            if !peer.RelayKey.is_empty() {
                require(
                    decode_wg_key(&peer.RelayKey).is_some(),
                    "invalid AmneziaWG relay_key",
                )?;
            }
            if !peer.RelayPath.is_empty() {
                let bytes = hex::decode(&peer.RelayPath)
                    .map_err(|_| XrayError::Config("invalid AmneziaWG relay_path hex".into()))?;
                require(
                    bytes.len() <= 64,
                    "AmneziaWG relay_path must be at most 64 bytes",
                )?;
            }
        }
        if let Some(obfs) = &self.Obfs {
            obfs.validate()?;
            let has_awg = self.Jc.unwrap_or(0) != 0
                || self.S1.unwrap_or(0) != 0
                || self.S2.unwrap_or(0) != 0
                || self.S3.unwrap_or(0) != 0
                || self.S4.unwrap_or(0) != 0
                || self.H1.is_some()
                || self.H2.is_some()
                || self.H3.is_some()
                || self.H4.is_some()
                || !self.HeaderProtectionKey.is_empty()
                || self.RandomTrailers.unwrap_or(false);
            require(
                !has_awg,
                "WireGuard obfuscation cannot be combined with AmneziaWG",
            )?;
        }
        Ok(())
    }
}

fn validate_phobos_media(pt: Option<u8>, clock: Option<u16>) -> Result<()> {
    require(pt.unwrap_or(0) <= 127, "media_pt must be in 0..=127")?;
    require(
        clock.unwrap_or(0) <= 1000,
        "media_clock must be in 0..=1000",
    )?;
    Ok(())
}

impl WireGuardObfsConfig {
    fn validate(&self) -> Result<()> {
        require(!self.Key.is_empty(), "WireGuard obfs key is required")?;
        match self.Type.trim().to_ascii_lowercase().as_str() {
            "wg-obfuscator" | "clusterm" | "phobos" => {
                match self.Masking.trim().to_ascii_lowercase().as_str() {
                    "" | "none" | "auto" | "stun" | "media" => {}
                    "tls" => {
                        return Err(XrayError::Config(
                            "TLS masking is available in Phobos SOCKS5 mode only".into(),
                        ));
                    }
                    other => {
                        return Err(XrayError::Config(format!(
                            "unknown WireGuard obfs masking: {other}"
                        )));
                    }
                }
                require(
                    self.MaxDummy.unwrap_or(4) <= 1024,
                    "wg-obfuscator max_dummy must be <= 1024",
                )?;
                validate_phobos_media(self.MediaPT, self.MediaClock)?;
            }
            "wgobfs" | "xt_wgobfs" | "rs-wgobfs" => {}
            other => {
                return Err(XrayError::Config(format!(
                    "unknown WireGuard obfuscator: {other}"
                )));
            }
        }
        Ok(())
    }
}

impl PhobosClientConfig {
    fn validate(&self) -> Result<()> {
        require(!self.Address.is_empty(), "Phobos address is required")?;
        require(self.Port != 0, "Phobos port is required")?;
        require(!self.Key.is_empty(), "Phobos key is required")?;
        match self.Masking.trim().to_ascii_lowercase().as_str() {
            "" | "none" | "auto" | "stun" | "media" | "tls" => {}
            other => {
                return Err(XrayError::Config(format!(
                    "unknown Phobos masking: {other}"
                )));
            }
        }
        validate_phobos_media(self.MediaPT, self.MediaClock)
    }
}

impl PhobosServerConfig {
    fn validate(&self) -> Result<()> {
        require(!self.Key.is_empty(), "Phobos key is required")?;
        match self.Masking.trim().to_ascii_lowercase().as_str() {
            "" | "none" | "auto" | "stun" | "media" | "tls" => {}
            other => {
                return Err(XrayError::Config(format!(
                    "unknown Phobos masking: {other}"
                )));
            }
        }
        validate_phobos_media(self.MediaPT, self.MediaClock)
    }
}

impl FedarishaStorageConfig {
    fn validate(&self) -> Result<()> {
        let kind = if !self.Type.is_empty() {
            self.Type.trim().to_ascii_lowercase()
        } else if !self.Bucket.is_empty() {
            "s3".into()
        } else if !self.LocalDir.is_empty() {
            "local".into()
        } else {
            String::new()
        };
        match kind.as_str() {
            "s3" => {
                require(!self.Bucket.trim().is_empty(), "Fedarisha S3 bucket required")?;
                require(
                    !self.AccessKey.trim().is_empty(),
                    "Fedarisha S3 accessKey required",
                )?;
                require(
                    !self.SecretKey.trim().is_empty(),
                    "Fedarisha S3 secretKey required",
                )?;
                require(
                    !self.Endpoint.trim().is_empty() || !self.Region.trim().is_empty(),
                    "Fedarisha S3 endpoint or region required",
                )?;
                Ok(())
            }
            "local" => {
                require(
                    !self.LocalDir.trim().is_empty(),
                    "Fedarisha localDir required",
                )?;
                Ok(())
            }
            "" => Err(XrayError::Config(
                "Fedarisha storage backend is not configured".into(),
            )),
            other => Err(XrayError::Config(format!(
                "unsupported Fedarisha storage type: {other}"
            ))),
        }
    }
}

impl FedarishaClientConfig {
    fn validate(&self) -> Result<()> {
        self.Storage.validate()
    }
}

impl FedarishaServerConfig {
    fn validate(&self) -> Result<()> {
        self.Storage.validate()
    }
}

impl ReplyConfig {
    fn validate(&self) -> Result<()> {
        match self.Type.to_ascii_lowercase().as_str() {
            "" | "none" | "http" => Ok(()),
            "custom" => require(
                STANDARD.decode(&self.CustomResponseData).is_ok(),
                "invalid base64 custom response",
            ),
            _ => Err(XrayError::Config("invalid response type".into())),
        }
    }
}

impl FreedomConfig {
    fn validate(&self) -> Result<()> {
        if self.Noise.is_some() {
            return Err(XrayError::Config(
                "removed feature: freedom \"noise = { ... }\"; use \"noises = [ { ... } ]\"".into(),
            ));
        }
        strategy(if self.TargetStrategy.is_empty() {
            &self.DomainStrategy
        } else {
            &self.TargetStrategy
        })?;
        require(
            self.Redirect.is_empty() || host_port(&self.Redirect),
            "invalid freedom redirect",
        )?;
        if let Some(f) = &self.Fragment {
            require(
                f.Packets.is_empty()
                    || f.Packets.eq_ignore_ascii_case("tlshello")
                    || f.Packets.parse::<Int32Range>().is_ok_and(|r| r.From > 0),
                "invalid fragment packets",
            )?;
            require(
                f.Length.From > 0 && f.Interval.From >= 0,
                "invalid fragment length or interval",
            )?;
        }
        for n in self.Noise.iter().chain(&self.Noises) {
            let packet = n.Packet.trim();
            let valid = match n.Type.as_str() {
                "rand" => packet.parse::<Int32Range>().is_ok_and(|r| r.From > 0),
                "hex" => hex::decode(packet).is_ok(),
                "base64" => decode_key(packet).is_some(),
                "str" => true,
                _ => false,
            };
            require(valid, "invalid noise packet")?;
            require(
                matches!(
                    n.ApplyTo.to_ascii_lowercase().as_str(),
                    "" | "ip" | "all" | "ipv4" | "ipv6"
                ),
                "invalid noise applyTo",
            )?;
        }
        for rule in &self.Firewall {
            networks(&rule.Network)?;
            match rule.Action.to_ascii_lowercase().as_str() {
                "allow" => require(
                    rule.Delay.is_none() && rule.LogLevel.is_empty() && rule.Reply.is_none(),
                    "delay, logLevel and reply require a block action",
                )?,
                "block" => {
                    require(
                        matches!(
                            rule.LogLevel.to_ascii_lowercase().as_str(),
                            "" | "none" | "debug" | "info" | "warning" | "error"
                        ),
                        "unknown firewall logLevel",
                    )?;
                    if let Some(reply) = &rule.Reply {
                        reply.validate()?;
                    }
                }
                _ => return Err(XrayError::Config("unknown firewall action".into())),
            }
        }
        Ok(())
    }
}

impl DNSOutboundConfig {
    fn validate(&self) -> Result<()> {
        if let Some(rules) = &self.Rules {
            require(
                self.NonIPQuery.is_none() && self.BlockTypes.is_none(),
                "legacy nonIPQuery and blockTypes cannot be mixed with rules",
            )?;
            for r in rules {
                require(
                    matches!(
                        r.Action.to_ascii_lowercase().as_str(),
                        "direct" | "drop" | "return" | "hijack"
                    ),
                    "invalid DNS rule action",
                )?;
            }
        }
        require(
            matches!(
                self.NonIPQuery.as_deref(),
                None | Some("" | "reject" | "drop" | "skip")
            ),
            "invalid nonIPQuery",
        )
    }
}

impl StreamConfig {
    fn validate(&self, protocol: &str) -> Result<()> {
        let network = self.Network.as_str();
        match network {
            "" | "raw" | "tcp" | "ws" | "websocket" | "grpc" | "httpupgrade" | "xhttp"
            | "splithttp" | "kcp" | "mkcp" | "hysteria" => (),
            "masque" => require(
                protocol == "masque",
                "masque transport requires masque protocol",
            )?,
            "xdrive" => require(protocol == "vless", "xdrive transport requires VLESS")?,
            _ => return Err(XrayError::Config(format!("unknown transport: {network}"))),
        }
        if let Some(tls) = &self.TLSSettings {
            tls.validate()?;
        }
        match self.Security.as_str() {
            "" | "none" | "tls" => (),
            "reality" => {
                require(
                    matches!(network, "" | "tcp" | "raw" | "xhttp" | "splithttp" | "grpc"),
                    "REALITY requires raw, XHTTP or gRPC",
                )?;
                self.REALITYSettings
                    .as_ref()
                    .ok_or_else(|| XrayError::Config("missing realitySettings".into()))?
                    .validate()?;
            }
            _ => {
                return Err(XrayError::Config(format!(
                    "unknown transport security: {}",
                    self.Security
                )));
            }
        }
        if let Some(k) = &self.KCPSettings {
            require(
                k.Mtu >= 21
                    && (10..=1000).contains(&k.Tti)
                    && k.CwndMultiplier >= 1
                    && k.MaxSendingWindow >= k.Mtu,
                "invalid mKCP mtu, tti, cwndMultiplier or maxSendingWindow",
            )?;
        }
        if let Some(raw) = &self.RAWSettings
            && let Some(h) = &raw.HeaderConfig
        {
            require(
                matches!(h.Type.as_str(), "" | "none" | "http"),
                "unsupported TCP header type",
            )?;
            for header in h.Request.iter().chain(&h.Response) {
                require(
                    header.Headers.values().all(|v| !v.is_empty()),
                    "empty HTTP header value",
                )?;
            }
        }
        if let Some(xs) = &self.XHTTPSettings {
            xs.validate(protocol)?;
        }
        if let Some(upgrade) = &self.HTTPUPGRADESettings {
            require(
                !upgrade
                    .Headers
                    .keys()
                    .any(|k| k.eq_ignore_ascii_case("host")),
                "httpupgrade headers cannot contain Host",
            )?;
        }
        if let Some(opt) = &self.SocketSettings {
            strategy(&opt.DomainStrategy)?;
            let address_strategy = opt.AddressPortStrategy.to_ascii_lowercase();
            require(
                matches!(
                    address_strategy.as_str(),
                    "" | "none"
                        | "srvportonly"
                        | "srvaddressonly"
                        | "srvportandaddress"
                        | "txtportonly"
                        | "txtaddressonly"
                        | "txtportandaddress"
                ),
                "unsupported addressPortStrategy",
            )?;
            require(
                protocol != "freedom" || matches!(address_strategy.as_str(), "" | "none"),
                "freedom cannot use addressPortStrategy",
            )?;
        }
        if let Some(mask) = &self.FinalMask {
            let masks: FinalMask = decode(mask)?;
            const TCP_MASKS: &[&str] = &[
                "filter",
                "header-custom",
                "proxy-protocol",
                "fragment",
                "sudoku",
                "xmc",
            ];
            const UDP_MASKS: &[&str] = &[
                "filter",
                "header-custom",
                "mkcp-legacy",
                "noise",
                "salamander",
                "sudoku",
                "xdns",
                "xicmp",
                "realm",
                "udphop",
                "turn",
            ];
            for item in &masks.Tcp {
                if item.Type.is_empty() || !(item.Settings.is_null() || item.Settings.is_object()) {
                    return Err(XrayError::Config("invalid finalmask entry".into()));
                }
                let kind = item.Type.to_ascii_lowercase();
                if !TCP_MASKS.contains(&kind.as_str()) {
                    return Err(XrayError::Config(format!(
                        "unknown finalmask tcp type: {}",
                        item.Type
                    )));
                }
            }
            for item in &masks.Udp {
                if item.Type.is_empty() || !(item.Settings.is_null() || item.Settings.is_object()) {
                    return Err(XrayError::Config("invalid finalmask entry".into()));
                }
                let kind = item.Type.to_ascii_lowercase();
                if !UDP_MASKS.contains(&kind.as_str()) {
                    return Err(XrayError::Config(format!(
                        "unknown finalmask udp type: {}",
                        item.Type
                    )));
                }
            }
        }
        if let Some(x) = &self.XDRIVESettings {
            match x.Service.as_str() {
                "google-drive" => {
                    require(x.Secrets.len() == 3, "Google Drive requires three secrets")?
                }
                "template" => require(
                    x.Template.as_ref().is_some_and(Value::is_object),
                    "missing xdrive template",
                )?,
                "s3" => require(x.S3.is_some(), "missing xdrive s3")?,
                "local" => (),
                _ => return Err(XrayError::Config("unknown xdrive service".into())),
            }
            require(
                x.Xmux.MaxConnections.To <= 0 || x.Xmux.MaxConcurrency.To <= 0,
                "xmux maxConnections and maxConcurrency are mutually exclusive",
            )?;
        }
        Ok(())
    }
}

impl SplitHTTPConfig {
    fn validate(&self, protocol: &str) -> Result<()> {
        require(
            matches!(
                self.Mode.as_str(),
                "" | "auto" | "packet-up" | "stream-up" | "stream-one"
            ),
            "unsupported XHTTP mode",
        )?;
        require(
            !self.Headers.keys().any(|k| k.eq_ignore_ascii_case("host")),
            "XHTTP headers cannot contain Host",
        )?;
        require(
            matches!(
                self.XPaddingPlacement.as_str(),
                "" | "cookie" | "header" | "query" | "queryInHeader"
            ),
            "unsupported XHTTP xPaddingPlacement",
        )?;
        require(
            matches!(self.XPaddingMethod.as_str(), "" | "repeat-x" | "tokenish"),
            "unsupported XHTTP xPaddingMethod",
        )?;
        for range in [self.XPaddingBytes, self.ScMaxEachPostBytes] {
            require(
                range == Int32Range::default() || range.From > 0,
                "XHTTP padding and POST ranges must be positive",
            )?;
        }
        for placement in [&self.SessionIDPlacement, &self.SeqPlacement] {
            require(
                matches!(
                    placement.as_str(),
                    "" | "cookie" | "path" | "header" | "query"
                ),
                "unsupported XHTTP session or sequence placement",
            )?;
        }
        require(
            matches!(
                self.UplinkDataPlacement.as_str(),
                "" | "auto" | "body" | "cookie" | "header"
            ),
            "unsupported uplinkDataPlacement",
        )?;
        require(
            self.Mode == "packet-up"
                || (!matches!(self.UplinkDataPlacement.as_str(), "cookie" | "header")
                    && !self.UplinkHTTPMethod.eq_ignore_ascii_case("GET")),
            "XHTTP GET, cookie and header uplinks require packet-up",
        )?;
        require(
            self.ServerMaxHeaderBytes >= 0,
            "invalid serverMaxHeaderBytes",
        )?;
        require(
            self.Xmux.MaxConnections.To <= 0 || self.Xmux.MaxConcurrency.To <= 0,
            "xmux maxConnections and maxConcurrency are mutually exclusive",
        )?;
        if let Some(download) = &self.DownloadSettings {
            require(
                self.Mode != "stream-one",
                "stream-one cannot use downloadSettings",
            )?;
            download.validate(protocol)?;
        }
        Ok(())
    }
}

impl REALITYConfig {
    fn validate(&self) -> Result<()> {
        let fingerprint = self.Fingerprint.trim().to_ascii_lowercase();
        if !fingerprint.is_empty()
            && (fingerprint == "unsafe"
                || fingerprint == "hellogolang"
                || !valid_fingerprint(&fingerprint))
        {
            return Err(XrayError::Config(format!(
                "unknown or invalid \"fingerprint\": {fingerprint}"
            )));
        }
        let key = |k: &str, len| URL_SAFE_NO_PAD.decode(k).is_ok_and(|v| v.len() == len);
        let short_id = |s: &str| {
            s.len() <= 16 && s.len().is_multiple_of(2) && s.bytes().all(|b| b.is_ascii_hexdigit())
        };
        if self.Dest.is_empty() {
            require(
                self.ServerNames.is_empty() && self.ShortIds.is_empty(),
                "REALITY client expects serverName and shortId",
            )?;
            require(
                key(&self.PublicKey, 32),
                "invalid REALITY publicKey or password",
            )?;
            require(short_id(&self.ShortId), "invalid REALITY shortId")?;
            require(
                self.SpiderX.is_empty() || self.SpiderX.starts_with('/'),
                "invalid REALITY spiderX",
            )?;
            require(
                self.Mldsa65Verify.is_empty() || key(&self.Mldsa65Verify, 1952),
                "invalid REALITY mldsa65Verify",
            )?;
        } else {
            require(
                self.Dest.starts_with(['/', '@']) || host_port(&self.Dest),
                "invalid REALITY target",
            )?;
            require(
                self.Xver <= 2 && !self.ServerNames.is_empty() && !self.ShortIds.is_empty(),
                "invalid REALITY xver, serverNames or shortIds",
            )?;
            require(key(&self.PrivateKey, 32), "invalid REALITY privateKey")?;
            require(
                self.ShortIds.iter().all(|s| short_id(s)),
                "invalid REALITY shortIds",
            )?;
            require(
                self.Mldsa65Seed.is_empty()
                    || (self.Mldsa65Seed != self.PrivateKey && key(&self.Mldsa65Seed, 32)),
                "invalid REALITY mldsa65Seed",
            )?;
            for version in [&self.MinClientVer, &self.MaxClientVer] {
                require(
                    version.is_empty()
                        || (version.split('.').count() <= 3
                            && version.split('.').all(|s| s.parse::<u8>().is_ok())),
                    "invalid REALITY client version",
                )?;
            }
        }
        Ok(())
    }
}

impl MasqueServerConfig {
    fn validate(&self) -> Result<()> {
        let mut emails = HashSet::new();
        for user in &self.Users {
            require(
                !user.Email.is_empty() && !user.Email.contains(':') && !user.Password.is_empty(),
                "invalid MASQUE credentials",
            )?;
            require(
                emails.insert(user.Email.to_ascii_lowercase()),
                "duplicate MASQUE email",
            )?;
        }
        require(!self.Address.is_empty(), "MASQUE requires address")?;
        let mut families = HashSet::new();
        for addr in &self.Address {
            require(
                addr.parse::<IpNet>()
                    .is_ok_and(|net| families.insert(net.addr().is_ipv4())),
                "MASQUE requires at most one prefix per address family",
            )?;
        }
        require(
            self.MTU == 0 || (1280..=65535).contains(&self.MTU),
            "invalid MASQUE mtu",
        )
    }
}
