use super::*;
use serde_json::json;
use std::time::Duration;

fn outbound(protocol: &str, settings: Value) -> OutboundDetourConfig {
    OutboundDetourConfig {
        Protocol: protocol.into(),
        Settings: settings,
        ..Default::default()
    }
}

fn inbound(protocol: &str, settings: Value) -> InboundDetourConfig {
    InboundDetourConfig {
        Protocol: protocol.into(),
        PortList: "1234".parse().unwrap(),
        Settings: settings,
        ..Default::default()
    }
}

#[test]
fn xray_config_and_sniffing() {
    let config: Config = serde_json::from_value(json!({
        "log":{"access":"/var/log/xray/access.log","logLevel":"error"},
        "inbounds":[{
            "protocol":"vmess", "port":"443-500",
            "streamSettings":{"network":"ws","wsSettings":{"host":"example.domain"},"tlsSettings":{"alpn":"h2"},"security":"tls"},
            "settings":{"clients":[{"security":"aes-128-gcm","id":"0cdf8a45-303d-4fed-9780-29aa7f54175e"}]},
            "sniffing":{"enabled":true,"destOverride":"http,https,fakedns+others", "metadataOnly":true, "routeOnly":true,
              "domainsExcluded":["full:api.example.com","domain:blocked.example",r"regexp:^test[0-9]+\.internal$"],
              "ipsExcluded":["192.168.1.1","2001:db8::/32"]}
        }],
        "routing":{"rules":[{"ip":["10.0.0.0/8"], "outboundTag":"blocked"}]}
    })).unwrap();
    config.validate().unwrap();
    let i = &config.InboundConfigs[0];
    assert!(i.PortList.Contains(443) && i.PortList.Contains(500) && !i.PortList.Contains(501));
    let stream = i.StreamSetting.as_ref().unwrap();
    assert_eq!(stream.TLSSettings.as_ref().unwrap().ALPN, ["h2"]);
    assert_eq!(stream.WSSettings.as_ref().unwrap().Host, "example.domain");
    let sniff = i.SniffingConfig.as_ref().unwrap();
    assert!(sniff.Enabled && sniff.MetadataOnly && sniff.RouteOnly);
    assert_eq!(sniff.DestOverride, ["http", "tls", "fakedns"]);
    assert_eq!(sniff.DomainsExcluded[2], r"regexp:^test[0-9]+\.internal$");
    assert_eq!(sniff.IPsExcluded[1], "2001:db8::/32");
    let settings: VMessInboundConfig = i.settings_as().unwrap();
    assert_eq!(settings.Users[0].Security, "aes-128-gcm");
}

#[test]
fn ports_ranges_and_network_list() {
    for input in [
        json!(443),
        json!("443"),
        json!("443, 1000-2000"),
        json!([443, "1000-2000"]),
    ] {
        let i: InboundDetourConfig = serde_json::from_value(json!({"port":input})).unwrap();
        assert!(i.PortList.Contains(443));
        let roundtrip: InboundDetourConfig =
            serde_json::from_value(serde_json::to_value(&i).unwrap()).unwrap();
        assert_eq!(roundtrip.PortList, i.PortList);
    }
    for bad in [
        json!(-1),
        json!(65536),
        json!("123-42"),
        json!("1-65536"),
        json!([{}]),
    ] {
        assert!(serde_json::from_value::<InboundDetourConfig>(json!({"port":bad})).is_err());
    }
    for form in [json!(["tcp", "udp"]), json!("tcp,udp")] {
        let c: DokodemoConfig = serde_json::from_value(json!({"allowedNetwork":form,"rewriteAddress":"8.8.8.8","rewritePort":53,"followRedirect":true,"userLevel":1})).unwrap();
        assert_eq!(c.Network, ["tcp", "udp"]);
        assert_eq!(c.Address, "8.8.8.8");
        assert!(c.FollowRedirect && c.Port == 53 && c.UserLevel == 1);
    }
    assert!(serde_json::from_value::<DokodemoConfig>(json!({"network":99})).is_err());
    assert_eq!(
        "-810--1919".parse::<Int32Range>().unwrap(),
        Int32Range {
            From: -1919,
            To: -810
        }
    );
    assert!("99999999999".parse::<Int32Range>().is_err());
}

#[test]
fn transport_aliases_and_nested_settings() {
    let raw: StreamConfig = serde_json::from_value(json!({"network":"TCP", "tcpSettings":{"header":{"type":"http","request":{"path":"/","headers":{"Host":"example.org"}}}}})).unwrap();
    assert_eq!(raw.Network, "raw");
    let request = raw
        .RAWSettings
        .unwrap()
        .HeaderConfig
        .unwrap()
        .Request
        .unwrap();
    assert_eq!(request.Headers["Host"], ["example.org"]);
    let ws: StreamConfig = serde_json::from_value(
        json!({"method":"websocket", "websocketSettings":{"path":"/ws?ed=123"}}),
    )
    .unwrap();
    assert_eq!(ws.Network, "ws");
    assert_eq!(ws.WSSettings.unwrap().Path, "/ws?ed=123");
    let kcp: StreamConfig =
        serde_json::from_value(json!({"network":"mkcp", "mkcpSettings":{"seed":"test","tti":30}}))
            .unwrap();
    assert_eq!(kcp.Network, "kcp");
    assert_eq!(kcp.KCPSettings.unwrap().Seed.as_deref(), Some("test"));
    let split: StreamConfig = serde_json::from_value(json!({"network":"splithttp", "splithttpSettings":{"host":"example.org","path":"/test","mode":"packet-up","extra":{"host":"ignored","scMaxEachPostBytes":"200-900","noGRPCHeader":true}}})).unwrap();
    assert_eq!(split.Network, "xhttp");
    let xhttp = split.XHTTPSettings.unwrap();
    assert_eq!(xhttp.Host, "example.org");
    assert!(xhttp.NoGRPCHeader);
    assert_eq!(xhttp.ScMaxEachPostBytes, Int32Range { From: 200, To: 900 });
}

#[test]
fn security_setting_aliases_and_limits() {
    let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let mut server = inbound("vless", json!({"decryption":"none"}));
    for target in ["target", "dest"] {
        server.StreamSetting = Some(serde_json::from_value(json!({"security":"reality","realitySettings":{(target):443,"serverNames":["example.org"],"privateKey":key,"shortIds":["","abcd"],"minClientVer":"26.12.22"}})).unwrap());
        server.validate().unwrap();
        let reality = server
            .StreamSetting
            .as_mut()
            .unwrap()
            .REALITYSettings
            .as_mut()
            .unwrap();
        assert_eq!(reality.Dest, "localhost:443");
        reality.ShortIds.push("bad".into());
        assert!(server.validate().is_err());
    }
    let reality: REALITYConfig =
        serde_json::from_value(json!({"password":key,"shortId":"0123","fingerprint":"chrome"}))
            .unwrap();
    assert_eq!(reality.PublicKey, key);
    let tls: TLSConfig = serde_json::from_value(json!({"pinnedPeerCertSha256":"aa,bb","pinnedPeerCertificateChainSha256":["a","b"],"certificates":[{"certificate":["CERT"],"key":"KEY"}]})).unwrap();
    assert_eq!(tls.PinnedPeerCertSha256, ["aa", "bb"]);
    assert_eq!(tls.pinned_peer_certificate_chain_sha256, ["a", "b"]);
    assert_eq!(tls.Certs[0].KeyStr, ["KEY"]);
}

#[test]
fn socket_fast_open_boolean_queue_and_null() {
    for (tfo, expected) in [
        (json!(true), 256),
        (json!(false), -1),
        (json!(65535), 65535),
        (json!(-65535), -65535),
        (json!(0), 0),
        (Value::Null, 0),
    ] {
        let opt: SocketConfig = serde_json::from_value(
            json!({"mark":1,"tcpFastOpen":tfo,"domainStrategy":"UseIP","dialerProxy":"tag"}),
        )
        .unwrap();
        assert_eq!(opt.TFO, expected);
        assert_eq!(opt.DialerProxy, "tag");
        assert_eq!(opt.HappyEyeballsSettings.MaxConcurrentTry, 4);
        assert_eq!(opt.HappyEyeballsSettings.Interleave, 1);
    }
    assert!(serde_json::from_value::<SocketConfig>(json!({"tcpFastOpen":"true"})).is_err());
}

#[test]
fn dns_hosts_servers_and_fake_dns_pool_shapes() {
    let mut config: Config = serde_json::from_value(json!({"dns":{
        "servers":["fakedns",{"id":"primary","address":"8.8.8.8","port":5353,"skipFallback":true,"domains":["domain:example.com"],"expectIPs":["geoip:us"],"serveStale":true,"serveExpiredTTL":172800}],
        "hosts":{"domain:example.com":"google.com","example.com":"127.0.0.1","keyword:google":["8.8.8.8","8.8.4.4"]},
        "clientIp":"10.0.0.1","queryStrategy":"UseIPv4","disableCache":true,"serveStale":false,"serveExpiredTTL":86400,"disableFallback":true
    }})).unwrap();
    config.apply_defaults();
    let dns = config.DNSConfig.unwrap();
    assert_eq!(dns.Hosts["domain:example.com"], ["google.com"]);
    assert_eq!(dns.Hosts["keyword:google"], ["8.8.8.8", "8.8.4.4"]);
    assert_eq!(dns.Servers[1].ID, "primary");
    assert_eq!(dns.Servers[1].ExpectedIPs, ["geoip:us"]);
    assert_eq!(dns.Servers[1].ServeExpiredTTL, Some(172800));
    assert_eq!(dns.ServeExpiredTTL, 86400);
    let auto = config.FakeDNS.unwrap();
    assert_eq!(auto.pools[0].IPPool, "198.18.0.0/15");
    assert_eq!(auto.pools[0].LRUSize, 65535);
    for name in ["fakeDns", "fakedns", "fakeDNS"] {
        let pool = json!({"ipPool":"2001:2::/48","poolSize":1024});
        for form in [json!([pool]), pool] {
            let cfg: Config = serde_json::from_value(json!({(name):form})).unwrap();
            assert_eq!(cfg.FakeDNS.unwrap().pools[0].IPPool, "2001:2::/48");
        }
    }
}

#[test]
fn dns_and_router_script_conflicts() {
    for option in [
        "disableFallback",
        "disableFallbackIfMatch",
        "enableParallelQuery",
    ] {
        let cfg: DNSConfig =
            serde_json::from_value(json!({"script":"script.lua", (option):true})).unwrap();
        assert!(cfg.validate().unwrap_err().to_string().contains(option));
    }
    for option in [
        json!({"domains":["example.com"]}),
        json!({"skipFallback":true}),
        json!({"finalQuery":true}),
    ] {
        let mut server = option;
        server["address"] = json!("8.8.8.8");
        let cfg: DNSConfig =
            serde_json::from_value(json!({"script":"script.lua","servers":["1.1.1.1",server]}))
                .unwrap();
        assert!(cfg.validate().unwrap_err().to_string().contains("server 1"));
    }
    for strategy in ["", "AsIs", "IPIfNonMatch"] {
        let cfg: RouterConfig =
            serde_json::from_value(json!({"script":"route.lua","domainStrategy":strategy}))
                .unwrap();
        assert!(cfg.validate().is_err());
    }
    let cfg: RouterConfig = serde_json::from_value(
        json!({"script":"route.lua","balancers":[{"tag":"b","selector":"direct"}]}),
    )
    .unwrap();
    cfg.validate().unwrap();
    assert_eq!(cfg.Balancers[0].Strategy.Type, "random");
}

#[test]
fn routing_rules_and_least_load_durations() {
    let cfg: RouterConfig = serde_json::from_value(json!({
        "domainStrategy":"IPIfNonMatch",
        "rules":[{"domain":["baidu.com","qq.com"],"outboundTag":"direct"},
                 {"ip":["10.0.0.0/8","::1/128"],"outboundTag":"test"},
                 {"port":"53, 443, 1000-2000","sourceIP":"geoip:private","sourcePort":123,"balancerTag":"b"}],
        "balancers":[{"tag":"b","selector":["test"],"fallbackTag":"fall","strategy":{"type":"leastLoad","settings":{
            "costs":[{"regexp":true,"match":r"\d+(\.\d+)","value":5}],"baselines":["400ms","600ms"],"expected":6,"maxRTT":"1000ms","tolerance":0.5}}}]
    })).unwrap();
    cfg.validate().unwrap();
    assert_eq!(cfg.RuleList[0].Domain, ["baidu.com", "qq.com"]);
    assert!(cfg.RuleList[2].Port.Contains(1001) && cfg.RuleList[2].SourcePort.Contains(123));
    assert_eq!(cfg.RuleList[2].Source, ["geoip:private"]);
    let settings = &cfg.Balancers[0].Strategy.Settings;
    assert_eq!(settings.Baselines[0].duration(), Duration::from_millis(400));
    assert_eq!(settings.MaxRTT.duration(), Duration::from_secs(1));
    assert_eq!(settings.Costs[0].Match, r"\d+(\.\d+)");
    let obs: ObservatoryConfig =
        serde_json::from_value(json!({"probeInterval":"1m2.5s","probeURL":"https://localhost/"}))
            .unwrap();
    assert_eq!(obs.ProbeInterval.duration(), Duration::from_millis(62500));
    for invalid in ["1", "1d", "h", "1.2.3s", "100000000000000h"] {
        assert!(serde_json::from_value::<Duration>(json!(invalid)).is_err());
    }
}

#[test]
fn policy_preserves_zero_and_unlimited() {
    let cfg: PolicyConfig = serde_json::from_value(json!({"levels":{"0":{"bufferSize":0},"1":{"bufferSize":-1},"2":{"bufferSize":1,"connIdle":0}}, "system":{"statsOutboundDownlink":true}})).unwrap();
    assert_eq!(cfg.Levels[&0].buffer_bytes(), Some(0));
    assert_eq!(cfg.Levels[&1].buffer_bytes(), Some(-1));
    assert_eq!(cfg.Levels[&2].buffer_bytes(), Some(1024));
    assert_eq!(cfg.Levels[&2].ConnectionIdle, Some(0));
    assert_eq!(cfg.Levels[&0].ConnectionIdle, None);
    assert!(cfg.System.StatsOutboundDownlink);
}

#[test]
fn vless_reverse_fallbacks_and_legacy_vnext() {
    let id = "27848739-7e62-4138-9fd3-098a63964b6b";
    let server = inbound(
        "vless",
        json!({"clients":[{"id":id,"flow":"xtls-rprx-vision","email":"love@example.com","reverse":{"tag":"portal"}}],
        "decryption":"none", "fallbacks":[{"dest":80}, {"alpn":"h2","dest":"@/dev/shm/domain.socket","xver":2}, {"path":"/innerws","dest":"serve-ws-none"}]}),
    );
    server.validate().unwrap();
    let settings: VLessInboundConfig = server.settings_as().unwrap();
    assert_eq!(settings.Users[0].Reverse.as_ref().unwrap().Tag, "portal");
    assert_eq!(settings.Fallbacks[0].Dest, "localhost:80");
    assert_eq!(settings.Fallbacks[1].transport(), "unix");
    assert_eq!(settings.Fallbacks[2].transport(), "serve");
    let user = json!({"id":id, "flow":"xtls-rprx-vision-udp443", "encryption":"none"});
    for legacy in [
        json!({"vnext":[{"address":"localhost","port":443,"users":[user]}]}),
        json!({"servers":[{"address":"localhost","port":443,"users":[user]}]}),
    ] {
        let client = outbound("vless", legacy);
        assert!(client.validate().is_err());
    }
    let mut direct = user;
    direct["address"] = json!("localhost");
    direct["port"] = json!(443);
    let client = outbound("vless", direct);
    client.validate().unwrap();
    let parsed: VLessOutboundConfig = client.settings_as().unwrap();
    assert_eq!(
        parsed.endpoints()[0].accounts()[0].Flow,
        "xtls-rprx-vision-udp443"
    );
    assert_eq!(parsed.endpoints()[0].Port, 443);
}

#[test]
fn vmess_native_multiplex_and_legacy_mux() {
    for (native, expected) in [
        (json!({}), None),
        (json!({"maxInnerConns":4}), Some((4, 0, 1024, 1024))),
        (json!({"xudpMaxInnerConns":8}), Some((0, 8, 1024, 1024))),
        (
            json!({"maxInnerConns":4,"xudpMaxInnerConns":8,"maxReuseTimes":32,"xudpMaxReuseTimes":64}),
            Some((4, 8, 32, 64)),
        ),
    ] {
        let cfg: OutboundDetourConfig = serde_json::from_value(json!({"protocol":"vmess","mux":{"enabled":true,"concurrency":16},"settings":{"address":"127.0.0.1","port":80,"id":"e641f5ad-9397-41e3-bf1a-e8740dfed019","level":255,"multiplex":native}})).unwrap();
        cfg.validate().unwrap();
        let c: VMessOutboundConfig = cfg.settings_as().unwrap();
        assert_eq!(c.endpoint.account.Level, 255);
        let normalized = c.Multiplex.unwrap().normalized().unwrap();
        assert_eq!(
            normalized.map(|m| {
                assert_eq!(m.XudpProxyUDP443, "reject");
                (
                    m.MaxInnerConns,
                    m.XudpMaxInnerConns,
                    m.MaxReuseTimes,
                    m.XudpMaxReuseTimes,
                )
            }),
            expected
        );
    }
    for setting in [
        json!({"maxInnerConns":-1}),
        json!({"xudpMaxInnerConns":-1}),
        json!({"maxReuseTimes":-1}),
        json!({"xudpMaxReuseTimes":-1}),
        json!({"xudpProxyUDP443":"invalid"}),
    ] {
        assert!(
            serde_json::from_value::<MultiplexConfig>(setting)
                .unwrap()
                .normalized()
                .is_err()
        );
    }
}

#[test]
fn socks_http_and_trojan_account_shapes() {
    let credentials = json!({"user":"my-username","pass":"my-password"});
    let socks = inbound(
        "socks",
        json!({"auth":"password","accounts":[credentials],"udp":false,"ip":"127.0.0.1","userLevel":1}),
    );
    let http = inbound(
        "http",
        json!({"users":[credentials],"allowTransparent":true,"userLevel":1}),
    );
    let s: SocksServerConfig = socks.settings_as().unwrap();
    let h: HTTPServerConfig = http.settings_as().unwrap();
    assert_eq!(s.Accounts[0].Username, "my-username");
    assert_eq!(h.Accounts[0].Password, "my-password");
    assert!(h.Transparent && h.UserLevel == 1 && s.UserLevel == 1);
    let client = outbound(
        "socks",
        json!({"address":"127.0.0.1","port":1234,"user":"test user","pass":"test pass","email":"test@email.com"}),
    );
    assert_eq!(
        client
            .settings_as::<SocksClientConfig>()
            .unwrap()
            .endpoint
            .account
            .Username,
        "test user"
    );
    let old = outbound(
        "http",
        json!({"servers":[{"address":"127.0.0.1","port":1234,"users":[credentials]}]}),
    );
    assert!(old.validate().is_err());
    let flat = outbound(
        "http",
        json!({"address":"127.0.0.1","port":1234,"users":[credentials]}),
    );
    flat.validate().unwrap();
    assert_eq!(
        flat.settings_as::<HTTPClientConfig>().unwrap().endpoints()[0].accounts()[0].Password,
        "my-password"
    );
    let mut tj = outbound(
        "trojan",
        json!({"address":"localhost","port":443,"password":"secret"}),
    );
    tj.validate().unwrap();
    tj.Settings["address"] = json!("public.example.com");
    assert!(tj.validate().is_err());
    let legacy_tj = outbound(
        "trojan",
        json!({"servers":[{"address":"localhost","port":443,"password":"secret"}]}),
    );
    assert!(legacy_tj.validate().is_err());
}

#[test]
fn shadowsocks_single_multi_user_and_2022_identity() {
    let single = inbound(
        "shadowsocks",
        json!({"method":"aes-256-GCM","password":"xray-password"}),
    );
    single.validate().unwrap();
    let multi = inbound(
        "shadowsocks",
        json!({"clients":[{"method":"aes-128-gcm","password":"one"},{"method":"chacha20-ietf-poly1305","password":"two"}],"network":"tcp,udp"}),
    );
    let users = multi.settings_as::<ShadowsocksServerConfig>().unwrap();
    assert_eq!(users.Users.unwrap()[1].account.Password, "two");
    let key = "AAAAAAAAAAAAAAAAAAAAAA==";
    let mut modern = inbound(
        "shadowsocks",
        json!({"method":"2022-blake3-aes-128-gcm","password":key,"users":[{"password":key}]}),
    );
    modern.validate().unwrap();
    modern.Settings["users"][0]["method"] = json!("aes-128-gcm");
    assert!(modern.validate().is_err());
    let mut client = outbound(
        "shadowsocks",
        json!({"address":"localhost","port":1234,"method":"2022-blake3-aes-128-gcm","password":format!("{key}:{key}")}),
    );
    client.validate().unwrap();
    client.Settings["password"] = json!("bad");
    assert!(client.validate().is_err());
}

#[test]
fn firewall_rules_and_custom_replies() {
    let mut c = outbound(
        "freedom",
        json!({"domainStrategy":"AsIs","redirect":"127.0.0.1:3366","userLevel":1,"firewall":[
        {"action":"block","network":"tcp,udp","port":"53,443","ip":["10.0.0.0/8","2001:db8::/32"],"delay":"30-60","logLevel":"debug","reply":{"type":"custom","customResponseData":"Y3VzdG9tIHJlc3BvbnNl"}},
        {"action":"allow","network":["udp"]}]}),
    );
    c.validate().unwrap();
    let freedom: FreedomConfig = c.settings_as().unwrap();
    assert_eq!(freedom.Redirect, "127.0.0.1:3366");
    assert_eq!(
        freedom.Firewall[0].Delay,
        Some(Int32Range { From: 30, To: 60 })
    );
    assert_eq!(freedom.Firewall[0].Network, ["tcp", "udp"]);
    assert!(freedom.Firewall[0].Port.Contains(443));
    c.Settings["firewall"][1]["delay"] = json!(20);
    assert!(c.validate().is_err());
    for response in [
        json!({"type":"http"}),
        json!({"type":"custom","customResponseData":"Y3VzdG9tIHJlc3BvbnNl"}),
    ] {
        let cfg = outbound("blackhole", json!({"response":response}));
        cfg.validate().unwrap();
        assert_eq!(
            cfg.settings_as::<BlackholeConfig>()
                .unwrap()
                .Response
                .unwrap()
                .Type,
            response["type"]
        );
    }
    assert!(
        outbound(
            "blackhole",
            json!({"response":{"type":"custom","customResponseData":"*"}})
        )
        .validate()
        .is_err()
    );
}

#[test]
fn dns_outbound_rules_cannot_mix_legacy_policy() {
    let mut cfg = outbound(
        "dns",
        json!({"rewriteAddress":"8.8.8.8","rewritePort":53,"rewriteNetwork":"tcp","rules":[{"action":"direct","qType":"1,3,23-24"},{"action":"drop","qType":28,"domain":["domain:example.com","full:example.com"]}]}),
    );
    let dns: DNSOutboundConfig = cfg.settings_as().unwrap();
    assert_eq!(dns.Port, 53);
    assert_eq!(
        dns.Rules.unwrap()[0].QType.Ports().collect::<Vec<_>>(),
        [1, 3, 23, 24]
    );
    cfg.Settings["blockTypes"] = json!([65]);
    assert!(
        cfg.validate()
            .unwrap_err()
            .to_string()
            .contains("cannot be mixed")
    );
    cfg.Settings = json!({"blockTypes":[70000]});
    assert!(cfg.validate().is_err());
}

#[test]
fn wireguard_reserved_and_peer_key_formats() {
    let mut cfg = outbound(
        "wireguard",
        json!({"secretKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","peers":[{"publicKey":"ab".repeat(32),"allowedIPs":["::/0","0.0.0.0/0"],"endpoint":"[::1]:51820"}],"reserved":"AQID"}),
    );
    cfg.validate().unwrap();
    assert_eq!(
        cfg.settings_as::<WireGuardConfig>().unwrap().Reserved,
        [1, 2, 3]
    );
    cfg.Settings["reserved"] = json!([1, 2]);
    assert!(cfg.validate().is_err());
}

#[test]
fn asset_urls_must_use_https() {
    for url in [
        "",
        "http://example.com/geoip.dat",
        "ftp://example.com/geoip.dat",
        "https:///geoip.dat",
    ] {
        let cfg: Config =
            serde_json::from_value(json!({"geodata":{"assets":[{"url":url,"file":"geoip.dat"}]}}))
                .unwrap();
        assert!(cfg.validate().is_err());
    }
}

#[test]
fn conflicting_aliases_prefer_go_precedence() {
    let cfg: RouterConfig = serde_json::from_value(json!({
        "rules": [
            {"outboundTag":"d","domain":["a.example"],"domains":["b.example"]},
            {"outboundTag":"d","source":["10.0.0.0/8"],"sourceIP":[]},
            {"outboundTag":"d","domains":["c.example"]}
        ]
    }))
    .unwrap();
    assert_eq!(cfg.RuleList[0].Domain, ["b.example"]);
    assert!(cfg.RuleList[1].Source.is_empty());
    assert_eq!(cfg.RuleList[2].Domain, ["c.example"]);

    let dns: DNSConfig = serde_json::from_value(json!({
        "servers": [
            {"address":"8.8.8.8","expectedIPs":["1.1.1.1"],"expectIPs":["2.2.2.2"]},
            {"address":"1.1.1.1","expectedIPs":[],"expectIPs":["3.3.3.3"]},
            {"address":"1.0.0.1","expectIPs":["4.4.4.4"]}
        ]
    }))
    .unwrap();
    assert_eq!(dns.Servers[0].ExpectedIPs, ["1.1.1.1"]);
    assert_eq!(dns.Servers[1].ExpectedIPs, ["3.3.3.3"]);
    assert_eq!(dns.Servers[2].ExpectedIPs, ["4.4.4.4"]);

    let firewall = outbound(
        "freedom",
        json!({
            "firewall":[{"action":"block","ip":["10.0.0.0/8"],"delay":10,"blockDelay":20}],
            "finalRules":[{"action":"allow"}]
        }),
    );
    firewall.validate().unwrap();
    let rule: FreedomFirewallConfig = serde_json::from_value(json!({
        "action":"block","delay":30,"blockDelay":60
    }))
    .unwrap();
    assert_eq!(rule.Delay, Some(Int32Range { From: 60, To: 60 }));
    let f: FreedomConfig = firewall.settings_as().unwrap();
    assert_eq!(f.Firewall.len(), 1);
    assert_eq!(f.Firewall[0].Delay, Some(Int32Range { From: 20, To: 20 }));

    let final_only = outbound(
        "freedom",
        json!({"finalRules":[{"action":"allow","network":["tcp"]}],"firewall":[]}),
    );
    let f: FreedomConfig = final_only.settings_as().unwrap();
    assert!(f.Firewall.is_empty(), "explicit empty firewall wins");

    let reality: REALITYConfig = serde_json::from_value(json!({
        "dest": "old.example:443",
        "target": 8443,
        "publicKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "password": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
        "shortId": "0123",
        "fingerprint": "chrome"
    }))
    .unwrap();
    assert_eq!(reality.Dest, "localhost:8443");
    assert_eq!(
        reality.PublicKey,
        "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
    );

    let stream: StreamConfig = serde_json::from_value(json!({
        "network": "tcp",
        "method": "websocket",
        "rawSettings": {"acceptProxyProtocol": true},
        "tcpSettings": {"acceptProxyProtocol": false},
        "xhttpSettings": {"path": "/x"},
        "splithttpSettings": {"path": "/split"}
    }))
    .unwrap();
    assert_eq!(stream.Network, "ws");
    assert!(stream.RAWSettings.as_ref().unwrap().AcceptProxyProtocol);
    assert_eq!(stream.XHTTPSettings.unwrap().Path, "/x");

    let dokodemo: DokodemoConfig = serde_json::from_value(json!({
        "allowedNetwork": ["tcp"],
        "network": ["udp"],
        "rewriteAddress": "1.1.1.1",
        "address": "8.8.8.8",
        "rewritePort": 53,
        "port": 5353
    }))
    .unwrap();
    assert_eq!(dokodemo.Network, ["udp"]);
    assert_eq!(dokodemo.Address, "8.8.8.8");
    assert_eq!(dokodemo.Port, 5353);

    let socks: SocksServerConfig = serde_json::from_value(json!({
        "users": [{"user":"u1","pass":"p1"}],
        "accounts": [{"user":"a1","pass":"q1"}]
    }))
    .unwrap();
    assert_eq!(socks.Accounts[0].Username, "a1");
    let http: HTTPServerConfig = serde_json::from_value(json!({
        "users": [{"user":"u1","pass":"p1"}],
        "accounts": [{"user":"a2","pass":"q2"}]
    }))
    .unwrap();
    assert_eq!(http.Accounts[0].Username, "a2");

    let vless: VLessInboundConfig = serde_json::from_value(json!({
        "users": [{"id":"11111111-1111-1111-1111-111111111111"}],
        "clients": []
    }))
    .unwrap();
    assert!(
        vless.Users.is_empty(),
        "explicit empty clients overrides users"
    );

    let dns_out: DNSOutboundConfig = serde_json::from_value(json!({
        "rewriteNetwork": "tcp",
        "network": "udp",
        "rewriteAddress": "1.1.1.1",
        "address": "8.8.8.8",
        "rewritePort": 53,
        "port": 5353
    }))
    .unwrap();
    assert_eq!(dns_out.Network, "udp");
    assert_eq!(dns_out.Address, "8.8.8.8");
    assert_eq!(dns_out.Port, 5353);
}

#[test]
fn fake_dns_serializes_with_upstream_key_and_no_extra_fields() {
    let config: Config =
        serde_json::from_value(json!({"fakeDns":{"ipPool":"198.18.0.0/15","poolSize":1024}}))
            .unwrap();
    let value = serde_json::to_value(&config).unwrap();
    assert!(value.get("fakeDns").is_some());
    assert!(value.get("fakedns").is_none());

    let routing: RouterConfig = serde_json::from_value(json!({
        "domainMatcher": "hybrid",
        "rules": [{"outboundTag":"d","domain":["a.com"],"domains":["b.com"]}]
    }))
    .unwrap();
    let routing = serde_json::to_value(&routing).unwrap();
    assert!(routing.get("domainMatcher").is_none());
    assert!(routing["rules"][0].get("domains").is_none());
    assert_eq!(routing["rules"][0]["domain"], json!(["b.com"]));

    let tls: TLSConfig = serde_json::from_value(json!({
        "pinnedPeerCertificateChainSha256": ["a"],
        "fingerprint": "chrome"
    }))
    .unwrap();
    let tls = serde_json::to_value(&tls).unwrap();
    assert!(tls.get("pinnedPeerCertificateChainSha256").is_none());
    assert_eq!(tls["fingerprint"], "chrome");

    let socket: SocketConfig =
        serde_json::from_value(json!({"tcpNoDelay": false, "mark": 1})).unwrap();
    let socket = serde_json::to_value(&socket).unwrap();
    assert!(socket.get("tcpNoDelay").is_none());

    let least_load: LeastLoadSettings =
        serde_json::from_value(json!({"healthCheck": {"destination":"x"}})).unwrap();
    let least_load = serde_json::to_value(&least_load).unwrap();
    assert!(least_load.get("healthCheck").is_none());

    let vmess: VMessUser = serde_json::from_value(json!({
        "id":"11111111-1111-1111-1111-111111111111",
        "alterId": 4
    }))
    .unwrap();
    let vmess = serde_json::to_value(&vmess).unwrap();
    assert!(vmess.get("alterId").is_none());

    let http: HTTPServerConfig =
        serde_json::from_value(json!({"timeout": 5, "users": []})).unwrap();
    let http = serde_json::to_value(&http).unwrap();
    assert!(http.get("timeout").is_none());
    assert!(http.get("users").is_none());

    let wg: WireGuardConfig = serde_json::from_value(json!({
        "workers": 4, "domainStrategy": "UseIP", "secretKey": ""
    }))
    .unwrap();
    let wg = serde_json::to_value(&wg).unwrap();
    assert!(wg.get("workers").is_none());
    assert!(wg.get("domainStrategy").is_none());
}

#[test]
fn strict_tls_and_outbound_rejections() {
    let mut insecure = inbound("socks", json!({"auth":"noauth"}));
    insecure.StreamSetting = Some(
        serde_json::from_value(json!({
            "security":"tls",
            "tlsSettings":{"allowInsecure":true}
        }))
        .unwrap(),
    );
    assert!(
        insecure
            .validate()
            .unwrap_err()
            .to_string()
            .contains("allowInsecure")
    );
    let mut secure = inbound("socks", json!({"auth":"noauth"}));
    secure.StreamSetting = Some(
        serde_json::from_value(json!({
            "security":"tls",
            "tlsSettings":{"allowInsecure":false,"fingerprint":"chrome"}
        }))
        .unwrap(),
    );
    secure.validate().unwrap();

    for fingerprint in ["unsafe", "not-a-fingerprint"] {
        let mut cfg = inbound("socks", json!({"auth":"noauth"}));
        cfg.StreamSetting = Some(
            serde_json::from_value(json!({
                "security":"tls",
                "tlsSettings":{"fingerprint":fingerprint}
            }))
            .unwrap(),
        );
        assert!(cfg.validate().is_err(), "{fingerprint}");
    }
    for fingerprint in ["chrome", "firefox", "hellochrome_120", "randomized"] {
        let mut cfg = inbound("socks", json!({"auth":"noauth"}));
        cfg.StreamSetting = Some(
            serde_json::from_value(json!({
                "security":"tls",
                "tlsSettings":{"fingerprint":fingerprint}
            }))
            .unwrap(),
        );
        cfg.validate().unwrap();
    }

    let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let reality = inbound("vless", json!({"decryption":"none"}));
    let mut reality = reality;
    reality.StreamSetting = Some(
        serde_json::from_value(json!({
            "security":"reality",
            "realitySettings":{
                "publicKey": key, "shortId":"", "fingerprint":"chrome"
            }
        }))
        .unwrap(),
    );
    reality.validate().unwrap();
    for fingerprint in ["unsafe", "hellogolang", "bogus"] {
        let mut bad = reality.clone();
        bad.StreamSetting
            .as_mut()
            .unwrap()
            .REALITYSettings
            .as_mut()
            .unwrap()
            .Fingerprint = fingerprint.into();
        assert!(bad.validate().is_err(), "{fingerprint}");
    }

    let proxy = OutboundDetourConfig {
        Protocol: "freedom".into(),
        Settings: json!({}),
        ProxySettings: Some(Default::default()),
        ..Default::default()
    };
    assert!(proxy.validate().is_err());

    for (protocol, legacy) in [
        (
            "http",
            json!({"servers":[{"address":"127.0.0.1","port":80}]}),
        ),
        (
            "socks",
            json!({"servers":[{"address":"127.0.0.1","port":80}]}),
        ),
        (
            "trojan",
            json!({"servers":[{"address":"localhost","port":443,"password":"x"}]}),
        ),
        (
            "shadowsocks",
            json!({"servers":[{"address":"localhost","port":443,"method":"aes-128-gcm","password":"x"}]}),
        ),
        (
            "vless",
            json!({"vnext":[{"address":"localhost","port":443,"users":[]}]}),
        ),
        (
            "vmess",
            json!({"vnext":[{"address":"localhost","port":443,"users":[]}]}),
        ),
    ] {
        let cfg = outbound(protocol, legacy);
        assert!(cfg.validate().is_err(), "{protocol}");
    }
}

#[test]
fn strict_api_geodata_finalmask_and_freedom_validation() {
    let api: Config = serde_json::from_value(json!({
        "api": {"tag": "", "listen": "127.0.0.1:10085"}
    }))
    .unwrap();
    assert!(api.validate().unwrap_err().to_string().contains("API tag"));
    let api: Config = serde_json::from_value(json!({"api":{"tag":"api"}})).unwrap();
    api.validate().unwrap();

    for cron in [
        "invalid",
        "@every 59s",
        "@every 59.999s",
        "* * * * * *",
        "@reboot",
    ] {
        let cfg: Config =
            serde_json::from_value(json!({"geodata":{"cron":cron,"assets":[]}})).unwrap();
        assert!(cfg.validate().is_err(), "{cron}");
    }
    for cron in ["* * * * *", "@every 1m", "@daily", "0 0 1 1 *"] {
        let cfg: Config =
            serde_json::from_value(json!({"geodata":{"cron":cron,"assets":[]}})).unwrap();
        cfg.validate().unwrap_or_else(|e| panic!("{cron}: {e}"));
    }
    for file in [
        "../geoip.dat",
        "/etc/geoip.dat",
        "geoip.lua",
        "geoip",
        ".dat",
        "",
    ] {
        let cfg: Config = serde_json::from_value(json!({
            "geodata":{"assets":[{"url":"https://example.com/geoip.dat","file":file}]}
        }))
        .unwrap();
        assert!(cfg.validate().is_err(), "{file:?}");
    }
    let many: Vec<Value> = (0..101)
        .map(|_| json!({"url":"https://example.com/geoip.dat","file":"geoip.dat"}))
        .collect();
    let cfg: Config =
        serde_json::from_value(json!({"geodata":{"cron":"@daily","assets":many}})).unwrap();
    assert!(cfg.validate().is_err());
    assert_eq!(
        migrate_geodata_url(
            "https://github.com/XTLS/xray-rules-dat/releases/download/latest/geoip.dat"
        ),
        "https://github.com/XTLS/xray-rules-dat/releases/download/latest/geoip.dat.gz"
    );
    assert_eq!(
        migrate_geodata_url("https://example.com/geoip.dat"),
        "https://example.com/geoip.dat"
    );

    let make_inbound = |finalmask: Value| {
        let mut cfg = inbound("socks", json!({"auth":"noauth"}));
        cfg.StreamSetting =
            Some(serde_json::from_value(json!({"network":"raw","finalmask":finalmask})).unwrap());
        cfg
    };
    make_inbound(json!({
        "tcp": [{"type":"filter"},{"type":"header-custom"},{"type":"proxy-protocol"},{"type":"fragment"},{"type":"sudoku"},{"type":"xmc"}],
        "udp": [{"type":"filter"},{"type":"header-custom"},{"type":"mkcp-legacy"},{"type":"noise"},{"type":"salamander"},{"type":"sudoku"},{"type":"xdns"},{"type":"xicmp"},{"type":"realm"},{"type":"udphop"},{"type":"turn"}]
    }))
    .validate()
    .unwrap();
    assert!(
        make_inbound(json!({"tcp":[{"type":"noise"}]}))
            .validate()
            .is_err()
    );
    assert!(
        make_inbound(json!({"udp":[{"type":"xmc"}]}))
            .validate()
            .is_err()
    );
    assert!(
        make_inbound(json!({"tcp":[{"type":""}]}))
            .validate()
            .is_err()
    );

    let noise = outbound("freedom", json!({"noise":{"type":"str","packet":"x"}}));
    assert!(noise.validate().is_err());
    let noises = outbound(
        "freedom",
        json!({"noises":[{"type":"str","packet":"hello"}]}),
    );
    noises.validate().unwrap();

    for protocol in ["http", "tls", "quic", "fakedns", "bittorrent"] {
        let sniff: SniffingConfig = serde_json::from_value(
            json!({"enabled":true,"destOverride":[protocol.to_uppercase()]}),
        )
        .unwrap();
        assert_eq!(sniff.DestOverride, [protocol]);
    }
}

#[test]
fn amneziawg_3_1_schema_validation_and_protobuf_roundtrip() {
    let secret = "11".repeat(32);
    let peer_pub = "22".repeat(32);
    let hp_key = "33".repeat(32);
    let relay_key = "44".repeat(32);
    let full_settings = json!({
        "noKernelTun": true,
        "secretKey": secret,
        "address": ["10.0.0.2/32", "fd00::2/128"],
        "mtu": 1280,
        "jc": 4,
        "jmin": 40,
        "jmax": 70,
        "s1": 15,
        "s2": 18,
        "s3": 20,
        "s4": 24,
        "h1": "100000-100999",
        "h2": "200000-200999",
        "h3": "300000-300999",
        "h4": 400000,
        "i1": "<b 0xdeadbeef><t><c><r 8><rc 4><rd 4>",
        "i2": "<b 0xcafe><dz 2>",
        "header_protection_key": hp_key,
        "content_padding_addition": "16-64",
        "rekey_after_time": "100-120",
        "rekey_timeout": "4-6",
        "reject_after_time": "170-180",
        "keepalive_timeout": "8-12",
        "max_handshake_attempts": "15-20",
        "random_trailers": true,
        "disable_cookies": true,
        "peers": [{
            "publicKey": peer_pub,
            "endpoint": "127.0.0.1:51820",
            "keepAlive": "20-30",
            "allowedIPs": ["0.0.0.0/0", "::/0"],
            "relay_key": relay_key,
            "relay_path": "0102030405060708"
        }]
    });

    for proto in ["wireguard", "amneziawg", "awg"] {
        let out = outbound(proto, full_settings.clone());
        out.validate().unwrap();
        let inb = inbound(proto, full_settings.clone());
        inb.validate().unwrap();
    }

    // CamelCase / PascalCase aliases also work.
    let alias_cfg = outbound(
        "amneziawg",
        json!({
            "secretKey": secret,
            "Jc": 3,
            "Jmin": 10,
            "Jmax": 20,
            "S1": 12,
            "S2": 12,
            "S3": 12,
            "S4": 12,
            "H1": 101,
            "H2": "201-202",
            "H3": 301,
            "H4": 401,
            "I1": "<b 0x0102><r 4>",
            "headerProtectionKey": hp_key,
            "contentPaddingAddition": "0-32",
            "randomTrailers": true,
            "disableCookies": false,
            "peers": [{
                "publicKey": peer_pub,
                "endpoint": "127.0.0.1:51820",
                "persistentKeepalive": "22-28",
                "relayKey": relay_key,
                "relayPath": "aabb"
            }]
        }),
    );
    alias_cfg.validate().unwrap();

    // Protobuf roundtrip preserves all AWG 3.1 options.
    #[cfg(feature = "extra-formats")]
    {
        let root = Config {
            OutboundConfigs: vec![outbound("wireguard", full_settings)],
            ..Default::default()
        };
        let pb = crate::loader::encode_protobuf_config(&root).unwrap();
        let decoded = crate::loader::decode_protobuf_config(&pb).unwrap();
        let wg: WireGuardConfig = decoded.OutboundConfigs[0].settings_as().unwrap();
        assert_eq!(wg.Jc, Some(4));
        assert_eq!(wg.Jmin, Some(40));
        assert_eq!(wg.Jmax, Some(70));
        assert_eq!((wg.S1, wg.S2, wg.S3, wg.S4), (Some(15), Some(18), Some(20), Some(24)));
        assert_eq!(wg.H1, Some(AwgUintRange::new(100000, 100999)));
        assert_eq!(wg.H4, Some(AwgUintRange::single(400000)));
        assert_eq!(wg.I1, "<b 0xdeadbeef><t><c><r 8><rc 4><rd 4>");
        assert_eq!(wg.HeaderProtectionKey, hp_key);
        assert_eq!(wg.ContentPaddingAddition, Some(AwgUintRange::new(16, 64)));
        assert_eq!(wg.RandomTrailers, Some(true));
        assert_eq!(wg.DisableCookies, Some(true));
        assert_eq!(wg.Peers[0].KeepAlive, Some(AwgUintRange::new(20, 30)));
        assert_eq!(wg.Peers[0].RelayKey, relay_key);
        assert_eq!(wg.Peers[0].RelayPath, "0102030405060708");
    }
    #[cfg(not(feature = "extra-formats"))]
    let _ = (&full_settings, &hp_key);

    // Validation rejections:
    // 1. jmin > jmax
    assert!(
        outbound(
            "wireguard",
            json!({"secretKey": secret, "jmin": 50, "jmax": 40, "peers": [{"publicKey": peer_pub}]})
        )
        .validate()
        .is_err()
    );
    assert!(
        outbound(
            "wireguard",
            json!({"secretKey": secret, "jmin": 10, "peers": [{"publicKey": peer_pub}]})
        )
        .validate()
        .is_err()
    );
    // 2. Overlapping H1-H4 (including overlap with default H2=2)
    assert!(
        outbound(
            "wireguard",
            json!({"secretKey": secret, "h1": "1-2", "peers": [{"publicKey": peer_pub}]})
        )
        .validate()
        .is_err()
    );
    assert!(
        outbound(
            "wireguard",
            json!({"secretKey": secret, "h1": "100-200", "h2": "200-300", "peers": [{"publicKey": peer_pub}]})
        )
        .validate()
        .is_err()
    );
    // 3. HeaderProtectionKey requires s1..s4 >= 12
    assert!(
        outbound(
            "wireguard",
            json!({"secretKey": secret, "s1": 12, "s2": 12, "s3": 11, "s4": 12, "header_protection_key": hp_key, "peers": [{"publicKey": peer_pub}]})
        )
        .validate()
        .is_err()
    );
    // 4. Invalid I1 specs
    for bad_i1 in ["<b 0x123>", "<unknown 5>", "<r 10", "<r -1>", "<b 0x00>\n"] {
        assert!(
            outbound(
                "wireguard",
                json!({"secretKey": secret, "i1": bad_i1, "peers": [{"publicKey": peer_pub}]})
            )
            .validate()
            .is_err(),
            "expected error for i1={bad_i1:?}"
        );
    }
    // 5. Invalid relay_path (> 64 bytes or bad hex)
    assert!(
        outbound(
            "wireguard",
            json!({"secretKey": secret, "peers": [{"publicKey": peer_pub, "relay_path": "aa".repeat(65)}]})
        )
        .validate()
        .is_err()
    );
    assert!(
        outbound(
            "wireguard",
            json!({"secretKey": secret, "peers": [{"publicKey": peer_pub, "relay_path": "zz"}]})
        )
        .validate()
        .is_err()
    );
}

#[test]
fn wg_obfs_and_phobos_schema_validation() {
    let secret = "11".repeat(32);
    let peer_pub = "22".repeat(32);
    // Valid wg-obfuscator (STUN/MEDIA) and wgobfs
    for obfs in [
        json!({"type": "wg-obfuscator", "key": "secret", "masking": "stun", "max_dummy": 16}),
        json!({"type": "phobos", "key": "secret", "masking": "media", "media_pt": 96, "media_clock": 30}),
        json!({"type": "wgobfs", "key": "secret"}),
    ] {
        outbound(
            "wireguard",
            json!({"secretKey": secret, "peers": [{"publicKey": peer_pub}], "obfs": obfs}),
        )
        .validate()
        .unwrap();
    }
    // Reject TLS masking on UDP WireGuard
    assert!(
        outbound(
            "wireguard",
            json!({"secretKey": secret, "peers": [{"publicKey": peer_pub}], "obfs": {"type": "phobos", "key": "k", "masking": "tls"}})
        )
        .validate()
        .is_err()
    );
    // Reject combining obfs with AmneziaWG
    assert!(
        outbound(
            "wireguard",
            json!({"secretKey": secret, "s1": 12, "peers": [{"publicKey": peer_pub}], "obfs": {"type": "wgobfs", "key": "k"}})
        )
        .validate()
        .is_err()
    );
    // Valid Phobos SOCKS5 inbound & outbound across all masking modes
    for masking in ["none", "stun", "media", "tls"] {
        outbound(
            "phobos",
            json!({"address": "127.0.0.1", "port": 1080, "key": "k", "masking": masking}),
        )
        .validate()
        .unwrap();
        inbound(
            "phobos",
            json!({"key": "k", "masking": masking, "username": "u", "password": "p"}),
        )
        .validate()
        .unwrap();
    }
    assert!(
        outbound("phobos", json!({"address": "127.0.0.1", "port": 1080, "key": ""}))
            .validate()
            .is_err()
    );
}

#[test]
fn fedarisha_s3_bypass_schema_validation() {
    for proto in ["fedarisha", "s3bypass", "s3-bypass"] {
        outbound(
            proto,
            json!({
                "storage": {
                    "type": "s3",
                    "bucket": "my-bucket",
                    "endpoint": "https://s3.example.com",
                    "region": "us-east-1",
                    "accessKey": "AKIA",
                    "secretKey": "SECRET"
                },
                "tuning": {"pollIntervalMs": 50, "writeIntervalMs": 10}
            }),
        )
        .validate()
        .unwrap();
        inbound(
            proto,
            json!({
                "storage": {"type": "local", "localDir": "/tmp/fedarisha-test"}
            }),
        )
        .validate()
        .unwrap();
    }
    // Missing credentials or endpoint/region rejected
    assert!(
        outbound("s3bypass", json!({"storage": {"type": "s3", "bucket": "b"}}))
            .validate()
            .is_err()
    );
    assert!(
        outbound("fedarisha", json!({"storage": {}}))
            .validate()
            .is_err()
    );
}
