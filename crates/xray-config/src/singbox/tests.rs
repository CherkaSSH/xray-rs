use super::*;

fn wg() -> Value {
    json!({
        "tag":"wg", "protocol":"wireguard", "settings":{
            "secretKey":"01".repeat(32), "address":["10.1.0.2/32"], "reserved":[1,2,3],
            "peers":[{"endpoint":"[2001:db8::1]:51820", "publicKey":"02".repeat(32),
                "preSharedKey":"03".repeat(32), "keepAlive":25,"allowedIPs":["::/0"]}]
        }
    })
}

fn mixed() -> Value {
    let mut awg = wg();
    awg["protocol"] = json!("awg");
    awg["settings"]["h1"] = json!("11-19");
    json!({
        "log":{"loglevel":"error"}, "dns":{"hosts":{"local.test":"192.0.2.1"}, "servers":["localhost"]},
        "inbounds":[{"type":"mixed","tag":"entry","listen":"127.0.0.1","listen_port":1080}],
        "outbounds":[{"type":"selector","tag":"vpn","outbounds":["wg","v"]}, awg,
            {"type":"vless","tag":"v","server":"vpn.test","server_port":443,"uuid":"d4b8aa85-86c0-4b9e-953e-35e2f31a2b7c",
             "tls":{"enabled":true,"server_name":"vpn.test"},"transport":{"type":"ws","path":"/edge"}}],
        "routing":{"rules":[{"type":"field","inboundTag":["entry"],"outboundTag":"vpn"}]},
        "experimental":{"clash_api":{"external_controller":"127.0.0.1:9090"}}
    })
}

#[test]
fn mixed_handlers_do_not_reinterpret_native_sections() -> Result<()> {
    let input = mixed();
    let native = to_native(input.clone())?;
    for key in ["log", "dns", "routing", "experimental"] {
        assert_eq!(native[key], input[key]);
    }
    assert_eq!(
        native["outbounds"][0]["settings"]["outbounds"],
        json!(["wg", "v"])
    );
    assert_eq!(native["outbounds"][1], input["outbounds"][1]);
    assert_eq!(
        native["outbounds"][2]["streamSettings"]["wsSettings"]["path"],
        "/edge"
    );
    assert_eq!(native["outbounds"][2]["streamSettings"]["security"], "tls");
    assert_eq!(to_native(native.clone())?, native);
    let mut conflict = input;
    conflict["route"] = json!({"final":"wg"});
    assert!(
        to_native(conflict)
            .unwrap_err()
            .to_string()
            .contains("routing")
    );
    Ok(())
}

#[test]
fn common_config_round_trips_with_credentials_and_routes() -> Result<()> {
    let input = json!({
        "inbounds":[{"type":"socks","tag":"entry","listen_port":1080,"users":[{"username":"a","password":"secret"}]}],
        "outbounds":[{"type":"trojan","tag":"via","server":"remote.test","server_port":443,"password":"pw",
            "tls":{"enabled":true,"server_name":"remote.test","alpn":["h2"]},"transport":{"type":"grpc","service_name":"edge"}},
            {"type":"direct","tag":"local"}],
        "route":{"rules":[{"domain_suffix":["example.org"],"outbound":"via"}],"final":"local"}
    });
    let native = to_xray(input)?;
    assert_eq!(
        native["inbounds"][0]["settings"]["accounts"][0]["pass"],
        "secret"
    );
    assert_eq!(
        native["outbounds"][0]["streamSettings"]["grpcSettings"]["serviceName"],
        "edge"
    );
    let back = to_singbox(native.clone())?;
    assert_eq!(back["inbounds"][0]["users"][0]["username"], "a");
    assert_eq!(back["outbounds"][0]["password"], "pw");
    assert_eq!(back["outbounds"][0]["tls"]["server_name"], "remote.test");
    assert_eq!(back["route"]["final"], "local");
    assert_eq!(to_xray(back)?, native);
    Ok(())
}

#[test]
fn wireguard_endpoint_preserves_remote_and_local_addresses() -> Result<()> {
    let sing = to_singbox(json!({"outbounds":[wg(),{"protocol":"freedom","tag":"local"}]}))?;
    let ep = &sing["endpoints"][0];
    assert_eq!(sing["route"]["final"], "wg");
    assert_eq!(ep["address"][0], "10.1.0.2/32");
    assert_eq!(ep["peers"][0]["address"], "2001:db8::1");
    assert_eq!(ep["peers"][0]["persistent_keepalive_interval"], 25);
    let back = to_xray(sing)?;
    assert_eq!(
        back["outbounds"][1]["settings"]["reserved"],
        json!([1, 2, 3])
    );
    assert_eq!(
        back["outbounds"][1]["settings"]["peers"][0]["endpoint"],
        "[2001:db8::1]:51820"
    );
    let legacy = to_xray(
        json!({"outbounds":[{"type":"wireguard", "server":"peer.test", "server_port":2345,
        "local_address":["10.1.0.2/32"], "private_key":"01".repeat(32), "peer_public_key":"02".repeat(32)}]}),
    )?;
    assert_eq!(
        legacy["outbounds"][0]["settings"]["peers"][0]["endpoint"],
        "peer.test:2345"
    );
    Ok(())
}

#[test]
fn extensions_never_become_plain_wireguard() {
    for path in [
        "/protocol",
        "/settings/jc",
        "/settings/Jmin",
        "/settings/peers/0/keepAlive",
        "/settings/peers/0/relayKey",
        "/settings/obfs",
    ] {
        let mut handler = wg();
        match path {
            "/protocol" => handler["protocol"] = json!("amneziawg"),
            "/settings/peers/0/keepAlive" => {
                handler["settings"]["peers"][0]["keepAlive"] = json!("25-31")
            }
            "/settings/peers/0/relayKey" => {
                handler["settings"]["peers"][0]["relayKey"] = json!("04".repeat(32))
            }
            "/settings/obfs" => {
                handler["settings"]["obfs"] = json!({"type":"phobos","key":"secret"})
            }
            _ => handler["settings"][path.trim_start_matches("/settings/")] = json!(1),
        }
        let root = json!({"outbounds":[handler]});
        for err in [
            to_xray(root.clone()).unwrap_err(),
            to_singbox(root).unwrap_err(),
        ] {
            let message = err.to_string();
            assert!(message.contains("outbounds[0]"), "{path}: {message}");
            assert!(!message.contains(&"01".repeat(32)));
        }
    }
}

#[cfg(feature = "extra-formats")]
#[test]
fn load_mixed_jsonc_yaml_and_toml_and_convert_protobuf() -> Result<()> {
    use crate::loader::{decode_document, encode_document, encode_protobuf_config, load_config};
    let dir = tempfile::tempdir()?;
    for format in ["jsonc", "yaml", "toml"] {
        let path = dir.path().join(format!("vpn.{format}"));
        let mut text = encode_document(&mixed(), format)?;
        if format == "jsonc" {
            text.insert_str(0, "// mixed config\n");
        }
        std::fs::write(&path, text)?;
        let cfg = load_config(&[path], None)?;
        assert_eq!(cfg.OutboundConfigs[1].Settings["h1"], "11-19");
        assert_eq!(cfg.OutboundConfigs[2].Settings["address"], "vpn.test");
    }
    let cfg = parse_config_value(
        json!({"outbounds":[{"type":"socks","server":"127.0.0.1","server_port":1080,"username":"test","password":"pw"}]}),
    )?;
    let pb = encode_protobuf_config(&cfg)?;
    let value = decode_document(pb, "test.pb", "auto")?;
    let sing = to_singbox(value)?;
    assert_eq!(sing["outbounds"][0]["username"], "test");
    assert_eq!(sing["outbounds"][0]["server_port"], 1080);
    Ok(())
}
