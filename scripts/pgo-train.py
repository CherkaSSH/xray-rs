#!/usr/bin/env python3
"""Self-contained multi-protocol PGO workload for xray-rs.

Exercises CLI version, SOCKS5 bulk + echo RTT, VLESS+TLS, VLESS+WS,
Shadowsocks-2022 AES-128-GCM, VMess AEAD AES-128-GCM, and GeoData routing.
"""
import base64, hashlib, json, os, socket, subprocess, sys, tempfile, threading, time, uuid

BIN = sys.argv[1]
ASSET_DIR = os.path.abspath(".cache/xray-upstream")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait_port(port):
    for _ in range(250):
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.05)
            s.close()
            return
        except OSError:
            time.sleep(0.01)
    raise RuntimeError(f"port {port} did not open")


def run_sink(stop_ev):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    srv.listen(64)
    srv.settimeout(0.1)

    def loop():
        while not stop_ev.is_set():
            try:
                c, _ = srv.accept()
            except socket.timeout:
                continue

            def drain(conn):
                buf = bytearray(65536)
                while conn.recv_into(buf):
                    pass
                conn.close()

            threading.Thread(target=drain, args=(c,), daemon=True).start()
        srv.close()

    threading.Thread(target=loop, daemon=True).start()
    return port


def run_echo(stop_ev):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    srv.listen(32)
    srv.settimeout(0.1)

    def loop():
        while not stop_ev.is_set():
            try:
                c, _ = srv.accept()
            except socket.timeout:
                continue

            def echo(conn):
                try:
                    while True:
                        d = conn.recv(4096)
                        if not d:
                            break
                        conn.sendall(d)
                finally:
                    conn.close()

            threading.Thread(target=echo, args=(c,), daemon=True).start()
        srv.close()

    threading.Thread(target=loop, daemon=True).start()
    return port


def send_socks(socks_port, sink_port, mb=16):
    c = socket.create_connection(("127.0.0.1", socks_port))
    c.sendall(b"\x05\x01\x00")
    assert c.recv(2) == b"\x05\x00"
    c.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + sink_port.to_bytes(2, "big"))
    assert len(c.recv(10)) == 10
    chunk = b"\x5a" * 65536
    for _ in range(mb * 16):
        c.sendall(chunk)
    c.shutdown(socket.SHUT_WR)
    c.close()


def echo_socks(socks_port, echo_port, rounds=128):
    c = socket.create_connection(("127.0.0.1", socks_port))
    c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    c.sendall(b"\x05\x01\x00")
    assert c.recv(2) == b"\x05\x00"
    c.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + echo_port.to_bytes(2, "big"))
    assert len(c.recv(10)) == 10
    msg = b"x" * 128
    for _ in range(rounds):
        c.sendall(msg)
        got = b""
        while len(got) < len(msg):
            got += c.recv(len(msg) - len(got))
    c.close()


# Self-signed ECDSA P-256 test fixture (SAN: DNS:bench.local) for local loopback PGO training.
TEST_CERT_PEM = """-----BEGIN CERTIFICATE-----
MIIBvjCCAWSgAwIBAgIUUDcmsL+lwweoBrZnO/0+BORlPCMwCgYIKoZIzj0EAwIw
JjERMA8GA1UEAwwIWHJheSBJbmMxETAPBgNVBAoMCFhyYXkgSW5jMB4XDTI2MTIy
ODA5NDQxMVoXDTI3MDMyODEwNDQxMVowJjERMA8GA1UEAwwIWHJheSBJbmMxETAP
BgNVBAoMCFhyYXkgSW5jMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE/mUFdKBx
pbSv54Au1aeCxUPY7PAxqFeLPnjND6abrebVWHphbfRrRGO44RRBdw4CcYhYboIj
8l6ccb5L6LR5laNwMG4wFgYDVR0RBA8wDYILYmVuY2gubG9jYWwwDwYDVR0PAQH/
BAUDAwegADATBgNVHSUEDDAKBggrBgEFBQcDATAdBgNVHQ4EFgQUAx8k/ed4ogNN
Rj3p1QdQo6W8BdwwDwYDVR0TAQH/BAUwAwEBADAKBggqhkjOPQQDAgNIADBFAiEA
4PIiAwkE5TrlUgZqJJ2q0gjuwP09e9BqBYPQ8CjDYZ4CIAzTTnjdwSUImNSrS9QL
o+RO9xdRDMh373/vU1kz73nB
-----END CERTIFICATE-----
"""

TEST_KEY_PEM = """-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgoIRDrO1s4nBeSVDr
72y6FtcPtG/EwY3SVjRXSw+oozuhRANCAAT+ZQV0oHGltK/ngC7Vp4LFQ9js8DGo
V4s+eM0Ppput5tVYemFt9GtEY7jhFEF3DgJxiFhugiPyXpxxvkvotHmV
-----END PRIVATE KEY-----
"""


def make_ephemeral_cert(td):
    cert_path = os.path.join(td, "cert.pem")
    key_path = os.path.join(td, "key.pem")
    with open(cert_path, "w") as f:
        f.write(TEST_CERT_PEM)
    with open(key_path, "w") as f:
        f.write(TEST_KEY_PEM)
    b64 = "".join(l.strip() for l in TEST_CERT_PEM.splitlines() if not l.startswith("-----"))
    pin = hashlib.sha256(base64.b64decode(b64)).hexdigest()
    return cert_path, key_path, pin


def run_cfg(cfg, fn, env=None):
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(cfg, f)
        path = f.name
    p = subprocess.Popen(
        [BIN, "run", "-c", path],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=env,
    )
    try:
        fn()
    finally:
        p.terminate()
        try:
            p.wait(timeout=3)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
        os.unlink(path)


def main():
    subprocess.run([BIN, "version"], check=True, stdout=subprocess.DEVNULL)
    stop = threading.Event()
    sink_port = run_sink(stop)
    echo_port = run_echo(stop)
    try:
        # 1. SOCKS5 -> Freedom (bulk + echo)
        sp = free_port()
        run_cfg(
            {
                "log": {"loglevel": "none"},
                "inbounds": [
                    {
                        "listen": "127.0.0.1",
                        "port": sp,
                        "protocol": "socks",
                        "settings": {"udp": False},
                    }
                ],
                "outbounds": [{"protocol": "freedom"}],
            },
            lambda: (wait_port(sp), send_socks(sp, sink_port, mb=16), echo_socks(sp, echo_port)),
        )

        # 2. Encrypted & framed tunnels
        uid = str(uuid.uuid4())
        psk = base64.b64encode(os.urandom(16)).decode()
        with tempfile.TemporaryDirectory() as td:
            cases = [
                (
                    "vmess",
                    {"tag": "t-in", "protocol": "vmess", "settings": {"clients": [{"id": uid}]}},
                    {
                        "tag": "t-out",
                        "protocol": "vmess",
                        "settings": {"address": "127.0.0.1", "port": 0, "id": uid, "security": "aes-128-gcm"},
                    },
                ),
                (
                    "ss2022",
                    {
                        "tag": "t-in",
                        "protocol": "shadowsocks",
                        "settings": {"method": "2022-blake3-aes-128-gcm", "password": psk, "network": "tcp"},
                    },
                    {
                        "tag": "t-out",
                        "protocol": "shadowsocks",
                        "settings": {"address": "127.0.0.1", "port": 0, "method": "2022-blake3-aes-128-gcm", "password": psk},
                    },
                ),
                (
                    "vless-ws",
                    {
                        "tag": "t-in",
                        "protocol": "vless",
                        "settings": {"clients": [{"id": uid}], "decryption": "none"},
                        "streamSettings": {"network": "ws", "wsSettings": {"path": "/ws"}},
                    },
                    {
                        "tag": "t-out",
                        "protocol": "vless",
                        "settings": {"address": "127.0.0.1", "port": 0, "id": uid, "encryption": "none"},
                        "streamSettings": {"network": "ws", "wsSettings": {"path": "/ws"}},
                    },
                ),
            ]
            cert = make_ephemeral_cert(td)
            if cert is not None:
                cert_pem, key_pem, pin = cert
                cases.append(
                    (
                        "vless-tls",
                        {
                            "tag": "t-in",
                            "protocol": "vless",
                            "settings": {"clients": [{"id": uid}], "decryption": "none"},
                            "streamSettings": {
                                "network": "tcp",
                                "security": "tls",
                                "tlsSettings": {"certificates": [{"certificateFile": cert_pem, "keyFile": key_pem}]},
                            },
                        },
                        {
                            "tag": "t-out",
                            "protocol": "vless",
                            "settings": {"address": "127.0.0.1", "port": 0, "id": uid, "encryption": "none"},
                            "streamSettings": {
                                "network": "tcp",
                                "security": "tls",
                                "tlsSettings": {"pinnedPeerCertSha256": pin, "serverName": "bench.local"},
                            },
                        },
                    )
                )

            for _name, inb, outb in cases:
                sp, tp = free_port(), free_port()
                inb["listen"] = "127.0.0.1"
                inb["port"] = tp
                outb["settings"]["port"] = tp
                run_cfg(
                    {
                        "log": {"loglevel": "none"},
                        "inbounds": [
                            {"tag": "s-in", "listen": "127.0.0.1", "port": sp, "protocol": "socks", "settings": {"udp": False}},
                            inb,
                        ],
                        "outbounds": [outb, {"tag": "direct", "protocol": "freedom"}],
                        "routing": {
                            "rules": [
                                {"type": "field", "inboundTag": ["s-in"], "outboundTag": "t-out"},
                                {"type": "field", "inboundTag": ["t-in"], "outboundTag": "direct"},
                            ]
                        },
                    },
                    lambda sp=sp: (wait_port(sp), send_socks(sp, sink_port, mb=16)),
                )

        # 3. Geodata routing if asset files exist
        if os.path.exists(os.path.join(ASSET_DIR, "geosite.dat")):
            gp = free_port()
            env = os.environ.copy()
            env["XRAY_LOCATION_ASSET"] = ASSET_DIR
            run_cfg(
                {
                    "log": {"loglevel": "none"},
                    "inbounds": [
                        {"listen": "127.0.0.1", "port": gp, "protocol": "socks", "settings": {"udp": False}}
                    ],
                    "outbounds": [
                        {"tag": "direct", "protocol": "freedom"},
                        {"tag": "block", "protocol": "blackhole"},
                    ],
                    "routing": {
                        "domainStrategy": "IPIfNonMatch",
                        "rules": [
                            {"type": "field", "domain": ["geosite:category-ads-all"], "outboundTag": "block"},
                            {"type": "field", "domain": ["geosite:cn"], "outboundTag": "direct"},
                            {"type": "field", "ip": ["geoip:private", "geoip:cn"], "outboundTag": "direct"},
                        ],
                    },
                },
                lambda: (wait_port(gp), time.sleep(0.1)),
                env=env,
            )
    finally:
        stop.set()


if __name__ == "__main__":
    main()
