#!/usr/bin/env python3
"""Privileged Linux network tests for xray-rs (intended to run inside --privileged Docker or unshare -n)."""

import base64
import json
import os
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

RS_BIN = os.environ.get("XRAY_RS_BIN", "/bin-rs/xray-rs")
GO_BIN = os.environ.get("XRAY_GO_BIN", "/bin-go/xray")
IP = os.environ.get("IP_BIN", shutil.which("ip") or "ip")
IPT = os.environ.get("IPT_BIN", shutil.which("iptables") or "iptables")
IP6T = os.environ.get("IP6T_BIN", shutil.which("ip6tables") or "ip6tables")

ALLOW_ALL = [{"action": "allow"}]


def run(cmd, check=True, env=None):
    res = subprocess.run(cmd, capture_output=True, text=True, env=env)
    if check and res.returncode != 0:
        raise RuntimeError(
            f"cmd {cmd} failed (rc={res.returncode})\nstdout: {res.stdout}\nstderr: {res.stderr}"
        )
    return res


def free_tcp(family=socket.AF_INET, host="127.0.0.1"):
    with socket.socket(family, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        return s.getsockname()[1]


def free_udp(family=socket.AF_INET, host="127.0.0.1"):
    with socket.socket(family, socket.SOCK_DGRAM) as s:
        s.bind((host, 0))
        return s.getsockname()[1]


def wait_tcp(host, port, family=socket.AF_INET, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.socket(family, socket.SOCK_STREAM) as s:
                s.settimeout(0.2)
                s.connect((host, port))
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"timed out waiting for TCP {host}:{port}")


def wait_link(name, exists=True, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        present = run([IP, "link", "show", name], check=False).returncode == 0
        if present == exists:
            return
        time.sleep(0.05)
    state = "appear" if exists else "disappear"
    raise RuntimeError(f"timed out waiting for link {name} to {state}")


def stop_proc(proc, sig=signal.SIGTERM, timeout=5.0):
    if proc.poll() is None:
        proc.send_signal(sig)
    try:
        out, _ = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, _ = proc.communicate(timeout=2.0)
    return out


def start_echo(family=socket.AF_INET, host="127.0.0.1"):
    stop = threading.Event()
    ts = socket.socket(family, socket.SOCK_STREAM)
    ts.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ts.bind((host, 0))
    ts.listen(64)
    ts.settimeout(0.2)
    port = ts.getsockname()[1]

    us = socket.socket(family, socket.SOCK_DGRAM)
    us.bind((host, port))
    us.settimeout(0.2)

    def tcp_conn(conn):
        with conn:
            conn.settimeout(5.0)
            while True:
                data = conn.recv(65536)
                if not data:
                    break
                conn.sendall(data)

    def tcp_loop():
        while not stop.is_set():
            try:
                conn, _ = ts.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=tcp_conn, args=(conn,), daemon=True).start()

    def udp_loop():
        while not stop.is_set():
            try:
                data, addr = us.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            us.sendto(data, addr)

    threading.Thread(target=tcp_loop, daemon=True).start()
    threading.Thread(target=udp_loop, daemon=True).start()
    return port, stop, ts, us


def start_xray(binary, cfg_path, env=None):
    return subprocess.Popen(
        [binary, "run", "-c", str(cfg_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        env=env,
    )


def wg_keypair():
    out = run([GO_BIN, "x25519"]).stdout
    priv = pub = None
    for line in out.splitlines():
        if line.startswith("PrivateKey:"):
            priv = line.split(":", 1)[1].strip()
        elif "PublicKey" in line:
            pub = line.split(":", 1)[1].strip()

    def pad(k):
        raw = base64.urlsafe_b64decode(k + "=" * (-len(k) % 4))
        return base64.b64encode(raw).decode()

    return pad(priv), pad(pub)


def test_tun_basic(td, echo4_port):
    cfg = {
        "log": {"loglevel": "debug"},
        "inbounds": [
            {
                "tag": "tun-in",
                "protocol": "tun",
                "settings": {
                    "name": "xrtest0",
                    "mtu": 1400,
                    "gateway": ["10.200.0.1/24"],
                },
            }
        ],
        "outbounds": [
            {
                "tag": "out",
                "protocol": "freedom",
                "settings": {
                    "redirect": f"127.0.0.1:{echo4_port}",
                    "firewall": ALLOW_ALL,
                },
            }
        ],
    }
    p = td / "tun_basic.json"
    p.write_text(json.dumps(cfg))
    proc = start_xray(RS_BIN, p)
    log = ""
    try:
        wait_link("xrtest0", exists=True)
        time.sleep(0.2)
        assert proc.poll() is None, f"tun exited early: {proc.stdout.read()}"

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(3.0)
            s.connect(("10.200.0.2", echo4_port))
            payload = b"tun-tcp-hello!" * 40
            s.sendall(payload)
            got = b""
            while len(got) < len(payload):
                chunk = s.recv(4096)
                assert chunk, "unexpected EOF"
                got += chunk
            assert got == payload, f"TCP echo mismatch: {len(got)} vs {len(payload)}"

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
            u.settimeout(3.0)
            msg = b"tun-udp-ping-through-linux"
            u.sendto(msg, ("10.200.0.2", echo4_port))
            got, _ = u.recvfrom(4096)
            assert got == msg, f"UDP echo mismatch: {got!r} vs {msg!r}"
    finally:
        log = stop_proc(proc)
    wait_link("xrtest0", exists=False)
    assert "xrtest0 created" in log or "xrtest0 up" in log, f"unexpected log:\n{log}"
    return "TCP 560B + UDP 26B + clean teardown"


def test_tun_auto_routing(td, echo4_port, echo6_port):
    cfg = {
        "log": {"loglevel": "debug"},
        "inbounds": [
            {
                "tag": "tun-rt",
                "protocol": "tun",
                "settings": {
                    "name": "xrrt0",
                    "mtu": 1400,
                    "gateway": ["10.202.0.1/24", "fd00:202::1/64"],
                    "autoSystemRoutingTable": ["198.51.100.0/24", "2001:db8:202::/64"],
                },
            }
        ],
        "routing": {
            "rules": [
                {"type": "field", "network": "tcp,udp", "ip": ["198.51.100.0/24"], "outboundTag": "out4"},
                {"type": "field", "network": "tcp,udp", "ip": ["2001:db8:202::/64"], "outboundTag": "out6"},
            ]
        },
        "outbounds": [
            {
                "tag": "out4",
                "protocol": "freedom",
                "settings": {"redirect": f"127.0.0.1:{echo4_port}", "firewall": ALLOW_ALL},
            },
            {
                "tag": "out6",
                "protocol": "freedom",
                "settings": {"redirect": f"[::1]:{echo6_port}", "firewall": ALLOW_ALL},
            },
        ],
    }
    p = td / "tun_rt.json"
    p.write_text(json.dumps(cfg))
    proc = start_xray(RS_BIN, p)
    log = ""
    try:
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise AssertionError(f"tun autoSystemRoutingTable exited early:\n{proc.stdout.read()}")
            if run([IP, "link", "show", "xrrt0"], check=False).returncode == 0:
                break
            time.sleep(0.05)
        else:
            raise AssertionError(f"xrrt0 did not appear; log:\n{stop_proc(proc)}")
        time.sleep(0.2)

        r4 = run([IP, "route", "show", "dev", "xrrt0"]).stdout
        r6 = run([IP, "-6", "route", "show", "dev", "xrrt0"]).stdout
        assert "198.51.100.0/24" in r4, f"missing IPv4 auto route:\n{r4}"
        assert "2001:db8:202::/64" in r6, f"missing IPv6 auto route:\n{r6}"

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(3.0)
            s.connect(("198.51.100.42", echo4_port))
            payload = b"auto-route-v4!" * 20
            s.sendall(payload)
            got = b""
            while len(got) < len(payload):
                chunk = s.recv(4096)
                assert chunk, "EOF v4"
                got += chunk
            assert got == payload

        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s:
            s.settimeout(3.0)
            s.connect(("2001:db8:202::42", echo6_port))
            payload = b"auto-route-v6!" * 20
            s.sendall(payload)
            got = b""
            while len(got) < len(payload):
                chunk = s.recv(4096)
                assert chunk, "EOF v6"
                got += chunk
            assert got == payload
    finally:
        log = stop_proc(proc)
    wait_link("xrrt0", exists=False)
    r4_after = run([IP, "route", "show", "198.51.100.0/24"]).stdout.strip()
    r6_after = run([IP, "-6", "route", "show", "2001:db8:202::/64"]).stdout.strip()
    assert not r4_after, f"IPv4 auto route leaked:\n{r4_after}"
    assert not r6_after, f"IPv6 auto route leaked:\n{r6_after}"
    return "IPv4+IPv6 routes installed, TCP echoed, cleaned up"


def test_tun_auto_dns_to_gateway(td):
    fake_bin = td / "fakebin"
    fake_bin.mkdir(exist_ok=True)
    calls_log = td / "resolvectl_calls.log"
    calls_log.write_text("")
    rc = fake_bin / "resolvectl"
    rc.write_text(f"#!/bin/sh\necho \"$@\" >> {calls_log}\nexit 0\n")
    rc.chmod(rc.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    env = os.environ.copy()
    env["PATH"] = f"{fake_bin}:{env.get('PATH', '')}"

    dns_port = free_udp()
    cfg = {
        "log": {"loglevel": "debug"},
        "dns": {"servers": [f"127.0.0.1:{dns_port}"]},
        "inbounds": [
            {
                "tag": "tun-dns",
                "protocol": "tun",
                "settings": {
                    "name": "xrdns0",
                    "mtu": 1400,
                    "gateway": ["10.203.0.1/24"],
                    "autoSystemDnsToGateway": True,
                },
            }
        ],
        "routing": {
            "rules": [
                {
                    "type": "field",
                    "inboundTag": ["tun-dns"],
                    "ip": ["10.203.0.2/32"],
                    "port": "53",
                    "outboundTag": "dns-out",
                }
            ]
        },
        "outbounds": [
            {"tag": "dns-out", "protocol": "dns"},
            {"tag": "direct", "protocol": "freedom", "settings": {"firewall": ALLOW_ALL}},
        ],
    }
    p = td / "tun_dns.json"
    p.write_text(json.dumps(cfg))
    proc = start_xray(RS_BIN, p, env=env)
    try:
        wait_link("xrdns0", exists=True)
        time.sleep(0.3)
        assert proc.poll() is None, f"tun dns exited early:\n{proc.stdout.read()}"
    finally:
        log = stop_proc(proc)
    wait_link("xrdns0", exists=False)
    calls = [l.strip() for l in calls_log.read_text().splitlines() if l.strip()]
    expected = [
        "dns xrdns0 10.203.0.2",
        "domain xrdns0 ~.",
        "default-route xrdns0 true",
        "revert xrdns0",
    ]
    assert calls == expected, f"unexpected resolvectl calls:\n  got:      {calls}\n  expected: {expected}\nlog:\n{log}"
    return "resolvectl dns/domain/default-route/revert sequence verified"


def test_tun_auto_dns_refuses_loop(td):
    fake_bin = td / "fakebin_neg"
    fake_bin.mkdir(exist_ok=True)
    calls_log = td / "resolvectl_neg.log"
    calls_log.write_text("")
    rc = fake_bin / "resolvectl"
    rc.write_text(f"#!/bin/sh\necho \"$@\" >> {calls_log}\nexit 0\n")
    rc.chmod(rc.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    env = os.environ.copy()
    env["PATH"] = f"{fake_bin}:{env.get('PATH', '')}"

    cfg = {
        "log": {"loglevel": "debug"},
        "inbounds": [
            {
                "tag": "tun-dns-bad",
                "protocol": "tun",
                "settings": {
                    "name": "xrdns1",
                    "mtu": 1400,
                    "gateway": ["10.204.0.1/24"],
                    "autoSystemDnsToGateway": True,
                },
            }
        ],
        "outbounds": [
            {"tag": "direct", "protocol": "freedom", "settings": {"firewall": ALLOW_ALL}},
        ],
    }
    p = td / "tun_dns_bad.json"
    p.write_text(json.dumps(cfg))
    proc = start_xray(RS_BIN, p, env=env)
    try:
        proc.wait(timeout=1.5)
        out = proc.stdout.read()
    except subprocess.TimeoutExpired:
        out = stop_proc(proc)
        raise AssertionError(f"expected refusal when DNS would loop, but xray-rs stayed running:\n{out}")
    calls = [l.strip() for l in calls_log.read_text().splitlines() if l.strip()]
    assert proc.returncode != 0, f"expected refusal when DNS would loop, got rc=0:\n{out}"
    assert not calls, f"resolvectl must not be called on refused takeover: {calls}"
    return f"refused cleanly (rc={proc.returncode})"


def test_dokodemo_redirect(td, echo4_port, echo6_port):
    redir4_port = free_tcp()
    redir6_port = free_tcp(socket.AF_INET6, "::1")
    target4 = "198.51.100.2"
    target4_port = 9091
    target6 = "2001:db8:205::2"
    target6_port = 9092

    cfg = {
        "log": {"loglevel": "debug"},
        "inbounds": [
            {
                "tag": "redir4",
                "listen": "127.0.0.1",
                "port": redir4_port,
                "protocol": "dokodemo-door",
                "settings": {"network": "tcp", "followRedirect": True},
                "streamSettings": {"sockopt": {"tproxy": "redirect"}},
            },
            {
                "tag": "redir6",
                "listen": "::1",
                "port": redir6_port,
                "protocol": "dokodemo-door",
                "settings": {"network": "tcp", "followRedirect": True},
                "streamSettings": {"sockopt": {"tproxy": "redirect"}},
            },
        ],
        "outbounds": [
            {
                "tag": "out4",
                "protocol": "freedom",
                "settings": {"redirect": f"127.0.0.1:{echo4_port}", "firewall": ALLOW_ALL},
            },
            {
                "tag": "out6",
                "protocol": "freedom",
                "settings": {"redirect": f"[::1]:{echo6_port}", "firewall": ALLOW_ALL},
            },
        ],
        "routing": {
            "rules": [
                {"type": "field", "inboundTag": ["redir4"], "outboundTag": "out4"},
                {"type": "field", "inboundTag": ["redir6"], "outboundTag": "out6"},
            ]
        },
    }
    p = td / "dokodemo_redir.json"
    p.write_text(json.dumps(cfg))

    # Give the non-routable doc targets a dummy egress route so OUTPUT reaches NAT.
    run([IP, "link", "add", "xrredir0", "type", "dummy"])
    run([IP, "link", "set", "xrredir0", "up"])
    run([IP, "addr", "add", "198.51.100.1/24", "dev", "xrredir0"])
    run([IP, "-6", "addr", "add", "2001:db8:205::1/64", "dev", "xrredir0", "nodad"])
    rule4 = ["OUTPUT", "-d", target4, "-p", "tcp", "--dport", str(target4_port), "-j", "REDIRECT", "--to-ports", str(redir4_port)]
    rule6 = ["OUTPUT", "-d", target6, "-p", "tcp", "--dport", str(target6_port), "-j", "REDIRECT", "--to-ports", str(redir6_port)]
    run([IPT, "-t", "nat", "-A", *rule4])
    run([IP6T, "-t", "nat", "-A", *rule6])
    proc = start_xray(RS_BIN, p)
    log = ""
    stage = "start"
    try:
        wait_tcp("127.0.0.1", redir4_port)
        wait_tcp("::1", redir6_port, socket.AF_INET6)

        stage = "tcp4"
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(2.0)
            s.connect((target4, target4_port))
            payload = b"redirect-tcp-v4"
            s.sendall(payload)
            assert s.recv(1024) == payload

        stage = "tcp6"
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s:
            s.settimeout(2.0)
            s.connect((target6, target6_port))
            payload = b"redirect-tcp-v6"
            s.sendall(payload)
            assert s.recv(1024) == payload
    except Exception as exc:
        log = stop_proc(proc)
        raise AssertionError(f"stage={stage}: {exc}\nLOG:\n{log}") from exc
    finally:
        log = stop_proc(proc)
        run([IPT, "-t", "nat", "-D", *rule4], check=False)
        run([IP6T, "-t", "nat", "-D", *rule6], check=False)
        run([IP, "link", "del", "xrredir0"], check=False)

    assert f"tcp:{target4}:{target4_port}" in log, f"missing IPv4 original dst in log:\n{log}"
    assert f"tcp:[{target6}]:{target6_port}" in log, f"missing IPv6 original dst in log:\n{log}"
    return "IPv4 SO_ORIGINAL_DST + IPv6 IP6T_SO_ORIGINAL_DST verified"


def test_dokodemo_tproxy(td, echo4_port, echo6_port):
    tp4_port = free_tcp()
    tp6_port = free_tcp(socket.AF_INET6, "::1")
    target4 = "198.51.100.3"
    target4_tcp = 8081
    target4_udp = 8082
    target6 = "2001:db8:206::3"
    target6_tcp = 8083
    target6_udp = 8084

    cfg = {
        "log": {"loglevel": "debug"},
        "inbounds": [
            {
                "tag": "tp4",
                "listen": "127.0.0.1",
                "port": tp4_port,
                "protocol": "dokodemo-door",
                "settings": {"network": "tcp,udp", "followRedirect": True},
                "streamSettings": {
                    "sockopt": {"tproxy": "tproxy", "receiveOriginalDestAddress": True}
                },
            },
            {
                "tag": "tp6",
                "listen": "::1",
                "port": tp6_port,
                "protocol": "dokodemo-door",
                "settings": {"network": "tcp,udp", "followRedirect": True},
                "streamSettings": {
                    "sockopt": {"tproxy": "tproxy", "receiveOriginalDestAddress": True}
                },
            },
        ],
        "outbounds": [
            {
                "tag": "out4",
                "protocol": "freedom",
                "settings": {"redirect": f"127.0.0.1:{echo4_port}", "firewall": ALLOW_ALL},
            },
            {
                "tag": "out6",
                "protocol": "freedom",
                "settings": {"redirect": f"[::1]:{echo6_port}", "firewall": ALLOW_ALL},
            },
        ],
        "routing": {
            "rules": [
                {"type": "field", "inboundTag": ["tp4"], "outboundTag": "out4"},
                {"type": "field", "inboundTag": ["tp6"], "outboundTag": "out6"},
            ]
        },
    }
    p = td / "dokodemo_tproxy.json"
    p.write_text(json.dumps(cfg))

    setup4 = [
        [IP, "link", "add", "xrtp0", "type", "dummy"],
        [IP, "link", "set", "xrtp0", "up"],
        [IP, "addr", "add", "198.51.100.1/24", "dev", "xrtp0"],
        [IP, "rule", "add", "fwmark", "1", "table", "100"],
        [IP, "route", "add", "local", "0.0.0.0/0", "dev", "lo", "table", "100"],
        [IPT, "-t", "mangle", "-N", "XRAY_TP"],
        [IPT, "-t", "mangle", "-A", "XRAY_TP", "-d", target4, "-p", "tcp", "--dport", str(target4_tcp), "-j", "TPROXY", "--on-port", str(tp4_port), "--on-ip", "127.0.0.1", "--tproxy-mark", "1"],
        [IPT, "-t", "mangle", "-A", "XRAY_TP", "-d", target4, "-p", "udp", "--dport", str(target4_udp), "-j", "TPROXY", "--on-port", str(tp4_port), "--on-ip", "127.0.0.1", "--tproxy-mark", "1"],
        [IPT, "-t", "mangle", "-A", "PREROUTING", "-j", "XRAY_TP"],
        [IPT, "-t", "mangle", "-A", "OUTPUT", "-d", target4, "-j", "MARK", "--set-mark", "1"],
    ]
    cleanup4 = [
        [IPT, "-t", "mangle", "-D", "OUTPUT", "-d", target4, "-j", "MARK", "--set-mark", "1"],
        [IPT, "-t", "mangle", "-D", "PREROUTING", "-j", "XRAY_TP"],
        [IPT, "-t", "mangle", "-F", "XRAY_TP"],
        [IPT, "-t", "mangle", "-X", "XRAY_TP"],
        [IP, "route", "del", "local", "0.0.0.0/0", "dev", "lo", "table", "100"],
        [IP, "rule", "del", "fwmark", "1", "table", "100"],
        [IP, "link", "del", "xrtp0"],
    ]
    setup6 = [
        [IP, "-6", "addr", "add", "2001:db8:206::1/64", "dev", "xrtp0", "nodad"],
        [IP, "-6", "rule", "add", "fwmark", "1", "table", "100"],
        [IP, "-6", "route", "add", "local", "::/0", "dev", "lo", "table", "100"],
        [IP6T, "-t", "mangle", "-N", "XRAY_TP6"],
        [IP6T, "-t", "mangle", "-A", "XRAY_TP6", "-d", target6, "-p", "tcp", "--dport", str(target6_tcp), "-j", "TPROXY", "--on-port", str(tp6_port), "--on-ip", "::1", "--tproxy-mark", "1"],
        [IP6T, "-t", "mangle", "-A", "XRAY_TP6", "-d", target6, "-p", "udp", "--dport", str(target6_udp), "-j", "TPROXY", "--on-port", str(tp6_port), "--on-ip", "::1", "--tproxy-mark", "1"],
        [IP6T, "-t", "mangle", "-A", "PREROUTING", "-j", "XRAY_TP6"],
        [IP6T, "-t", "mangle", "-A", "OUTPUT", "-d", target6, "-j", "MARK", "--set-mark", "1"],
    ]
    cleanup6 = [
        [IP6T, "-t", "mangle", "-D", "OUTPUT", "-d", target6, "-j", "MARK", "--set-mark", "1"],
        [IP6T, "-t", "mangle", "-D", "PREROUTING", "-j", "XRAY_TP6"],
        [IP6T, "-t", "mangle", "-F", "XRAY_TP6"],
        [IP6T, "-t", "mangle", "-X", "XRAY_TP6"],
        [IP, "-6", "route", "del", "local", "::/0", "dev", "lo", "table", "100"],
        [IP, "-6", "rule", "del", "fwmark", "1", "table", "100"],
    ]

    for cmd in setup4 + setup6:
        run(cmd)
    proc = start_xray(RS_BIN, p)
    log = ""
    stage = "start"
    try:
        wait_tcp("127.0.0.1", tp4_port)
        wait_tcp("::1", tp6_port, socket.AF_INET6)

        stage = "tcp4"
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(2.0)
            s.connect((target4, target4_tcp))
            s.sendall(b"tproxy-tcp-v4")
            assert s.recv(1024) == b"tproxy-tcp-v4"

        stage = "udp4"
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
            u.settimeout(2.0)
            u.sendto(b"tproxy-udp-v4", (target4, target4_udp))
            got, peer = u.recvfrom(1024)
            assert got == b"tproxy-udp-v4", got
            assert peer == (target4, target4_udp), f"UDP v4 reply not spoofed: {peer}"

        stage = "tcp6"
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s:
            s.settimeout(2.0)
            s.connect((target6, target6_tcp))
            s.sendall(b"tproxy-tcp-v6")
            assert s.recv(1024) == b"tproxy-tcp-v6"

        stage = "udp6"
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as u:
            u.settimeout(2.0)
            u.sendto(b"tproxy-udp-v6", (target6, target6_udp))
            got, peer = u.recvfrom(1024)
            assert got == b"tproxy-udp-v6", got
            assert peer[:2] == (target6, target6_udp), f"UDP v6 reply not spoofed: {peer}"
    except Exception as exc:
        log = stop_proc(proc)
        raise AssertionError(f"stage={stage}: {exc}\nLOG:\n{log}") from exc
    finally:
        log = stop_proc(proc)
        for cmd in cleanup6 + cleanup4:
            run(cmd, check=False)

    assert f"tcp:{target4}:{target4_tcp}" in log, f"missing v4 tcp orig dst:\n{log}"
    assert f"udp:{target4}:{target4_udp}" in log, f"missing v4 udp orig dst:\n{log}"
    assert f"tcp:[{target6}]:{target6_tcp}" in log, f"missing v6 tcp orig dst:\n{log}"
    assert f"udp:[{target6}]:{target6_udp}" in log, f"missing v6 udp orig dst:\n{log}"
    return "IPv4+IPv6 TCP+UDP TPROXY with spoofed UDP replies verified"


def test_wg_kernel_tun_v4(td, echo4_port):
    s_priv, s_pub = wg_keypair()
    c_priv, c_pub = wg_keypair()
    wg_port = free_udp()
    cli_port = free_tcp()

    wg_srv = {
        "log": {"loglevel": "debug"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": wg_port,
                "protocol": "wireguard",
                "settings": {
                    "secretKey": s_priv,
                    "peers": [{"publicKey": c_pub, "allowedIPs": ["10.201.0.2/32"]}],
                    "mtu": 1420,
                },
            }
        ],
        "outbounds": [
            {"protocol": "freedom", "settings": {"redirect": f"127.0.0.1:{echo4_port}", "firewall": ALLOW_ALL}}
        ],
    }
    wg_cli = {
        "log": {"loglevel": "debug"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": cli_port,
                "protocol": "dokodemo-door",
                "settings": {"address": "10.201.0.1", "port": echo4_port, "network": "tcp,udp"},
            }
        ],
        "outbounds": [
            {
                "protocol": "wireguard",
                "settings": {
                    "secretKey": c_priv,
                    "address": ["10.201.0.2/32"],
                    "mtu": 1420,
                    "noKernelTun": False,
                    "peers": [
                        {
                            "publicKey": s_pub,
                            "endpoint": f"127.0.0.1:{wg_port}",
                            "allowedIPs": ["0.0.0.0/0"],
                        }
                    ],
                },
            }
        ],
    }
    sp = td / "wg4_s.json"
    cp = td / "wg4_c.json"
    sp.write_text(json.dumps(wg_srv))
    cp.write_text(json.dumps(wg_cli))

    pg = start_xray(GO_BIN, sp)
    pr = start_xray(RS_BIN, cp)
    rlog = glog = ""
    try:
        wait_tcp("127.0.0.1", cli_port)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(5.0)
            s.connect(("127.0.0.1", cli_port))
            payload = b"wg-kernel-tun-v4-tcp!" * 120
            s.sendall(payload)
            got = b""
            while len(got) < len(payload):
                chunk = s.recv(4096)
                assert chunk, "EOF"
                got += chunk
            assert got == payload

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
            u.settimeout(5.0)
            msg = b"wg-kernel-tun-v4-udp-ok!"
            u.sendto(msg, ("127.0.0.1", cli_port))
            got, _ = u.recvfrom(4096)
            assert got == msg
    except Exception as exc:
        rlog = stop_proc(pr)
        glog = stop_proc(pg)
        raise AssertionError(f"{exc}\nRUST LOG:\n{rlog}\nGO LOG:\n{glog}") from exc
    finally:
        rlog = stop_proc(pr)
        glog = stop_proc(pg)

    assert "Using kernel TUN" in rlog, f"did not use kernel TUN:\n{rlog}\nGO:\n{glog}"
    assert "wg0" not in run([IP, "link", "show"]).stdout, "wg0 leaked after stop"
    return "TCP 2520B + UDP 24B vs Go xray + clean teardown"


def test_wg_kernel_tun_v6(td, echo6_port):
    s_priv, s_pub = wg_keypair()
    c_priv, c_pub = wg_keypair()
    wg_port = free_udp(socket.AF_INET6, "::1")
    cli_port = free_tcp(socket.AF_INET6, "::1")

    wg_srv = {
        "log": {"loglevel": "debug"},
        "inbounds": [
            {
                "listen": "::1",
                "port": wg_port,
                "protocol": "wireguard",
                "settings": {
                    "secretKey": s_priv,
                    "peers": [{"publicKey": c_pub, "allowedIPs": ["fd00:201::2/128"]}],
                    "mtu": 1420,
                },
            }
        ],
        "outbounds": [
            {"protocol": "freedom", "settings": {"redirect": f"[::1]:{echo6_port}", "firewall": ALLOW_ALL}}
        ],
    }
    wg_cli = {
        "log": {"loglevel": "debug"},
        "inbounds": [
            {
                "listen": "::1",
                "port": cli_port,
                "protocol": "dokodemo-door",
                "settings": {"address": "fd00:201::1", "port": echo6_port, "network": "tcp,udp"},
            }
        ],
        "outbounds": [
            {
                "protocol": "wireguard",
                "settings": {
                    "secretKey": c_priv,
                    "address": ["fd00:201::2/128"],
                    "mtu": 1420,
                    "noKernelTun": False,
                    "peers": [
                        {
                            "publicKey": s_pub,
                            "endpoint": f"[::1]:{wg_port}",
                            "allowedIPs": ["::/0"],
                        }
                    ],
                },
            }
        ],
    }
    sp = td / "wg6_s.json"
    cp = td / "wg6_c.json"
    sp.write_text(json.dumps(wg_srv))
    cp.write_text(json.dumps(wg_cli))

    pg = start_xray(GO_BIN, sp)
    pr = start_xray(RS_BIN, cp)
    rlog = glog = ""
    table_id = None
    try:
        wait_tcp("::1", cli_port, socket.AF_INET6)
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s:
            s.settimeout(5.0)
            s.connect(("::1", cli_port))
            payload = b"wg-kernel-tun-v6-tcp!" * 120
            s.sendall(payload)
            got = b""
            while len(got) < len(payload):
                chunk = s.recv(4096)
                assert chunk, "EOF"
                got += chunk
            assert got == payload

        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as u:
            u.settimeout(5.0)
            msg = b"wg-kernel-tun-v6-udp-ok!"
            u.sendto(msg, ("::1", cli_port))
            got, _ = u.recvfrom(4096)
            assert got == msg

        rules_during = run([IP, "-6", "rule", "show"]).stdout
        assert "fd00:201::2" in rules_during, f"missing IPv6 src policy rule:\n{rules_during}"
        for line in rules_during.splitlines():
            if "fd00:201::2" in line and "lookup " in line:
                table_id = line.split("lookup ", 1)[1].strip()
                break
        assert table_id, f"could not parse IPv6 table id from:\n{rules_during}"
        routes_during = run([IP, "-6", "route", "show", "table", table_id]).stdout
        assert "default" in routes_during, f"missing default route in table {table_id}:\n{routes_during}"
    except Exception as exc:
        rlog = stop_proc(pr)
        glog = stop_proc(pg)
        raise AssertionError(f"{exc}\nRUST LOG:\n{rlog}\nGO LOG:\n{glog}") from exc
    finally:
        rlog = stop_proc(pr)
        glog = stop_proc(pg)

    assert "Using kernel TUN" in rlog, f"did not use kernel TUN:\n{rlog}\nGO:\n{glog}"
    rules_after = run([IP, "-6", "rule", "show"]).stdout
    assert "fd00:201::2" not in rules_after, f"IPv6 src rule leaked:\n{rules_after}"
    if table_id:
        routes_after = run([IP, "-6", "route", "show", "table", table_id]).stdout.strip()
        assert not routes_after, f"IPv6 table {table_id} route leaked:\n{routes_after}"
    assert "wg0" not in run([IP, "link", "show"]).stdout, "wg0 leaked after stop"
    return f"IPv6 TCP 2520B + UDP 24B vs Go xray + table {table_id} policy rule/route teardown"


def main():
    run([IP, "link", "set", "lo", "up"])
    echo4_port, stop4, ts4, us4 = start_echo(socket.AF_INET, "127.0.0.1")
    echo6_port, stop6, ts6, us6 = start_echo(socket.AF_INET6, "::1")

    only = set(sys.argv[1:])
    tests = [
        ("tun_basic", lambda td: test_tun_basic(td, echo4_port)),
        ("tun_auto_routing", lambda td: test_tun_auto_routing(td, echo4_port, echo6_port)),
        ("tun_auto_dns_to_gateway", test_tun_auto_dns_to_gateway),
        ("tun_auto_dns_refuses_loop", test_tun_auto_dns_refuses_loop),
        ("dokodemo_redirect", lambda td: test_dokodemo_redirect(td, echo4_port, echo6_port)),
        ("dokodemo_tproxy", lambda td: test_dokodemo_tproxy(td, echo4_port, echo6_port)),
        ("wg_kernel_tun_v4", lambda td: test_wg_kernel_tun_v4(td, echo4_port)),
        ("wg_kernel_tun_v6", lambda td: test_wg_kernel_tun_v6(td, echo6_port)),
    ]

    failed = 0
    try:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            for name, fn in tests:
                if only and name not in only:
                    continue
                try:
                    detail = fn(td)
                    print(f"PASS {name}: {detail}")
                except Exception as exc:
                    failed += 1
                    print(f"FAIL {name}: {exc}")
    finally:
        stop4.set()
        stop6.set()
        ts4.close()
        us4.close()
        ts6.close()
        us6.close()

    if failed:
        print(f"\n{failed} privileged test(s) failed.")
        sys.exit(1)
    print("\nAll privileged tests passed.")


if __name__ == "__main__":
    main()
