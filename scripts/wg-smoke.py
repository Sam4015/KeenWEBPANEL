"""Ephemeral Linux network namespace test. No production config, interfaces or credentials."""
from contextlib import ExitStack, contextmanager
import configparser
import importlib.util
import json
import os
import sqlite3
import socket
import subprocess
import tempfile
import time
from pathlib import Path


def run(*args, data=None):
    return subprocess.run(args, check=True, input=data, text=True, timeout=10,
                          stdout=subprocess.PIPE).stdout.strip()


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).resolve().parents[1] / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@contextmanager
def namespace():
    with subprocess.Popen(["unshare", "--net", "sleep", "90"]) as child:
        try:
            for _ in range(50):
                if os.stat(f"/proc/{child.pid}/ns/net") != os.stat("/proc/self/ns/net"):
                    break
                time.sleep(.02)
            else:
                raise RuntimeError("No test namespace")
            yield ["nsenter", "-t", str(child.pid), "-n"]
        finally:
            child.terminate()


def link(left, right, name, addr, remote):
    run(*left, "ip", "link", "add", name, "type", "veth", "peer", "name", "new-wan")
    run(*left, "ip", "link", "set", "new-wan", "netns", right[2])
    run(*right, "ip", "link", "set", "new-wan", "name", "wan")
    for ns, dev, ip in [(left, name, addr), (right, "wan", remote)]:
        run(*ns, "ip", "address", "add", ip + "/30", "dev", dev)
        run(*ns, "ip", "link", "set", dev, "up")


def smoke():
    if (os.stat("/proc/self/ns/net") == os.stat("/proc/1/ns/net")
            or run("ip", "-o", "link").count("\n") or "lo:" not in run("ip", "-o", "link")):
        raise RuntimeError("Run in a new empty network namespace")
    hub = load("hub", "deploy/wireguard/hub.py")
    cfg = load("config", "panel/wg_config.py")
    os.umask(0o077)
    run("ip", "link", "set", "lo", "up")
    with ExitStack() as stack:
        gateway = stack.enter_context(namespace())
        clients = [stack.enter_context(namespace()) for _ in range(2)]
        link([], gateway, "uplink", "192.0.2.1", "192.0.2.2")
        for i, enter in enumerate(clients):
            link(gateway, enter, f"down{i}", f"172.16.{i}.1", f"172.16.{i}.2")
            run(*enter, "ip", "route", "add", "192.0.2.1/32", "via", f"172.16.{i}.1")
            run(*enter, "ip", "address", "add", "192.168.1.1/24", "dev", "lo")
            run(*enter, "ip", "link", "set", "lo", "up")
        # Only the disposable gateway and hub namespaces can forward.
        for ns in [gateway, []]:
            run(*ns, "sysctl", "-qw", "net.ipv4.ip_forward=1")
        run(*gateway, "nft", "-f", "-", data="""
            table ip lab {
                chain lab_nat {
                    type nat hook postrouting priority srcnat;
                    oifname "wan" masquerade
                }
            }
        """)
        exercise(hub, cfg, clients)


def lan_probe(hub, clients, peers):
    """Two clients with the same LAN address must answer only for the selected peer."""
    tool = load("probe", "scripts/check-wg-lan.py")
    tool.STATE = hub.STATE.parent
    (tool.STATE / "lock").touch()
    tool.DB = tool.STATE / "test.sqlite3"
    tool.DB.unlink(missing_ok=True)
    db = sqlite3.connect(tool.DB)
    db.executescript("""
        CREATE TABLE panel_router(id, name);
        CREATE TABLE panel_wireguardlease(router_id, ip);
        CREATE TABLE panel_wireguardpeer(router_id, public, enabled, registered);
    """)
    for i, (key, vpn) in enumerate(peers.items()):
        db.execute("INSERT INTO panel_router VALUES (?,?)", (i, f"Router{i}"))
        db.execute("INSERT INTO panel_wireguardlease VALUES (?,?)", (i, vpn))
        db.execute("INSERT INTO panel_wireguardpeer VALUES (?,?,1,1)", (i, key))
    db.commit()
    db.close()
    # Emulate the VPS uplink inside the disposable namespace only.
    run("ip", "route", "add", "default", "via", "192.0.2.2")
    run("sysctl", "-qw", "net.ipv4.conf.wg-panel.rp_filter=2")
    services = [tool.service("http:2222"), tool.service("http:8080")]
    before = run("ip", "-4", "route", "show", "table", "all")
    try:
        try:
            tool.probe("Router1", "10.77.0.2", services)
        except RuntimeError as err:
            assert "VPN IP" in str(err)
        else:
            raise AssertionError("Wrong peer accepted")
        with ExitStack() as stack:
            for i, ns in enumerate(clients):
                listener = stack.enter_context(subprocess.Popen([*ns, "python3", "-I", "-u", "-c", """
import socket, sys
with socket.create_server(("192.168.1.1", 2222)) as server:
    server.settimeout(20)
    print("ready")
    conn, peer = server.accept()
    with conn:
        assert peer[0] == "10.77.0.1"
        assert conn.recv(1024).startswith(b"GET / ")
        conn.sendall(f"HTTP/1.0 {sys.argv[1]} lab\\r\\n\\r\\n".encode())
""", str(200 + i)], stdout=subprocess.PIPE, text=True))
                assert listener.stdout.readline().strip() == "ready"
            for i, vpn in enumerate(peers.values()):
                result = tool.probe(f"Router{i}", vpn, services)
                assert result == [f"TCP OK, HTTP {200 + i}", "TCP refused"], result
                assert hub.snapshot() == peers
        assert tool.probe("Router0", "10.77.0.2", services) == ["TCP refused"] * 2
        assert hub.snapshot() == peers
        assert run("ip", "-4", "route", "show", "table", "all") == before
    finally:
        run("ip", "route", "del", "default", "via", "192.0.2.2")


def connected_return_path(hub, clients, net, peers):
    """Compare an old /32 with the imported prefix, including a link restart."""
    client = clients[0]
    host = f"{net[1]}/32"
    vpn = str(net[2])
    peer = run(*client, "wg", "show", "wg-test", "allowed-ips").split()
    assert len(peer) == 2 and peer[1] == host
    run(*client, "ip", "route", "add", "default", "via", "172.16.0.1")
    default = run(*client, "ip", "route", "show", "default")

    def reply_device():
        route, = json.loads(run(*client, "ip", "-j", "route", "get", str(net[1]), "from", "192.168.1.1"))
        return route["dev"]

    assert reply_device() == "wg-test"
    run(*client, "ip", "address", "del", f"{vpn}/{net.prefixlen}", "dev", "wg-test")
    run(*client, "ip", "address", "add", vpn + "/32", "dev", "wg-test")
    assert reply_device() == "wan"
    print("Control: /32 without static route sends LAN replies towards WAN")
    run(*client, "ip", "address", "del", vpn + "/32", "dev", "wg-test")
    run(*client, "ip", "address", "add", f"{vpn}/{net.prefixlen}", "dev", "wg-test")
    for attempt in range(2):
        if attempt:
            run(*client, "ip", "link", "set", "wg-test", "down")
            run(*client, "ip", "link", "set", "wg-test", "up")
        assert not run(*client, "ip", "route", "show", "exact", host)
        route, = json.loads(run(*client, "ip", "-j", "route", "show", "exact", str(net)))
        assert route["dev"] == "wg-test" and route["protocol"] == "kernel"
        assert reply_device() == "wg-test"
        assert run(*client, "ip", "route", "show", "default") == default
        assert run(*client, "wg", "show", "wg-test", "allowed-ips").split() == peer
        lan_probe(hub, clients, peers)
        print(f"Linux {vpn}/{net.prefixlen}, no static route: 192.168.1.1:2222 HTTP 200, WAN unchanged")
    run(*client, "ip", "route", "del", "default", "via", "172.16.0.1")


def isolated_lan(hub, clients, net, key, public, peers):
    """Hold concurrent connections to identical LAN IPs/ports behind one NAT."""
    lan = "192.168.1.1"
    os.environ.update(WG_LAN_SLOTS="2", WG_LAN_IP=lan)
    request = dict(network=str(net), port=51871, peers=peers.copy(), slots=2, lan=lan)
    devices = hub.layout(net, 51871, 2, lan)
    run("ip", "route", "add", "default", "via", "192.0.2.2")
    before = run("ip", "-4", "route", "show", "table", "all")
    def refresh():
        hub.verify_devices(devices, 51871, public)
        return hub.isolated_sync(net, 51871, request, public, devices, lan)["stats"]

    for cycle in range(2):
        hub.up(net, 51871, key, 2, lan)
        refresh()
        for i, enter in enumerate(clients):
            run(*enter, "wg", "set", "wg-test", "peer", public, "remove")
            run(*enter, "wg", "set", "wg-test", "peer", public, "allowed-ips", f"{net[1]}/32",
                "endpoint", f"192.0.2.1:{51871 + i}", "persistent-keepalive", "25")
        for attempt in range(50):
            if all(row[0] for row in refresh().values()):
                break
            time.sleep(.2)
        else:
            raise RuntimeError("Isolated handshake timeout")
        assert "via 192.0.2.2" in run("ip", "route", "get", lan)
        destinations = [lan, lan]
        if cycle:
            destinations[1] = "172.20.44.254"
            run(*clients[1], "ip", "address", "add", destinations[1] + "/32", "dev", "lo")
            second = next(k for k, ip in peers.items() if ip == str(net[3]))
            request["app_lan"] = {second: destinations[1]}
            assert refresh()[second][0]  # address-only changes preserve handshake
            assert destinations[1] not in run("wg", "show", devices[0], "allowed-ips")
            assert destinations[1] + "/32" in run("wg", "show", devices[1], "allowed-ips")
        with ExitStack() as stack:
            connections = []
            for i, ns in enumerate(clients):
                run("ping", "-c", "1", "-W", "2", str(net[i + 2]))
                listener = stack.enter_context(subprocess.Popen([*ns, "python3", "-I", "-u", "-c", """
import socket, sys
with socket.create_server((sys.argv[2], 2222)) as server:
    server.settimeout(10)
    print("ready")
    conn, peer = server.accept()
    with conn:
        assert peer[0] == "10.77.0.1"
        assert conn.recv(1024).startswith(b"GET / ")
        conn.sendall(f"HTTP/1.0 {sys.argv[1]} lab\\r\\n\\r\\n".encode())
""", str(200 + i), destinations[i]], stdout=subprocess.PIPE, text=True))
                assert listener.stdout.readline().strip() == "ready"
                sock = stack.enter_context(socket.socket())
                sock.settimeout(4)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, devices[i].encode() + b"\0")
                sock.bind((str(net[1]), 0))
                try:
                    sock.connect((destinations[i], 2222))
                except OSError:
                    print("Failed on", devices[i], sock.getsockname())
                    print(run("ip", "route", "get", lan, "from", str(net[1]), "oif", devices[i]))
                    for prefix in ([], ns):
                        print(run(*prefix, "ss", "-nt"))
                        print(run(*prefix, "ip", "-s", "link", "show", devices[i] if not prefix else "wg-test"))
                        print(run(*prefix, "nstat", "-az").split("TcpExtTCPTimeouts")[-1][:600])
                    raise
                connections.append(sock)
            assert all(all(row) for row in refresh().values())
            for i in [1, 0]:
                connections[i].sendall(b"GET / HTTP/1.0\r\n\r\n")
                assert connections[i].recv(1024).startswith(f"HTTP/1.0 {200 + i}".encode())
        if cycle:
            del request["app_lan"]
            assert refresh()[second][0]
            assert destinations[1] not in run("wg", "show", devices[1], "allowed-ips")
            print("Per-client Home address over the isolated tunnel OK")
        request["peers"] = {}
        assert refresh() == {}
        request["peers"] = peers.copy()
        hub.main("down")
        assert run("ip", "-4", "route", "show", "table", "all") == before
    print("Concurrent LAN via two WireGuard peers, restart and cleanup OK")


def exercise(hub, cfg, clients):
    net = hub.network("10.77.0.0/24")
    with tempfile.TemporaryDirectory() as tmp:
        hub.STATE = Path(tmp) / "public"
        key = Path(tmp) / "hub.key"
        key.write_text(run("wg", "genkey") + "\n")
        try:
            hub.up(net, 51871, key)
        except subprocess.CalledProcessError as exc:
            print((exc.stderr or "").replace(key.read_text().strip(), "[redacted]")[:250])
            raise
        public = hub.STATE.read_text()
        request = {"network": str(net), "port": 51871, "peers": {}}

        def refresh():
            return hub.sync(net, 51871, request, public)["stats"]

        with ExitStack() as configs:
            for i, enter in enumerate(clients):
                private = run("wg", "genkey")
                client = run("wg", "pubkey", data=private + "\n")
                request["peers"][client] = str(net[2+i])
                # Ubuntu confines wg-quick to its configuration directory.
                f = configs.enter_context(tempfile.NamedTemporaryFile(
                    mode="w", dir="/etc/wireguard", suffix=".conf"))
                rendered = cfg.render(private, net[2+i], public, "192.0.2.1:51871", net)
                f.write(rendered)
                config = configparser.ConfigParser()
                config.read_string(rendered)
                f.flush()
                run(*enter, "ip", "link", "add", "wg-test", "type", "wireguard")
                run(*enter, "wg", "setconf", "wg-test", "/dev/stdin",
                    data=run("wg-quick", "strip", f.name) + "\n")
                run(*enter, "ip", "address", "add", config["Interface"]["Address"], "dev", "wg-test")
        refresh()
        for enter in clients:
            run(*enter, "ip", "link", "set", "wg-test", "up")
            assert not run(*enter, "ip", "route", "show", "exact", f"{net[1]}/32")
            assert "dev wg-test" in run(*enter, "ip", "route", "get", str(net[1]))
            assert not run(*enter, "ip", "route", "show", "default")
        for _ in range(50):
            if all(stat[0] for stat in refresh().values()):
                break
            time.sleep(.2)
        else:
            raise RuntimeError("Handshake timeout")
        endpoints = run("wg", "show", "wg-panel", "endpoints").splitlines()
        assert len(endpoints) == 2 and all("192.0.2.2:" in row for row in endpoints)
        for ip in request["peers"].values():
            run("ping", "-c", "1", "-W", "2", ip)
        assert all(all(stat) for stat in refresh().values())
        assert not run("ip", "route", "show", "default")
        lan_probe(hub, clients, request["peers"])
        connected_return_path(hub, clients, net, request["peers"])
        # Even if both test clients expand their AllowedIPs, forwarding must fail.
        for enter in clients:
            run(*enter, "wg", "set", "wg-test", "peer", public, "allowed-ips", str(net))
        attempt = subprocess.run([*clients[0], "ping", "-c", "1", "-W", "1", str(net[3])],
                                 stdout=subprocess.DEVNULL, timeout=5)
        assert attempt.returncode == 1
        # Drop all volatile state and replay the authoritative inventory.
        os.environ.update(WG_NETWORK=str(net), WG_PORT="51871")
        hub.main("down")
        hub.up(net, 51871, key)
        assert hub.STATE.read_text() == public
        assert set(refresh()) == set(request["peers"])
        original = request["peers"].copy()
        request["peers"].clear()
        assert refresh() == {}
        assert not run("wg", "show", "wg-panel", "peers")
        hub.main("down")
        isolated_lan(hub, clients, net, key, public, original)


if __name__ == "__main__":
    smoke()
