"""Install root-owned outside the checkout. Only sync is exposed via systemd."""
import base64
import fcntl
import json
import os
import socket
import subprocess
import sys
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

DEVICE = "wg-panel"
TABLE = "keen_wg_panel"
STATE = Path("/run/keen-wg/public")
RULES = f"""
create table inet {TABLE}
add chain inet {TABLE} forward {{ type filter hook forward priority -10; policy accept; }}
add rule inet {TABLE} forward iifname "{DEVICE}" drop
add rule inet {TABLE} forward oifname "{DEVICE}" drop
add chain inet {TABLE} input {{ type filter hook input priority -10; policy accept; }}
add rule inet {TABLE} input iifname "{DEVICE}" ct state established,related accept
add rule inet {TABLE} input iifname "{DEVICE}" drop
"""


def run(*args, data=None):
    return subprocess.run(args, input=data, text=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, check=True, timeout=5,
                          env={"PATH": "/usr/sbin:/usr/bin"}).stdout.strip()


def network(value):
    net = IPv4Network(value)
    if not 20 <= net.prefixlen <= 29 or not any(
        net.subnet_of(IPv4Network(block))
        for block in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    ):
        raise ValueError("Expected RFC1918 subnet /20 to /29")
    return net


def preflight(net, port):
    if not 1024 <= port <= 65535:
        raise ValueError("Invalid UDP port")
    if any(link["ifname"] == DEVICE for link in json.loads(run("ip", "-j", "link"))):
        raise ValueError("Interface already exists")
    for route in json.loads(run("ip", "-j", "-4", "route", "show", "table", "all")):
        dst = route.get("dst", "default")
        if dst not in ("default", "0.0.0.0/0") and net.overlaps(IPv4Network(dst)):
            raise ValueError("Subnet overlaps an existing route")
    for family, addr in [(socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")]:
        if family == socket.AF_INET6 and not socket.has_ipv6:
            continue
        with socket.socket(family, socket.SOCK_DGRAM) as probe:
            probe.bind((addr, port))


def up(net, port, key):
    preflight(net, port)
    # nft create (not add) refuses to take over a pre-existing table.
    run("nft", "-f", "-", data=RULES)
    try:
        run("ip", "link", "add", DEVICE, "type", "wireguard")
        try:
            # Keep credential paths private to the helper. wg only reads a pipe.
            run("wg", "set", DEVICE, "listen-port", str(port), "private-key", "/dev/stdin",
                data=key.read_text())
            run("ip", "address", "add", f"{net[1]}/{net.prefixlen}", "dev", DEVICE)
            run("ip", "link", "set", DEVICE, "mtu", "1380", "up")
            public = run("wg", "show", DEVICE, "public-key")
            decode_key(public)
            STATE.write_text(public)
        except Exception:
            run("ip", "link", "del", DEVICE)
            raise
    except Exception:
        run("nft", "delete", "table", "inet", TABLE)
        raise


def decode_key(value):
    raw = base64.b64decode(value, validate=True)
    if len(raw) != 32 or raw == bytes(32) or base64.b64encode(raw).decode() != value:
        raise ValueError("Invalid public key")
    return raw


def config(net, public, peers):
    used = set()

    if not isinstance(peers, dict):
        raise ValueError()
    for key, ip in peers.items():
        decode_key(key)
        addr = IPv4Address(ip)
        if (key == public or ip != str(addr) or ip in used
                or not net[1] < addr < net.broadcast_address):
            raise ValueError()
        used.add(ip)
    return peers


def snapshot():
    return {key: allowed.removesuffix("/32")
            for key, allowed in (line.split() for line in
                                 run("wg", "show", DEVICE, "allowed-ips").splitlines())}


def replace(old, desired):
    # A single set updates peers only. Never reset listen-port, keys or active
    # sessions of unchanged peers, even when removing the final peer.
    args = []
    for key in old.keys() - desired.keys():
        args.extend(("peer", key, "remove"))
    for key, ip in desired.items():
        if old.get(key) != ip:
            args.extend(("peer", key, "allowed-ips", ip + "/32"))
    if args:
        run("wg", "set", DEVICE, *args)


def sync(net, port, request, public):
    if (set(request) != {"network", "port", "peers"} or request["network"] != str(net)
            or request["port"] != port or run("wg", "show", DEVICE, "listen-port") != str(port)):
        raise ValueError()
    run("nft", "list", "table", "inet", TABLE)
    desired = config(net, public, request["peers"])
    old = snapshot()
    previous = config(net, public, old)
    try:
        if old != request["peers"]:
            replace(previous, desired)
            if snapshot() != request["peers"]:
                raise RuntimeError()
        stats = {}
        for line in run("wg", "show", DEVICE, "latest-handshakes").splitlines():
            key, stamp = line.split()
            stats[key] = [int(stamp)]
        for line in run("wg", "show", DEVICE, "transfer").splitlines():
            key, rx, tx = line.split()
            stats[key].extend((int(rx), int(tx)))
        if set(stats) != set(request["peers"]):
            raise RuntimeError()
        return {"public": public, "stats": stats}
    except Exception:
        if old != request["peers"]:
            replace(snapshot(), previous)
        raise


def main(action):
    net, port = network(os.environ["WG_NETWORK"]), int(os.environ["WG_PORT"])
    request = None
    if action == "sync":
        request = json.loads(sys.stdin.buffer.readline(350000))
    with STATE.with_name("lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if action == "up":
            return up(net, port, Path(os.environ["CREDENTIALS_DIRECTORY"]) / "hub.key")
        public = STATE.read_text()
        if run("wg", "show", DEVICE, "public-key") != public:
            raise RuntimeError("Interface ownership mismatch")
        if action == "down":
            run("ip", "link", "del", DEVICE)
            run("nft", "delete", "table", "inet", TABLE)
            STATE.unlink()
        elif action == "sync":
            print(json.dumps(sync(net, port, request, public)))


if __name__ == "__main__":
    if sys.argv[1:] == ["sync"]:
        try:
            main("sync")
        except Exception:
            print('{"error":"sync failed"}')
            sys.exit(1)
    else:
        main(sys.argv[1])
