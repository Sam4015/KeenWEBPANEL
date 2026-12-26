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


def layout(net, port, slots, lan):
    """One stable device per lease in LAN mode. No LAN routes on the host."""
    if not 0 <= slots <= min(128, net.num_addresses - 3) or port + slots - 1 > 65535:
        raise ValueError("Invalid LAN capacity")
    if slots:
        ip = IPv4Address(lan)
        if ip in net or not any(ip in IPv4Network(block) for block in
                                ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
            raise ValueError("Invalid LAN IP")
    return [DEVICE] + [f"kwg-lan-{i}" for i in range(1, slots)]


def up(net, port, key, slots=0, lan=""):
    devices = layout(net, port, slots, lan)
    preflight(net, port)
    if slots:
        for route in json.loads(run("ip", "-j", "-4", "route", "show", "table", "all")):
            dst = route.get("dst", "default")
            if dst not in ("default", "0.0.0.0/0") and IPv4Address(lan) in IPv4Network(dst, strict=False):
                raise ValueError("LAN IP overlaps an existing route")
    # The rules cover exactly the devices we create and precede the first peer.
    names = "{ " + ", ".join(f'"{dev}"' for dev in devices) + " }"
    run("nft", "-f", "-", data=RULES.replace(f'"{DEVICE}"', names))
    created = []
    try:
        private = key.read_text()
        for index, dev in enumerate(devices):
            run("ip", "link", "add", dev, "type", "wireguard")
            created.append(dev)
            run("wg", "set", dev, "listen-port", str(port + index), "private-key", "/dev/stdin",
                data=private)
            prefix = 32 if index else net.prefixlen
            run("ip", "address", "add", f"{net[1]}/{prefix}", "dev", dev)
            if slots:
                # The return source has no global route on the VPS. Set loose
                # reverse path filtering only on these new WG interfaces.
                Path(f"/proc/sys/net/ipv4/conf/{dev}/rp_filter").write_text("2")
            run("ip", "link", "set", dev, "mtu", "1380", "up")
            if index:
                run("ip", "route", "add", f"{net[2 + index]}/32", "dev", dev, "src", str(net[1]))
        public = run("wg", "show", DEVICE, "public-key")
        decode_key(public)
        STATE.with_name("layout").write_text(json.dumps([str(net), port, slots, lan]))
        STATE.write_text(public)
    except Exception:
        for dev in reversed(created):
            run("ip", "link", "del", dev)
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


def rows(devices, field):
    # Batch reads keep refresh time independent of the number of empty slots.
    for line in run("wg", "show", "all", field).splitlines():
        device, *fields = line.replace(",", " ").split()
        if device in devices:
            yield device, fields


def verify_devices(devices, port, public):
    for field, expected in (("public-key", {d: public for d in devices}),
                            ("listen-port", {d: str(port + i) for i, d in enumerate(devices)})):
        if {d: value for d, (value,) in rows(devices, field)} != expected:
            raise RuntimeError("Interface ownership mismatch")


def isolated_sync(net, port, request, public, devices, lan):
    if (set(request) - {"app_lan"} != {"network", "port", "peers", "slots", "lan"}
            or request["network"] != str(net) or request["port"] != port
            or request["slots"] != len(devices) or request["lan"] != lan):
        raise ValueError("LAN configuration mismatch")
    run("nft", "list", "table", "inet", TABLE)
    ips = {str(net[i + 2]): dev for i, dev in enumerate(devices)}
    peers = config(net, public, request["peers"])
    extra = request.get("app_lan", {})
    if not isinstance(extra, dict) or extra.keys() - peers.keys():
        raise ValueError("Invalid application mapping")

    def private_host(value):
        if not isinstance(value, str) or str(IPv4Address(value)) != value or value == lan:
            raise ValueError("Invalid application IP")
        layout(net, port, len(devices), value)  # RFC1918 outside the WireGuard pool
        return value

    desired = {ips[ip]: (key, "") for key, ip in peers.items()}
    if extra:
        routes = [IPv4Network(r["dst"], strict=False)
                  for r in json.loads(run("ip", "-j", "-4", "route", "show", "table", "all"))
                  if r.get("dst", "default") not in ("default", "0.0.0.0/0")]
        for key, value in extra.items():
            address = IPv4Address(private_host(value))
            # A conflict disables this destination only. Other clients and
            # revocations must continue to synchronize.
            if not any(address in route for route in routes):
                desired[ips[peers[key]]] = (key, value)

    def read():
        result = {}
        seen = set()
        for dev, (key, *nets) in rows(devices, "allowed-ips"):
            decode_key(key)
            required = {f"{net[devices.index(dev) + 2]}/32", f"{lan}/32"}
            more = set(nets) - required
            if (dev in result or key in seen or key == public or not required.issubset(nets)
                    or len(more) > 1 or any(not item.endswith("/32") for item in more)):
                raise RuntimeError("Unexpected peer or address")
            seen.add(key)
            result[dev] = (key, private_host(more.pop()[:-3]) if more else "")
        return result

    def apply(dev, before, after):
        args = []
        if before and (not after or before[0] != after[0]):
            args.extend(("peer", before[0], "remove"))
        if after:
            key, address = after
            vpn = net[devices.index(dev) + 2]
            allowed = f"{vpn}/32,{lan}/32" + (f",{address}/32" if address else "")
            args.extend(("peer", key, "allowed-ips", allowed))
        run("wg", "set", dev, *args)

    old = read()
    changed = []
    try:
        for dev in devices:
            if old.get(dev) != desired.get(dev):
                changed.append(dev)
                apply(dev, old.get(dev), desired.get(dev))
        if changed and read() != desired:
            raise RuntimeError("Peer update failed")
        stats = {key: [int(stamp)] for dev, (key, stamp) in rows(devices, "latest-handshakes")
                 if desired.get(dev, (None,))[0] == key}
        for dev, (key, rx, tx) in rows(devices, "transfer"):
            if desired.get(dev, (None,))[0] != key:
                raise RuntimeError()
            stats[key].extend((int(rx), int(tx)))
        if set(stats) != set(peers) or any(len(row) != 3 for row in stats.values()):
            raise RuntimeError("Incomplete statistics")
        return {"public": public, "stats": stats}
    except Exception:
        for dev in reversed(changed):
            apply(dev, desired.get(dev), old.get(dev))
        raise


def main(action):
    net, port = network(os.environ["WG_NETWORK"]), int(os.environ["WG_PORT"])
    request = None
    if action == "sync":
        request = json.loads(sys.stdin.buffer.readline(350000))
    with STATE.with_name("lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if action == "up":
            return up(net, port, Path(os.environ["CREDENTIALS_DIRECTORY"]) / "hub.key",
                      int(os.environ.get("WG_LAN_SLOTS", 0)), os.environ.get("WG_LAN_IP", "192.168.1.1"))
        public = STATE.read_text()
        # Stop according to the active layout even if the env has since changed.
        manifest = STATE.with_name("layout")
        active_net, active_port, slots, lan = json.loads(manifest.read_text())
        devices = layout(network(active_net), active_port, slots, lan)
        verify_devices(devices, active_port, public)
        if action == "down":
            for dev in reversed(devices):
                run("ip", "link", "del", dev)
            run("nft", "delete", "table", "inet", TABLE)
            STATE.unlink()
            manifest.unlink()
        elif action == "sync":
            if (active_net != str(net) or active_port != port
                    or slots != int(os.environ.get("WG_LAN_SLOTS", 0))
                    or (slots and lan != os.environ.get("WG_LAN_IP", "192.168.1.1"))):
                raise ValueError("Restart hub after a configuration change")
            result = (isolated_sync(net, port, request, public, devices, lan) if slots
                      else sync(net, port, request, public))
            print(json.dumps(result))


if __name__ == "__main__":
    if sys.argv[1:] == ["sync"]:
        try:
            main("sync")
        except Exception:
            print('{"error":"hub sync failed"}')
            sys.exit(1)
    else:
        main(sys.argv[1])
