"""Ephemeral Linux network namespace test. No production config, interfaces or credentials."""
import importlib.util
import os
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


def smoke():
    if (os.stat("/proc/self/ns/net") == os.stat("/proc/1/ns/net")
            or run("ip", "-o", "link").count("\n") or "lo:" not in run("ip", "-o", "link")):
        raise RuntimeError("Run in a new empty network namespace")
    hub = load("hub", "deploy/wireguard/hub.py")
    cfg = load("config", "panel/wg_config.py")
    os.umask(0o077)
    run("ip", "link", "set", "lo", "up")
    # Provide an ordinary non-loopback local address for address-family
    # discovery by wireguard-tools. Do not connect this namespace externally.
    run("ip", "link", "add", "uplink", "type", "dummy")
    run("ip", "addr", "add", "192.0.2.1/24", "dev", "uplink")
    run("ip", "link", "set", "uplink", "up")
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

        # WireGuard retains the UDP socket in its birth namespace. Only the
        # client's cleartext interface moves into the second namespace.
        with subprocess.Popen(["unshare", "--net", "sleep", "45"]) as child:
            try:
                for _ in range(50):
                    if os.stat(f"/proc/{child.pid}/ns/net") != os.stat("/proc/self/ns/net"):
                        break
                    time.sleep(.02)
                else:
                    raise RuntimeError("No client namespace")
                enter = ["nsenter", "-t", str(child.pid), "-n"]
                run("ip", "link", "add", "wg-test", "type", "wireguard")
                run("ip", "link", "set", "wg-test", "netns", str(child.pid))
                private = run("wg", "genkey")
                client = run("wg", "pubkey", data=private + "\n")
                request["peers"][client] = str(net[2])
                refresh()
                # Ubuntu confines wg-quick to its configuration directory.
                with tempfile.NamedTemporaryFile(mode="w", dir="/etc/wireguard", suffix=".conf") as f:
                    f.write(cfg.render(private, net[2], public, "192.0.2.1:51871", net[1]))
                    f.flush()
                    run(*enter, "wg", "setconf", "wg-test", "/dev/stdin",
                        data=run("wg-quick", "strip", f.name) + "\n")
                run(*enter, "ip", "address", "add", f"{net[2]}/32", "dev", "wg-test")
                run(*enter, "ip", "link", "set", "wg-test", "up")
                run(*enter, "ip", "route", "add", f"{net[1]}/32", "dev", "wg-test")
                for _ in range(50):
                    if refresh()[client][0]:
                        break
                    time.sleep(.2)
                else:
                    raise RuntimeError("Handshake timeout")
                run("ping", "-c", "2", "-W", "2", str(net[2]))
                assert all(refresh()[client])
                assert not run("ip", "route", "show", "default")
                assert not run(*enter, "ip", "route", "show", "default")
                request["peers"].clear()
                assert refresh() == {}
                assert not run("wg", "show", "wg-panel", "peers")
            finally:
                child.terminate()


if __name__ == "__main__":
    smoke()
