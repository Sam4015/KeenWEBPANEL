"""Package an optional browser helper restricted to one installation."""
import argparse
import ipaddress
import json
from pathlib import Path
import re
import zipfile


def build(host, address, output):
    if (len(host) > 253 or not re.fullmatch(
            r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?[.])+[a-z]{2,63}", host)):
        raise ValueError("Expected the panel hostname, without scheme or port")
    ip = ipaddress.IPv4Address(address)
    if not any(ip in ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
        raise ValueError("Expected the LAN address of the router")
    lan = [f"{scheme}://{ip}/*" for scheme in ("http", "https")]
    manifest = {
        "manifest_version": 3,
        "name": "KeenWEBPANEL · Подключение Keenetic",
        "version": "1.1.0",
        "description": f"Связать профиль WireGuard на {ip} с карточкой на {host}.",
        "host_permissions": lan,
        "background": {"service_worker": "worker.js"},
        "content_scripts": [
            {"matches": [f"https://{host}/routers/*"], "js": ["panel.js"]},
            {"matches": lan, "js": ["router.js"]},
        ],
    }
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2))
        for filename in ("panel.js", "worker.js", "router.js"):
            archive.write(Path(__file__).with_name(filename), filename)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("panel_host")
    parser.add_argument("router_ip")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    build(args.panel_host, args.router_ip, args.output)
