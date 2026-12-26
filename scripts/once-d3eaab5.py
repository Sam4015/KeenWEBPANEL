"""One-time verified panel update. No database or WireGuard changes."""
import hashlib
import os
import pwd
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from contextlib import closing
from pathlib import Path

PANEL = "keenetic-panel.service"
USER = "keenetic-webpanel"
DB = Path("/var/lib/keenetic-webpanel/data.sqlite3")
SOURCE = Path(__file__).resolve().parents[1]
PROXY = "keen-wg-proxy.service"
TRAFFIC = "keenetic-traffic.service"
ONBOARD = "keen-wg-onboard.service"
PREVIOUS = {'panel/static/panel/app.css': '443942c5791ea7b9498f6dbe07d70d8198abb04682b1b59d2620d9393487bf94',
 'panel/static/panel/app.js': '0916a560997b9300a6c16e6e8e8655b4ea477863674f89cc543fcafd0768a88e',
 'panel/templates/panel/base.html': '78aec203e3135a630a52983c9c9c58a8b9f490485d605a4613a9a10ce3b90b6c',
 'panel/templates/panel/clients.html': 'e7d734bc4b346ba98a4c0bba311fa15002084b6507b393c5358ea17c92a64680',
 'panel/templates/panel/removal_notice.html': None,
 'panel/templates/panel/wg_guide.html': 'c9263badb5166f537cda76262b1238d85373f9d5960ac28df1fe2829b7fde615',
 'panel/urls.py': '7371a74c6e25cb6701c9cdea57ad4c6673c35ac6bab3487c21419436cf5814c3',
 'panel/wg_transport.py': '3ad5d64050777a4fbb405eca0d54087ee8da0e2ffa538a12b9eb1840ed67bae7',
 'panel/wg_views.py': 'a4e015af15e20f4aceff2229b85c7c2c003f44d8b4379cb9e027c8177cbefce5'}


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(*cmd):
    return subprocess.check_output(cmd, text=True).strip()


def active(unit):
    return subprocess.call(["systemctl", "is-active", "--quiet", unit]) == 0


def replace(target, content, reference):
    # Copy existing mode and ACL, including the service account's read access.
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as tmp:
        tmp.write(content)
    try:
        shutil.copymode(reference, tmp.name)
        for key in os.listxattr(reference):
            if key == "system.posix_acl_access":
                os.setxattr(tmp.name, key, os.getxattr(reference, key))
        os.replace(tmp.name, target)
    finally:
        Path(tmp.name).unlink(missing_ok=True)


def healthy(host, marker):
    for _ in range(15):
        result = subprocess.run(["curl", "-q", "--noproxy", "*", "--resolve", f"{host}:443:127.0.0.1",
                                 "-fs", "--max-time", "3", f"https://{host}/login/"], stdout=subprocess.PIPE)
        if result.returncode == 0 and marker in result.stdout and active(PANEL):
            return
        time.sleep(1)
    raise RuntimeError("HTTPS login check failed")


def main():
    app, env, backup = map(Path, sys.argv[1:])
    check(os.geteuid() == 0 and active(PANEL), "Panel must be active")
    check(run("systemctl", "show", PANEL, "-p", "User", "--value") == USER, "Unexpected user")
    check(app == Path(run("systemctl", "show", PANEL, "-p", "WorkingDirectory", "--value")), "Unexpected app")
    pid = run("systemctl", "show", PANEL, "-p", "MainPID", "--value")
    proc = Path("/proc") / pid
    live = dict(s.split(b"=", 1) for s in (proc / "environ").read_bytes().split(b"\0") if b"=" in s)
    check(live.get(b"KEENETIC_DATABASE") == bytes(DB) and DB.is_file() and not DB.is_symlink(), "Unexpected DB")
    uid = pwd.getpwnam(USER).pw_uid
    check(DB.stat().st_uid == uid == proc.stat().st_uid and app.stat().st_uid == 0, "Unexpected owner")
    host = live[b"WG_ENDPOINT"].decode()
    check(host and host in Path("/etc/keen-wg/panel.env").read_text().split("WG_ENDPOINT=")[-1].splitlines(),
          "Unexpected WG endpoint")
    units = ["keen-wg.service", "keen-wg-sync.socket", "keen-wg-refresh.timer", "keen-wg-check.timer"]
    check(all(active(unit) for unit in units), "Hub not active")
    check(live.get(b"WG_PANEL_HOST") == live.get(b"WG_PROXY_DOMAIN") == host.encode(), "Unexpected domain")
    slots = int(live[b"WG_LAN_SLOTS"])
    check(1 <= slots <= 128, "Unexpected slots")

    def snapshot():
        return tuple(run("wg", "show", dev, key) for dev in
                     ["wg-panel"] + [f"kwg-lan-{i}" for i in range(1, slots)]
                     for key in ("listen-port", "public-key", "allowed-ips"))

    def proxy_check():
        alias = "0"*32 + "." + host
        for _ in range(15):
            probe = subprocess.run(["curl", "-q", "--noproxy", "*", "--resolve", f"{alias}:443:127.0.0.1",
                                    "-s", "--max-time", "3", "-o", "/dev/null", "-w", "%{http_code}",
                                    f"https://{alias}/"], capture_output=True)
            if active(PROXY) and not probe.returncode and probe.stdout == b"403":
                return
            time.sleep(.5)
        raise RuntimeError("Proxy access check failed")

    state = snapshot()
    proxy_check()
    healthy(host, b"firmware-status-20261212-v8-client-ui-18")
    check(active(TRAFFIC) and active(ONBOARD), "Missing background services")
    check(app in (Path("/srv/keenetic-router-manager"), Path("/srv/keen-hub-ci")) and
          env in (Path("/etc/keenetic-panel.env"), Path("/etc/keen-hub-ci.env")), "Unexpected environment")
    changes = {name: SOURCE / name for name in PREVIOUS}
    for asset in ("app.js", "app.css"):
        changes["staticfiles/panel/" + asset] = SOURCE / "panel/static/panel" / asset
    check(shutil.disk_usage(DB.parent).free > DB.stat().st_size * 4 + 64000000, "Insufficient space")
    for name in ["deploy/keenetic-traffic.service", "panel/wg_firewall.py", "requirements.txt", "manage.py", "wsgi.py", "panel/migrations/0027_wg_initial_checks.py", "panel/wg_removal.py", "settings.py"]:
        check((app / name).read_bytes() == (SOURCE / name).read_bytes(), "Unexpected " + name)
    for name, src in changes.items():
        target = app / name
        check(target.resolve() == target and not target.is_symlink(), "Unexpected path " + name)
        expected = PREVIOUS[str(src.relative_to(SOURCE))]
        if expected is None:
            check(not target.exists(), "Unexpected existing file " + name)
            continue
        check(target.stat().st_uid == 0, "Unexpected ownership " + name)
        check(hashlib.sha256(target.read_bytes()).hexdigest() == expected, "Unexpected version " + name)
        dest = backup / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(target, dest)
    timers = [t for t in ["keenetic-check-status.timer", "keenetic-check-panels.timer", *units[2:]] if active(t)]
    applied = []

    def audit(db):
        check(db.execute("PRAGMA quick_check").fetchall() == [("ok",)], "SQLite integrity")
        check(not db.execute("PRAGMA foreign_key_check").fetchone(), "SQLite references")
        return [db.execute("SELECT COUNT(*) FROM panel_" + table).fetchone() for table in
                ("router", "connection", "wireguardpeer", "wireguardlease", "localapp", "user", "panellink", "managedpermit", "wandeny", "proxygrant", "trafficframe", "trafficwatch")]

    def manage(*args):
        # Drop privileges before loading application code. Reuse the live service settings.
        variables = {k.decode(): v.decode() for k, v in live.items() if k.startswith((b"KEENETIC_", b"WG_"))}
        variables.update(PATH="/usr/sbin:/usr/bin:/sbin:/bin", KEENETIC_DATABASE=str(DB))
        subprocess.run(["runuser", "-u", USER, "--", app / ".venv/bin/python", "-B", app / "manage.py", *args],
                       env=variables, cwd=app, check=True)

    def verify():
        check(snapshot() == state, "WireGuard configuration changed")

    def quiesce():
        run("systemctl", "stop", *timers)
        # Allow any scheduled firewall transaction to finish before pausing the panel.
        jobs = [t.removesuffix(".timer") + ".service" for t in timers]
        for _ in range(60):
            if all(run("systemctl", "show", task, "-p", "ActiveState", "--value") in
                   ("inactive", "failed") for task in jobs):
                break
            time.sleep(1)
        else:
            raise RuntimeError("Scheduled checks still active")
        run("systemctl", "stop", ONBOARD, PANEL, PROXY, TRAFFIC)

    try:
        quiesce()
        verify()
        with closing(sqlite3.connect(f"file:{DB}?mode=ro", uri=True)) as db, \
                closing(sqlite3.connect(backup / "data.sqlite3")) as copy:
            check(db.execute("PRAGMA journal_mode").fetchone() == ("delete",), "Unexpected journal")
            db.backup(copy)
            counts = audit(copy)
            check(copy.execute("SELECT max(name) FROM django_migrations WHERE app='panel'").fetchone()
                  == ("0027_wg_initial_checks",), "Need migration 0027")
        print("Verified backup", backup, flush=True)
        for name, src in changes.items():
            target = app / name
            reference = app / ("staticfiles/panel/app.js" if name.startswith("staticfiles/")
                               else "panel/templates/panel/clients.html")
            replace(target, src.read_bytes(), target if target.exists() else reference)
            applied.append(name)
            check(target.read_bytes() == src.read_bytes(), "Write failed")
            if name.startswith("panel/"):
                run("runuser", "-u", USER, "--", "test", "-r", target)
        manage("check")
        manage("migrate", "--check")
        manage("shell", "-c",
               "from django.template.loader import get_template; "
               "from panel.management.commands.wg_onboard import Command; "
               "[get_template('panel/' + n + '.html') for n in ('router','base','access','clients','removal_notice','wg_guide')]")
        run("/usr/bin/python3", "-I", SOURCE / "scripts/check-hub-release.py", SOURCE, app, DB)
        with closing(sqlite3.connect(f"file:{DB}?mode=ro", uri=True)) as db:
            check(audit(db) == counts, "Unexpected record changes")
        verify()
        run("systemctl", "start", PANEL, PROXY, TRAFFIC, ONBOARD)
        healthy(host, b"firmware-status-20261212-v8-client-ui-19")
        proxy_check()
        verify()
        time.sleep(2)
        check(active(TRAFFIC) and active(ONBOARD), "Workers failed")
        print("Panel and workers verified", flush=True)
        run("systemctl", "start", *timers)
        check(all(active(unit) for unit in units + timers), "Unit check failed")
    except BaseException:
        if applied:
            quiesce()
            for name in reversed(applied):
                target = app / name
                if (backup / name).exists():
                    replace(target, (backup / name).read_bytes(), backup / name)
                else:
                    target.unlink(missing_ok=True)
        run("systemctl", "start", PANEL, PROXY, TRAFFIC, ONBOARD, *timers)
        healthy(host, b"firmware-status-20261212-v8-client-ui-18")
        proxy_check()
        verify()
        print("Previous version running", flush=True)
        raise
    times = [line for dev in ["wg-panel"] + [f"kwg-lan-{i}" for i in range(1, slots)]
             for line in run("wg", "show", dev, "latest-handshakes").splitlines()]
    fresh = sum(0 <= time.time() - int(line.split()[-1]) < 180 for line in times)
    print("WireGuard peers:", len(times), "fresh handshakes:", fresh, flush=True)


    # Read only aggregated health indicators. No router logins.
    with closing(sqlite3.connect(f"file:{DB}?mode=ro", uri=True)) as db:
        print("Pending deletions:", db.execute("SELECT COUNT(*) FROM panel_wireguardpeer WHERE deleting=1").fetchone()[0])
        print("Active WG management profiles, online, HTTPS:", db.execute(
            "SELECT count(*),sum(status='online'),sum(endpoint LIKE 'https://%') "
            "FROM panel_connection WHERE wg_peer_id IN (SELECT id FROM panel_wireguardpeer WHERE deleting=0)").fetchone())
        print("Active clients:", db.execute("SELECT COUNT(*) FROM panel_router WHERE id NOT IN "
              "(SELECT router_id FROM panel_wireguardpeer WHERE deleting=1)").fetchone()[0])
    check(all(active(unit) for unit in [PANEL, TRAFFIC, ONBOARD, PROXY, *units, *timers]), "Service check")
    healthy(host, b"firmware-status-20261212-v8-client-ui-19")
    proxy_check()
    verify()
    print("Traffic, onboarding, panel, proxy, WireGuard services and peers verified", flush=True)


if __name__ == "__main__":
    os.umask(0o077)
    main()
