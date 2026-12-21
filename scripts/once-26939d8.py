"""One-time verified traffic collector release on an active hub."""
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
UNIT = Path("/etc/systemd/system") / TRAFFIC
PREVIOUS = {'deploy/keenetic-traffic.service': None, 'panel/management/commands/check_status.py': '9286a9dcf9b001a98df99f0139f67482b502f8ebb3eb49a94b268f9d0e1e8426', 'panel/management/commands/collect_traffic.py': None, 'panel/migrations/0026_traffic.py': None, 'panel/models.py': '74770ae2133a2885e7a26e8ebd4c5d7ec70bdc7eaa7799d3d4aa083829e09e58', 'panel/static/panel/app.js': '163f7d483cae0ffae24da2b30d2945589c90ffd7c4896f108134b8df7d58b068', 'panel/static/panel/traffic.css': None, 'panel/static/panel/traffic.js': None, 'panel/templates/panel/base.html': '1b2d8f2593bb14b5cad26e340e13317000368003930e43c6dd91efeb1125fe03', 'panel/templates/panel/interface_groups.html': 'b767e42723c56b45c3a6e1c225e55a115bb0723ec182853126595cdcb723840d', 'panel/templates/panel/interfaces.html': 'cf372d7a96cee4391f9b19fca83ea29a3fa9a197c1019fc9c760fbe1bd4ec7b7', 'panel/templates/panel/router.html': 'cae6c4b6b1db9f0e568daa0bdc98eedae6fb0170f0dc3e75257449329d9ee945', 'panel/templates/panel/traffic.html': None, 'panel/traffic.py': None, 'panel/urls.py': '4ea5fdf9c913f0ea0a828ca652a4688e9b933e3291c16a589379a0d13ec2e6bc'}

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
    healthy(host, b"firmware-status-20261212-v8-client-ui-14")
    check(not os.path.lexists(UNIT) and not active(TRAFFIC)
          and run("systemctl", "show", TRAFFIC, "-p", "LoadState", "--value") == "not-found",
          "Unexpected existing traffic service")
    changes = {name: SOURCE / name for name in PREVIOUS}
    for asset in ("app.js", "traffic.js", "traffic.css"):
        changes["staticfiles/panel/" + asset] = SOURCE / "panel/static/panel" / asset
    check(shutil.disk_usage(DB.parent).free > DB.stat().st_size * 4 + 64000000, "Insufficient space")
    for name in ["panel/wg_acl.py", "panel/wg_firewall.py", "requirements.txt", "manage.py", "wsgi.py", "panel/migrations/0025_https_retries.py", "panel/wg_removal.py", "settings.py", "deploy/wireguard/hub.py"]:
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
    shutil.copy2(env, backup / "panel.env")
    shutil.copy2("/etc/keen-wg/panel.env", backup / "wg.env")
    timers = [t for t in ["keenetic-check-status.timer", "keenetic-check-panels.timer", *units[2:]] if active(t)]
    applied = []
    swapped = False
    installing_service = False

    def audit(db):
        check(db.execute("PRAGMA quick_check").fetchall() == [("ok",)], "SQLite integrity")
        check(not db.execute("PRAGMA foreign_key_check").fetchone(), "SQLite references")
        return [db.execute("SELECT COUNT(*) FROM panel_" + table).fetchone() for table in
                ("router", "connection", "wireguardpeer", "wireguardlease", "localapp", "user", "panellink", "managedpermit", "wandeny", "proxygrant")]

    def manage(*args):
        # Drop privileges before loading application code. Reuse the live service settings.
        variables = {k.decode(): v.decode() for k, v in live.items() if k.startswith((b"KEENETIC_", b"WG_"))}
        variables.update(PATH="/usr/sbin:/usr/bin:/sbin:/bin", KEENETIC_DATABASE=str(staged))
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
        run("systemctl", "stop", PANEL, PROXY)

    with (tempfile.TemporaryDirectory(prefix="stage-", dir=DB.parent) as stage,
          tempfile.TemporaryDirectory(prefix="original-", dir=DB.parent) as original):
        prior = Path(original) / "prior.sqlite3"
        staged = Path(stage) / "data.sqlite3"
        try:
            quiesce()
            with closing(sqlite3.connect(f"file:{DB}?mode=ro", uri=True)) as db, \
                    closing(sqlite3.connect(backup / "data.sqlite3")) as copy:
                check(db.execute("PRAGMA journal_mode").fetchone() == ("delete",), "Unexpected journal")
                db.backup(copy)
                counts = audit(copy)
                check(copy.execute("SELECT max(name) FROM django_migrations WHERE app='panel'").fetchone()
                      == ("0025_https_retries",), "Need migration 0025")
            print("Verified backup", backup, flush=True)
            for name, src in changes.items():
                target = app / name
                reference = app / ("staticfiles/panel/app.js" if name.startswith("staticfiles/")
                                   else "panel/migrations/0025_https_retries.py")
                replace(target, src.read_bytes(), target if target.exists() else reference)
                applied.append(name)
                check(target.read_bytes() == src.read_bytes(), "Write failed")
                if name.startswith("panel/"):
                    run("runuser", "-u", USER, "--", "test", "-r", target)
            shutil.copyfile(backup / "data.sqlite3", staged)
            staged.chmod(0o600)
            shutil.chown(staged, USER, USER)
            shutil.chown(stage, USER, USER)
            manage("check")
            manage("migrate", "panel", "0026", "--noinput")
            manage("migrate", "--check")
            manage("shell", "-c",
                   "from django.template.loader import get_template; "
                   "from panel.management.commands.collect_traffic import Command; "
                   "from panel.models import TrafficWatch, TrafficFrame; "
                   "assert not TrafficFrame.objects.exists() and not TrafficWatch.objects.exists(); "
                   "from django.urls import reverse; "
                   "assert reverse('interface_traffic',args=(1,2)).endswith('/interfaces/traffic/'); "
                   "[get_template('panel/' + n + '.html') for n in ('router','base','interfaces','interface_groups','traffic')]")
            check(staged.is_file() and not staged.is_symlink() and staged.stat().st_uid == uid, "Bad staged database")
            with closing(sqlite3.connect(f"file:{staged}?mode=ro", uri=True)) as db:
                check(audit(db) == counts, "Unexpected changes in existing records")
                check(db.execute("SELECT max(name) FROM django_migrations WHERE app='panel'").fetchone()
                      == ("0026_traffic",), "Missing migration 0026")
                db.execute("ATTACH DATABASE ? AS old", (f"file:{DB}?mode=ro",))
                for table in ("panel_wireguardpeer", "panel_connection", "panel_managedpermit", "panel_wandeny", "panel_localapp",
                              "panel_wireguardlease", "panel_router", "panel_user", "panel_panellink", "panel_proxygrant"):
                    columns = ",".join('"' + row[1].replace('"', '""') + '"' for row in
                                       db.execute(f"PRAGMA old.table_info({table})"))
                    check(columns and not db.execute(f"SELECT {columns} FROM old.{table} EXCEPT "
                                                     f"SELECT {columns} FROM main.{table} LIMIT 1").fetchone(),
                          "Existing rows changed in " + table)
            with closing(sqlite3.connect(f"file:{DB}?mode=ro", uri=True)) as live_db:
                check(audit(live_db) == counts, "Unexpected changes in live data")
            for path in (DB, staged):
                check(not any(Path(str(path) + ext).exists() for ext in ("-wal", "-shm", "-journal")), "Database busy")
            verify()
            os.link(DB, prior)
            os.replace(staged, DB)
            swapped = True
            print("Switched to validated schema 0026", flush=True)
            verify()
            run("systemctl", "start", PANEL, PROXY)
            healthy(host, b"firmware-status-20261212-v8-client-ui-15")
            for name in ("app.css", "app.js", "traffic.css", "traffic.js"):
                check((app / "staticfiles/panel" / name).read_bytes() == (SOURCE / "panel/static/panel" / name).read_bytes(),
                      "Published static asset mismatch")
            proxy_check()
            verify()
            installing_service = True
            run("bash", SOURCE / "scripts/install-traffic.sh", app, app / ".venv", env, USER, USER)
            check(active(TRAFFIC) and run("systemctl", "show", TRAFFIC, "-p", "User", "--value") == USER,
                  "Unexpected traffic account")
            time.sleep(2)
            check(active(TRAFFIC) and run("systemctl", "show", TRAFFIC, "-p", "NRestarts", "--value") == "0",
                  "Traffic startup")
            print("Collector started cleanly", flush=True)
            run("systemctl", "start", *timers)
            check(all(active(unit) for unit in units + timers), "Unit check failed")
        except BaseException:
            if installing_service and UNIT.is_file():
                run("systemctl", "disable", "--now", TRAFFIC)
                UNIT.unlink()
                run("systemctl", "daemon-reload")
            if applied or swapped:
                quiesce()
                if swapped:
                    os.replace(prior, DB)
                    with closing(sqlite3.connect(f"file:{DB}?mode=ro", uri=True)) as db:
                        check(audit(db) == counts, "Rollback counts")
                        check(db.execute("SELECT max(name) FROM django_migrations WHERE app='panel'").fetchone()
                              == ("0025_https_retries",), "Rollback schema")
                    print("Restored previous schema 0025", flush=True)
                for name in reversed(applied):
                    target = app / name
                    if (backup / name).exists():
                        replace(target, (backup / name).read_bytes(), backup / name)
                    else:
                        target.unlink(missing_ok=True)
            run("systemctl", "start", PANEL, PROXY, *timers)
            healthy(host, b"firmware-status-20261212-v8-client-ui-14")
            proxy_check()
            verify()
            print("Previous version running", flush=True)
            raise
    print("Verified traffic release, migration 0026, unchanged profiles, hub configuration, timers, HTTPS login and proxy.", flush=True)
    times = [line for dev in ["wg-panel"] + [f"kwg-lan-{i}" for i in range(1, slots)]
             for line in run("wg", "show", dev, "latest-handshakes").splitlines()]
    fresh = sum(0 <= time.time() - int(line.split()[-1]) < 180 for line in times)
    print("WireGuard peers:", len(times), "fresh handshakes:", fresh, flush=True)


    # Exercise a short live view through the actual collector. No login data or
    # individual router or interface identifiers are printed.
    staged = DB
    manage("shell", "-c", """
from time import time, sleep
from panel.models import Connection, TrafficWatch
from panel.traffic import available, recent, history
profiles=[c for c in Connection.objects.filter(status='online').select_related(
    'wg_peer__router__wireguardlease') if available(c)]
now=int(time())
TrafficWatch.objects.bulk_create([TrafficWatch(connection=c,until=now+28) for c in profiles],ignore_conflicts=True)
print("Traffic eligible profiles",len(profiles),flush=True)
for _ in range(20):
    if all(c.traffic_frames.filter(stamp__gte=now-10).count()>=2 for c in profiles):
        break
    sleep(1)
at=int(time())
totals=dict(profiles=0, interfaces=0, with_rates=0, measured=0, changed=0, history=0, empty=0, no_frame=0)
for c in profiles:
    frames=list(c.traffic_frames.filter(stamp__gte=now-30).order_by("stamp").values_list("stamp","counters"))
    if not frames:
        totals["no_frame"]+=1
        continue
    if not frames[-1][1]:
        totals["empty"]+=1
        continue
    totals["profiles"]+=1
    totals["interfaces"]+=len(frames[-1][1])
    live=recent(frames,at)
    if live:
        totals["with_rates"]+=1
        totals["measured"]+=len(live)
        totals["changed"]+=sum(any(r[1] or r[2] for r in rows) for rows in live.values())
        totals["history"]+=int(any(history(frames,at,3600,next(iter(live)))["rows"]))
print("Traffic verified",totals,flush=True)
""")
    check(active(TRAFFIC) and active(PROXY) and active(PANEL), "Traffic health check")
    healthy(host, b"firmware-status-20261212-v8-client-ui-15")
    print("Traffic service, panel and proxy healthy", flush=True)


if __name__ == "__main__":
    os.umask(0o077)
    main()
