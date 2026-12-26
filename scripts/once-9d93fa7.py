"""One-time verified onboarding and per-router LAN release on an active hub."""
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
UNIT = Path("/etc/systemd/system") / ONBOARD
HELPER = Path("/usr/local/lib/keen-wg/hub.py")
PREVIOUS = {'deploy/wireguard/hub.py': '9df9606a28a86f8a3f3086038c7e329285fbfd0658d140024705c9570cd6a0aa',
 'deploy/wireguard/keen-wg-onboard.service': None,
 'panel/client_summary.py': '70ae51f26cbdd57dc102a9b2afc481b9e385af74bfcea1fe3ae4283e8e82f5de',
 'panel/management/commands/check_status.py': '6f12a95605cc8ed38187a69006778d120c7a00c42821c00cb737b074b2403e02',
 'panel/management/commands/wg_check.py': '2ce98c3b270817136093adca319e34ff981ca0ab1d963de68a88013ed463e541',
 'panel/management/commands/wg_onboard.py': None,
 'panel/migrations/0027_wg_initial_checks.py': None,
 'panel/models.py': '3a768ec42c58fe83b0e406c8ab05ca7d9d36a51332f46d82c1f83f819127c578',
 'panel/static/panel/app.css': 'fb87ab5ab082b1f0cbd021b3b3d87ac113bdaae657bf2c0f5c115308290d6973',
 'panel/static/panel/app.js': 'ac9f7d54a9f0a283c2dc0ca70b9ad8db52d202013ef78f4d5c831ee4c04e19c8',
 'panel/templates/panel/access.html': '918e74ba6b1dba494972437f53a44ae68918e8f12c9d784ea75f856468a9307c',
 'panel/templates/panel/app_form.html': '5206006dafaf28ddaba1300432d0a5036047ece56c67a911af3b70918f5b5ba3',
 'panel/templates/panel/app_launcher.html': '23633b7711ba1b6d62db28e9ed2780c5eece6258384fde93786347462461d684',
 'panel/templates/panel/base.html': 'e052a26f26f47b6bd100975ca61a3fbba634b147ba6e7ea99bda4533927a87ac',
 'panel/templates/panel/clients.html': '3e1b261cb5501130c09bbf13e66cd13f9a7f6cf60e03fda1dc021adb1cfbc841',
 'panel/templates/panel/download.html': 'cfe43328c75dd8891dfa8cd426ef517f8d174ca8e23cc11b1f169d52e7eb8921',
 'panel/templates/panel/form.html': 'a83d9d79824c4ea0ff91d2b984f6772792bbd948cf385c6173cbd66aa3e45160',
 'panel/templates/panel/ip_access.html': '66c6ef2b3d8f5624829021e86bd0ea4ff27103b0c0417350124deda0ca3461ef',
 'panel/templates/panel/ip_choices.html': 'b74565639662b002edd9a7a5afe62e83f8a6811eac3d148dc2c0b02b206d59d1',
 'panel/templates/panel/overview.html': 'ddffabd993e65251bda955097cb8f32b27807022b5a755753ff37895baccb32a',
 'panel/templates/panel/removal.html': '76d5f2275c859000d42d3cd55ce68e73799f57d1a8dd73f73ddbb625942d8d8b',
 'panel/templates/panel/router.html': 'a5e19b89261d451154b524e85d9c028edaf5cb3edef27c5be8331307ad0dc37f',
 'panel/templates/panel/wg_certificate_name.html': None,
 'panel/templates/panel/wg_entry.html': '25612c140aa19378d1762a71a1e7ce88dd2866fcee36a200edb8487d9207a50f',
 'panel/templates/panel/wg_guide.html': '0b313303920914bd41c23bb5d3776d68a8d42547fe1b21888160fd2faf63c386',
 'panel/templates/panel/wg_progress.html': None,
 'panel/templates/panel/wg_setup.html': '388cc4eb1bc57fb2a9b45abf3ae9446f3652fa63570198e839c63def5f713d98',
 'panel/templates/panel/wireguard.html': 'e05ee335f7f73b638545b6375c9be8292b316a19809d64d5542680198faa3d02',
 'panel/urls.py': 'd80fbf0aff9469aaa3704ea0db869dab50395645e3c818e96f6e2f556221474f',
 'panel/wg_acl.py': '21caae2bccbc750216fc7ce7d4b8bf91947a01c916c076b7f2b632cacf5e91fa',
 'panel/wg_auth.py': '4a0a2eb1b3c061e68968168bcf91d0a3ca91ab25c9f00d96d7bb5732890c00c4',
 'panel/wg_onboarding.py': None,
 'panel/wg_proxy.py': '341700bced4390f141180ad71547d6976a0a28a11b138e308edf0e383486bf3a',
 'panel/wg_setup.py': '1199d239c59008160c3bb95a7964a3e18c95b33544e744768e36954f1956763c',
 'panel/wg_transport.py': '660b001398b0c40bbdc9e6eea4368117720065f3e1d77c0e9d8f8f2be5927e50',
 'panel/wg_views.py': '1a6549675486330469d8f86eabb45a31017e22fb74413643953b0b459216aa3c',
 'panel/wireguard.py': 'fd2cb1d22688df2530e5c434ecc1d1c0458c04d0e7863c6522d31799b977006d'}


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
    healthy(host, b"firmware-status-20261212-v8-client-ui-15")
    check(active(TRAFFIC), "Missing traffic collector")
    check(not os.path.lexists(UNIT) and not active(ONBOARD)
          and run("systemctl", "show", ONBOARD, "-p", "LoadState", "--value") == "not-found",
          "Unexpected existing onboarding service")
    check(HELPER.resolve() == HELPER and HELPER.stat().st_uid == 0 and not (HELPER.stat().st_mode & 0o022)
          and hashlib.sha256(HELPER.read_bytes()).hexdigest() == PREVIOUS["deploy/wireguard/hub.py"],
          "Unexpected installed WireGuard helper")
    check(app in (Path("/srv/keenetic-router-manager"), Path("/srv/keen-hub-ci")) and
          env in (Path("/etc/keenetic-panel.env"), Path("/etc/keen-hub-ci.env")), "Unexpected environment")
    shutil.copy2(HELPER, backup / "hub.py")
    unit_text = (SOURCE / "deploy/wireguard" / ONBOARD).read_text().replace("/opt/keenetic-webpanel", str(app))
    unit_text = unit_text.replace("/etc/keenetic-webpanel.env", str(env) + "\nEnvironmentFile=/etc/keen-wg/panel.env")
    changes = {name: SOURCE / name for name in PREVIOUS}
    for asset in ("app.js", "app.css"):
        changes["staticfiles/panel/" + asset] = SOURCE / "panel/static/panel" / asset
    check(shutil.disk_usage(DB.parent).free > DB.stat().st_size * 4 + 64000000, "Insufficient space")
    for name in ["deploy/keenetic-traffic.service", "panel/wg_firewall.py", "requirements.txt", "manage.py", "wsgi.py", "panel/migrations/0026_traffic.py", "panel/wg_removal.py", "settings.py"]:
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
    new_helper = installing_service = False

    def audit(db):
        check(db.execute("PRAGMA quick_check").fetchall() == [("ok",)], "SQLite integrity")
        check(not db.execute("PRAGMA foreign_key_check").fetchone(), "SQLite references")
        return [db.execute("SELECT COUNT(*) FROM panel_" + table).fetchone() for table in
                ("router", "connection", "wireguardpeer", "wireguardlease", "localapp", "user", "panellink", "managedpermit", "wandeny", "proxygrant", "trafficframe", "trafficwatch")]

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
        run("systemctl", "stop", PANEL, PROXY, TRAFFIC)

    with (tempfile.TemporaryDirectory(prefix="stage-", dir=DB.parent) as stage,
          tempfile.TemporaryDirectory(prefix="original-", dir=DB.parent) as original):
        prior = Path(original) / "prior.sqlite3"
        staged = Path(stage) / "data.sqlite3"
        try:
            quiesce()
            verify()
            with closing(sqlite3.connect(f"file:{DB}?mode=ro", uri=True)) as db, \
                    closing(sqlite3.connect(backup / "data.sqlite3")) as copy:
                check(db.execute("PRAGMA journal_mode").fetchone() == ("delete",), "Unexpected journal")
                db.backup(copy)
                counts = audit(copy)
                check(copy.execute("SELECT max(name) FROM django_migrations WHERE app='panel'").fetchone()
                      == ("0026_traffic",), "Need migration 0026")
            print("Verified backup", backup, flush=True)
            for name, src in changes.items():
                target = app / name
                reference = app / ("staticfiles/panel/app.js" if name.startswith("staticfiles/")
                                   else "panel/migrations/0026_traffic.py")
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
            manage("migrate", "panel", "0027", "--noinput")
            manage("migrate", "--check")
            manage("shell", "-c",
                   "from django.template.loader import get_template; "
                   "from panel.management.commands.wg_onboard import Command; "
                   "from panel.models import Connection; "
                   "assert not Connection.objects.exclude(wg_setup_started=None,wg_retry_at=None,wg_retries=0).exists(); "
                   "[get_template('panel/' + n + '.html') for n in ('router','base','access','app_launcher','app_form','wg_entry','wg_setup','wg_progress','clients','overview')]")
            run("/usr/bin/python3", "-I", SOURCE / "scripts/check-hub-release.py", SOURCE, app, staged)
            check(staged.is_file() and not staged.is_symlink() and staged.stat().st_uid == uid, "Bad staged database")
            with closing(sqlite3.connect(f"file:{staged}?mode=ro", uri=True)) as db:
                check(audit(db) == counts, "Unexpected changes in existing records")
                check(db.execute("SELECT max(name) FROM django_migrations WHERE app='panel'").fetchone()
                      == ("0027_wg_initial_checks",), "Missing migration 0027")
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
            print("Switched to validated schema 0027", flush=True)
            verify()
            replace(HELPER, (SOURCE / "deploy/wireguard/hub.py").read_bytes(), HELPER)
            new_helper = True
            check(HELPER.read_bytes() == (app / "deploy/wireguard/hub.py").read_bytes(), "Helper verification failed")
            run("systemctl", "start", PANEL, PROXY)
            healthy(host, b"firmware-status-20261212-v8-client-ui-18")
            for name in ("app.css", "app.js", "traffic.css", "traffic.js"):
                check((app / "staticfiles/panel" / name).read_bytes() == (SOURCE / "panel/static/panel" / name).read_bytes(),
                      "Published static asset mismatch")
            proxy_check()
            verify()
            with UNIT.open("x") as stream:
                installing_service = True
                stream.write(unit_text)
            UNIT.chmod(0o644)
            run("systemctl", "daemon-reload")
            run("systemctl", "enable", ONBOARD)
            run("systemctl", "start", TRAFFIC, ONBOARD)
            time.sleep(3)
            for service in (TRAFFIC, ONBOARD):
                check(active(service) and run("systemctl", "show", service, "-p", "User", "--value") == USER
                      and run("systemctl", "show", service, "-p", "NRestarts", "--value") == "0",
                      "Service startup failed: " + service)
            check(run("systemctl", "is-enabled", ONBOARD) == "enabled", "Onboard not enabled")
            verify()
            print("Onboarding service verified", flush=True)
            run("systemctl", "start", *timers)
            check(all(active(unit) for unit in units + timers), "Unit check failed")
        except BaseException:
            if installing_service and UNIT.is_file():
                run("systemctl", "disable", "--now", ONBOARD)
                UNIT.unlink()
                run("systemctl", "daemon-reload")
            if applied or swapped:
                quiesce()
                if new_helper:
                    replace(HELPER, (backup / "hub.py").read_bytes(), backup / "hub.py")
                if swapped:
                    os.replace(prior, DB)
                    with closing(sqlite3.connect(f"file:{DB}?mode=ro", uri=True)) as db:
                        check(audit(db) == counts, "Rollback counts")
                        check(db.execute("SELECT max(name) FROM django_migrations WHERE app='panel'").fetchone()
                              == ("0026_traffic",), "Rollback schema")
                    print("Restored previous schema 0026", flush=True)
                for name in reversed(applied):
                    target = app / name
                    if (backup / name).exists():
                        replace(target, (backup / name).read_bytes(), backup / name)
                    else:
                        target.unlink(missing_ok=True)
            run("systemctl", "start", PANEL, PROXY, TRAFFIC, *timers)
            healthy(host, b"firmware-status-20261212-v8-client-ui-15")
            proxy_check()
            verify()
            print("Previous version running", flush=True)
            raise
    print("Verified onboarding release, migration 0027, unchanged profiles, hub configuration, timers, HTTPS login and proxy.", flush=True)
    times = [line for dev in ["wg-panel"] + [f"kwg-lan-{i}" for i in range(1, slots)]
             for line in run("wg", "show", dev, "latest-handshakes").splitlines()]
    fresh = sum(0 <= time.time() - int(line.split()[-1]) < 180 for line in times)
    print("WireGuard peers:", len(times), "fresh handshakes:", fresh, flush=True)


    # No extra RCI logins or changes to peer configuration.
    with closing(sqlite3.connect(f"file:{DB}?mode=ro", uri=True)) as db:
        print("WG management profiles, online, HTTPS:", db.execute(
            "SELECT count(*),sum(status='online'),sum(endpoint LIKE 'https://%') "
            "FROM panel_connection WHERE wg_peer_id IS NOT NULL").fetchone())
        print("Active clients:", db.execute("SELECT COUNT(*) FROM panel_router WHERE id NOT IN "
              "(SELECT router_id FROM panel_wireguardpeer WHERE deleting=1)").fetchone()[0])
    check(all(active(unit) for unit in [PANEL, TRAFFIC, ONBOARD, PROXY, *units, *timers]), "Service check")
    healthy(host, b"firmware-status-20261212-v8-client-ui-18")
    proxy_check()
    verify()
    print("Traffic, onboarding, panel, proxy, WireGuard services and peers verified", flush=True)


if __name__ == "__main__":
    os.umask(0o077)
    main()
