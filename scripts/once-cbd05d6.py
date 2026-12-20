"""One-time 49a52d0 to cbd05d6 WireGuard HTTP policy upgrade for the existing activated hub."""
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
PREVIOUS = {
    'panel/migrations/0024_wan_http_only.py': None,
    'panel/models.py': '8d43bb38b1e7109f80c9f1c89074790a7ad3fec3fe3c5dba03514caadb19516e',
    'panel/static/panel/app.css': '08c9c35b86d89ba266f2ec4d44f936d4643ed7107730c881ae5bf07848ab410d',
    'panel/static/panel/app.js': '850d93edcbb3e9636d7d19e340ea6614232d91911b72c7c9cd13b96d98dcfc6b',
    'panel/templates/panel/app_options.html': '1e824443c8c7ddfb8ef2ded9e4c6774d03d186f730896df8393e0aebfd60bdc0',
    'panel/templates/panel/base.html': 'a448c03141d4f235eb488d9330a32730de7a391335ec145acb5c6cc0d6c2ef68',
    'panel/templates/panel/client_menu.html': '79d2d11cb541c969d24bb203c2c6545b273e79f3f2c8cc5bb405b1598bb84b60',
    'panel/templates/panel/maintenance.html': '253e7ebbc59439af4a437dadee72aa3579d14852b7482a3e02dad611b776934d',
    'panel/templates/panel/router.html': '9b7002a3e2fc8ec06bd837b8cd8f8b016c6bfa4b5a21b6aece92fd6c799cbfe1',
    'panel/templates/panel/rule_consent.html': '2ba8df0755e97fb3b002762627b010216a891a898f9c62cb2edc42db973be3cf',
    'panel/templates/panel/wg_entry.html': 'ff3c9b86b3817a96a43df787bfd1745e63908eef448e64f36e85a213c14234dd',
    'panel/templates/panel/wg_guide.html': '17fb6c8318a22260723c4fa1e94e6787244a857c6cd01df3ad765be304a11501',
    'panel/templates/panel/wireguard.html': 'fe2eaa8dd96b589a5255a93c7e4cb3dd22a5c9b20428470c49a01dd7275275b5',
    'panel/wg_setup.py': '50d79e66a9f5c6fbcb0a1142db98ca9aea463c3b24f78d35dc2dd9821f2f0618',
    'panel/wg_transport.py': 'a4d9b03114b579ed4f4ff77283b0cfc2e5eb94cc1a015dad8982643ce5d842b7',
    'panel/wg_views.py': '3ecba461394d904e4a239eb45b83feb5a33f8b8b24ccc9ac17f98fafe286a6da',
    'panel/wg_wan.py': '09c76e5acf8257589f67dca46eccbfcaaaaaf459f9304bff21774425b5da1b3c',
    'panel/wireguard.py': 'c82b998f8cbaedf493ff56a37716bce8b54a6b62b92e9e4adcc232fce76d5595',
}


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
    healthy(host, b"firmware-status-20261212-v8-client-ui-12")
    changes = {name: SOURCE / name for name in PREVIOUS}
    changes["staticfiles/panel/app.css"] = SOURCE / "panel/static/panel/app.css"
    changes["staticfiles/panel/app.js"] = SOURCE / "panel/static/panel/app.js"
    check(shutil.disk_usage(DB.parent).free > DB.stat().st_size * 4 + 64000000, "Insufficient space")
    for name in ["panel/wg_acl.py", "panel/wg_firewall.py", "requirements.txt", "manage.py", "wsgi.py", "panel/migrations/0023_wg_quick_login.py", "panel/wg_removal.py", "settings.py", "deploy/wireguard/hub.py"]:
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
                      == ("0023_wg_quick_login",), "Need migration 0023")
            print("Verified backup", backup, flush=True)
            for name, src in changes.items():
                target = app / name
                replace(target, src.read_bytes(), target if target.exists() else app / "panel/migrations/0023_wg_quick_login.py")
                applied.append(name)
                check(target.read_bytes() == src.read_bytes(), "Write failed")
                if not name.startswith("deploy/"):
                    run("runuser", "-u", USER, "--", "test", "-r", target)
            shutil.copyfile(backup / "data.sqlite3", staged)
            staged.chmod(0o600)
            shutil.chown(staged, USER, USER)
            shutil.chown(stage, USER, USER)
            manage("check")
            manage("migrate", "panel", "0024", "--noinput")
            manage("migrate", "--check")
            manage("shell", "-c",
                   "from django.template.loader import get_template; "
                   "[get_template('panel/' + n + '.html') for n in ('wg_guide','wg_entry','ip_access','ip_choices','download','router','access','connection_delete','connection_firewall','form','wg_setup','rule_consent','app_form','app_launcher','wg_status','clients','create_dialog','wireguard','interfaces','overview','base','settings','client_menu','app_options','maintenance','navigation','check')]; "
                   "from panel.wg_proxy import proxy_enabled; assert proxy_enabled(); "
                   "from panel.wg_views import CertificateNameForm; "
                   "from panel.wg_transport import SNI_REQUIRED; "
                   "assert CertificateNameForm({'hostname':'router.example.org'}).is_valid(); "
                   "assert 'SNI' in SNI_REQUIRED; "
                   "from panel.management.commands.check_status import WG_LOGIN_REFUSED; "
                   "assert '401' in WG_LOGIN_REFUSED; "
                   "from panel.wg_views import quick_router; "
                   "from panel.management.commands.wg_check import Command; "
                   "from django.urls import reverse; "
                   "assert reverse('wg_action', args=[1, 'open-router']) == '/routers/1/wg/open-router/'; "
                   "assert 'open-router' in get_template('panel/wg_login.html').template.source; "
                   "assert '180 минут' in get_template('panel/router.html').template.source; "
                   "from panel.wg_wan import protect; "
                   "from panel.models import Router, WireGuardPeer; "
                   "assert not WireGuardPeer.objects.filter(wan_http_only=True).exists(); "
                   "assert 'guard-http' in get_template('panel/wireguard.html').template.source; "
                   "assert 'data-access-summary' in get_template('panel/wg_entry.html').template.source; "
                   "from panel.wg_wan import _ports; from urllib.parse import urlsplit; "
                   "assert _ports({'port':80}, urlsplit('https://router.example.org:443'), http_only=True)=={80}; "
                   "assert Router(name='Захар').wg_filename == 'Zakhar.conf'; "
                   "assert Router(name='Иван').wg_filename == 'Ivan.conf'; "
                   "assert 'wg_start' in get_template('panel/wg_entry.html').template.source; "
                   "assert 'router.wg_filename' in get_template('panel/router.html').template.source; "
                   "assert 'peer.wan_guard' in get_template('panel/wireguard.html').template.source; "
                   "from panel.wg_setup import LocalAccess; "
                   "from panel.wg_transport import choose_access, lan_address; "
                   "form = LocalAccess({}); assert form.is_valid(); "
                   "assert not form.cleaned_data['wg_http'] and not form.cleaned_data['wg_lan']; "
                   "assert LocalAccess({'wg_lan':lan_address(),'wg_http':'on'}).is_valid(); "
                   "assert 'data-auto-lan' in get_template('panel/ip_choices.html').template.source; "
                   "assert LocalAccess({'wg_address':'http-vpn','wg_http':'on'}).is_valid(); "
                   "assert not LocalAccess({'wg_address':'http-vpn'}).is_valid(); "
                   "assert 'data-ip-choices' in get_template('panel/ip_choices.html').template.source; "
                   "assert reverse('dismiss_removal', args=[1]) == '/clients/notices/1/dismiss/'; "
                   "assert 'domain_login' in get_template('panel/access.html').template.source")
            check(staged.is_file() and not staged.is_symlink() and staged.stat().st_uid == uid, "Bad staged database")
            with closing(sqlite3.connect(f"file:{staged}?mode=ro", uri=True)) as db:
                check(audit(db) == counts, "Unexpected changes in existing records")
                check(db.execute("SELECT max(name) FROM django_migrations WHERE app='panel'").fetchone()
                      == ("0024_wan_http_only",), "Missing migration 0024")
                check(not db.execute("SELECT 1 FROM panel_wireguardpeer WHERE wan_http_only IS NOT 0").fetchone(),
                      "Existing profile unexpectedly opted in")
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
            print("Switched to validated schema 0024", flush=True)
            verify()
            run("systemctl", "start", PANEL, PROXY)
            healthy(host, b"firmware-status-20261212-v8-client-ui-13")
            for name in ("app.css", "app.js"):
                check((app / "staticfiles/panel" / name).read_bytes() == (SOURCE / "panel/static/panel" / name).read_bytes(),
                      "Published static asset mismatch")
            proxy_check()
            verify()
            run("systemctl", "start", *timers)
            check(all(active(unit) for unit in units + timers), "Unit check failed")
        except BaseException:
            if applied or swapped:
                quiesce()
                if swapped:
                    os.replace(prior, DB)
                    with closing(sqlite3.connect(f"file:{DB}?mode=ro", uri=True)) as db:
                        check(audit(db) == counts, "Rollback counts")
                        check(db.execute("SELECT max(name) FROM django_migrations WHERE app='panel'").fetchone()
                              == ("0023_wg_quick_login",), "Rollback schema")
                    print("Restored previous schema 0023", flush=True)
                for name in reversed(applied):
                    target = app / name
                    if (backup / name).exists():
                        replace(target, (backup / name).read_bytes(), backup / name)
                    else:
                        target.unlink(missing_ok=True)
            run("systemctl", "start", PANEL, PROXY, *timers)
            healthy(host, b"firmware-status-20261212-v8-client-ui-12")
            proxy_check()
            verify()
            print("Previous version running", flush=True)
            raise
    print("cbd05d6 WireGuard HTTP policy verified. Backup, schema 0024, existing profiles unchanged, HTTPS login, HTTPS proxy, WireGuard peers, keys, ports and timers OK.", flush=True)
    times = [line for dev in ["wg-panel"] + [f"kwg-lan-{i}" for i in range(1, slots)]
             for line in run("wg", "show", dev, "latest-handshakes").splitlines()]
    fresh = sum(0 <= time.time() - int(line.split()[-1]) < 180 for line in times)
    print("WireGuard peers:", len(times), "fresh handshakes:", fresh, flush=True)


    # Report recent aggregate health only, without credentials or customer data.
    with closing(sqlite3.connect(f"file:{DB}?mode=ro", uri=True)) as db:
        for label, query in [
            ("WAN guard legacy dual / no WAN guard", "SELECT count(*) FILTER (WHERE wan_guard AND NOT wan_http_only), count(*) FILTER (WHERE NOT wan_guard) FROM panel_wireguardpeer"),
            ("Pending deletions", "SELECT count(*) FROM panel_wireguardpeer WHERE deleting"),
            ("WG RCI online / total / last 185 min", """
                SELECT count(*) FILTER (WHERE c.status='online'), count(*),
                       count(*) FILTER (WHERE julianday(c.checked_at)>julianday('now','-185 minutes'))
                FROM panel_connection c WHERE c.wg_peer_id IS NOT NULL"""),
            ("WG RCI SNI pending", "SELECT count(*) FROM panel_connection WHERE wg_peer_id IS NOT NULL AND wg_tls_pin='pending' AND diagnostic_message LIKE '%SNI%'"),
            ("RCI HTTP policy denial", """
                SELECT count(*) FROM panel_connection WHERE wg_peer_id IS NOT NULL AND status='offline'
                    AND endpoint LIKE 'http://%' AND diagnostic_message LIKE '%0x1210%'"""),
            ("Apps online / total / recent", """
                SELECT count(*) FILTER (WHERE status='online'),count(*),
                       count(*) FILTER (WHERE julianday(checked_at)>julianday('now','-5 minutes'))
                FROM panel_localapp"""),
        ]:
            print("Cached", label, *db.execute(query).fetchone(), flush=True)


if __name__ == "__main__":
    os.umask(0o077)
    main()
