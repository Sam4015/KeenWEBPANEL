"""One-time 4c9ad69 to daff744 UI-only upgrade for the existing activated hub."""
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
    'panel/client_summary.py': None,
    'panel/context_processors.py': 'f23e0887047aab4a85ad2be3a2928e5f95b2090c5e4a602e208facb4f33a532b',
    'panel/forms.py': '10442819c93c3a0daa9f9a78193e213adc20983f3e6c1a4a780b4375da17b6ff',
    'panel/static/panel/app.css': '81fd1396beaa667b830c33f7b4dac705bc5e1c99f849888f3fdc8fe0a7ab1a09',
    'panel/static/panel/app.js': '95ab0a538e3fc8ce085260946a1ae100aba8f3b098d324faccde7c933bf7fe0c',
    'panel/templates/panel/app_form.html': 'a9f99119b09dcad834f0102faea6865ea01967eb95f2a975457eae875f2d6450',
    'panel/templates/panel/app_launcher.html': 'd390dd811b541a50804ae9a54b7b2f568da1b98feab8d101826322de686a802c',
    'panel/templates/panel/app_options.html': None,
    'panel/templates/panel/base.html': 'ff42bfda87ff94da0d3675b56181b21f51c9eff0e6dbcf6de25200bffce46c27',
    'panel/templates/panel/check.html': None,
    'panel/templates/panel/client_menu.html': None,
    'panel/templates/panel/clients.html': '68c1817db1b3dcbe43c37b8ac6623c6c6b3b0d844eef192bd50ee13dddedb4c4',
    'panel/templates/panel/create_dialog.html': None,
    'panel/templates/panel/device.html': None,
    'panel/templates/panel/download.html': None,
    'panel/templates/panel/form.html': '11bcc9797bd1435b01d5ba13979372cc916dc791899495565ef0416684dbb5a4',
    'panel/templates/panel/icons.html': None,
    'panel/templates/panel/interfaces.html': None,
    'panel/templates/panel/login.html': 'b5cbe89ccb111357b73962056eea5b4caa41444e7e2ef621cda4abf6b9e52407',
    'panel/templates/panel/maintenance.html': None,
    'panel/templates/panel/navigation.html': None,
    'panel/templates/panel/overview.html': '9f99528e85a7b3acba27a980eea14c37d80f326c691885f7f9a29dd72dc2a61b',
    'panel/templates/panel/panels.html': 'c0ac95e1a7862287f10b8a6361ea6d2b35cfa1231c0a0457082d9328254b2144',
    'panel/templates/panel/router.html': 'e0d70ddbc6b9c5c002403f5227fd5642487117280bba2db1f9737504dd7c4e83',
    'panel/templates/panel/settings.html': 'e7231d85471cdafd7413bfb2bfa4c40290ebd4d37198011bcfbdd6e4853474a8',
    'panel/templates/panel/wg_login.html': 'bc1cb12cacdac4ef84977a94d65992fb22d1bba165551d6116c15dd0eac7535e',
    'panel/templates/panel/wireguard.html': '89ee8954342d958484071e9e950ee23070de5c870ded873e2c1862c5ec8fa68f',
    'panel/urls.py': '69e4b408c6b076724e724ef8aa3f31182dbab3f2b7525823bf4ce2ec26329da4',
    'panel/wg_views.py': 'ca361186946abc77ddb7e93771c280cbbca285f3ef31d317a13884c8d6faeb9c',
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
    healthy(host, b"wireguard-apps-4")
    changes = {name: SOURCE / name for name in PREVIOUS}
    for asset in ("app.js", "app.css"):
        changes["staticfiles/panel/" + asset] = SOURCE / "panel/static/panel" / asset
    check(shutil.disk_usage(DB.parent).free > DB.stat().st_size * 4 + 64000000, "Insufficient space")
    for name in ["requirements.txt", "manage.py", "wsgi.py", "panel/migrations/0017_router_shortcuts.py", "settings.py", "deploy/wireguard/hub.py"]:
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

    def audit(db):
        check(db.execute("PRAGMA quick_check").fetchall() == [("ok",)], "SQLite integrity")
        check(not db.execute("PRAGMA foreign_key_check").fetchone(), "SQLite references")
        return [db.execute("SELECT COUNT(*) FROM panel_" + table).fetchone() for table in
                ("router", "connection", "wireguardpeer", "wireguardlease", "localapp", "user", "panellink", "managedpermit", "proxygrant")]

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
        run("systemctl", "stop", PANEL)

    with tempfile.TemporaryDirectory(prefix="stage-", dir=DB.parent) as stage:
        staged = Path(stage) / "data.sqlite3"
        try:
            quiesce()
            with closing(sqlite3.connect(f"file:{DB}?mode=ro", uri=True)) as db, \
                    closing(sqlite3.connect(backup / "data.sqlite3")) as copy:
                check(db.execute("PRAGMA journal_mode").fetchone() == ("delete",), "Unexpected journal")
                db.backup(copy)
                counts = audit(copy)
                check(copy.execute("SELECT max(name) FROM django_migrations WHERE app='panel'").fetchone()
                      == ("0017_router_shortcuts",), "Need migration 0017")
            print("Verified backup", backup, flush=True)
            for name, src in changes.items():
                target = app / name
                replace(target, src.read_bytes(), target if target.exists() else app / "panel/models.py")
                applied.append(name)
                check(target.read_bytes() == src.read_bytes(), "Write failed")
                if not name.startswith("deploy/"):
                    run("runuser", "-u", USER, "--", "test", "-r", target)
            shutil.copyfile(backup / "data.sqlite3", staged)
            staged.chmod(0o600)
            shutil.chown(staged, USER, USER)
            shutil.chown(stage, USER, USER)
            manage("check")
            manage("migrate", "--check")
            manage("shell", "-c",
                   "from django.template.loader import get_template; "
                   "[get_template('panel/' + n + '.html') for n in ('router','app_form','app_launcher','wg_status','clients','create_dialog','wireguard','interfaces','overview','base','settings','client_menu','app_options','maintenance','navigation','check')]; "
                   "from panel.wg_proxy import proxy_enabled; assert proxy_enabled()")
            check(staged.is_file() and not staged.is_symlink() and staged.stat().st_uid == uid, "Bad staged database")
            with closing(sqlite3.connect(f"file:{staged}?mode=ro", uri=True)) as db:
                check(audit(db) == counts, "Unexpected changes in existing records")
                check(db.execute("SELECT max(name) FROM django_migrations WHERE app='panel'").fetchone()
                      == ("0017_router_shortcuts",), "Missing launcher migration")
            # No database migrations. Keep the original file and the gateway running.
            verify()
            run("systemctl", "start", PANEL)
            healthy(host, b"wireguard-client-ui-1")
            proxy_check()
            verify()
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
            run("systemctl", "start", PANEL, *timers)
            healthy(host, b"wireguard-apps-4")
            proxy_check()
            verify()
            print("Previous version running", flush=True)
            raise
    print("daff744 UI verified. No DB migration. Backup, schema 0017, HTTPS login, HTTPS proxy, WireGuard peers, keys, ports and timers OK.", flush=True)
    times = run("wg", "show", "wg-panel", "latest-handshakes").splitlines()
    fresh = sum(0 <= time.time() - int(line.split()[-1]) < 180 for line in times)
    print("WireGuard peers:", len(times), "fresh handshakes:", fresh, flush=True)


if __name__ == "__main__":
    os.umask(0o077)
    main()
