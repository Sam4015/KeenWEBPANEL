"""One-time 74c9a96 to 4c9ad69 runtime and schema upgrade for the existing activated hub."""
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
    'panel/management/commands/check_status.py': 'fc622ccafc0fd587324a7a38d8a2fe9fb80b66ebe581a150a0cd9cc01f481df5',
    'panel/management/commands/wg_check.py': '7bc199760400687bfabf80ec59f1fa93223cb500205c78660f5353bcdf4caab8',
    'panel/migrations/0016_local_app_health.py': None,
    'panel/migrations/0017_router_shortcuts.py': None,
    'panel/models.py': '9ed512e32bff6b67a2628e6661afdbcfc88b01f1e438c16569412c1a1a699234',
    'panel/static/panel/app.css': 'fa1e371c7b2692d7389699b78c52090c53e30620d31a1fc1f42528bb5d1f5732',
    'panel/static/panel/app.js': '1e8dbde47060691ba4af2e3de8901304e3182ab260da5e77e51cd51f7eedb8d3',
    'panel/templates/panel/app_form.html': None,
    'panel/templates/panel/app_icon.html': None,
    'panel/templates/panel/app_launcher.html': None,
    'panel/templates/panel/base.html': '7798d2435199d5fce70adfe3adce43ab14300950202d5e4a4b3f16f757639e10',
    'panel/templates/panel/form.html': '122a589c077dda0a382edf900eb643182f9294bbe617b71cdac7368b3c97cba6',
    'panel/templates/panel/panels.html': '45e17e39cef72513f863440e207e359ad3f9b06a20664f26a89613ce45dfa1c2',
    'panel/templates/panel/router.html': 'b377255e83e1e40eb349b2794a15b9aa4d1bffd8fb6bbc06c406174fc68bc048',
    'panel/templates/panel/wg_login.html': 'd08691bc7415f309e92a22607f99790d7e837e48c5b65b97f1207800d8e84c3e',
    'panel/templates/panel/wg_status.html': None,
    'panel/templates/panel/wireguard.html': 'e16b053260d4d805c11e0409bf2eedb29d3c004aaa4bc4b2a11a928e1a9c91c4',
    'panel/templatetags/wg_apps.py': 'a3fefaea935c33d0f79990ca88de3eb97283d81c57c8100b7f1804bb4538678e',
    'panel/urls.py': '5ad1ea56ceb91bc94f72a6873c1de126daf05d2978e2a3284fe87451821917cb',
    'panel/wg_auth.py': '85a0ac091d030a928f2d5fd89124e2cb7efbddcedcf14452ebc49fedd3ebe5a0',
    'panel/wg_health.py': None,
    'panel/wg_proxy.py': '137d2e8d69597ebbc89963555895d08fbb0a44fbff5f1886cd75b46b2a01defb',
    'panel/wg_transport.py': '47a87ab42ea818cd553a35efaa23d4f367925100e26c62a4ef340b854d71becf',
    'panel/wg_views.py': 'ca673b2d3b2bb7cdef969bffa45e77f10f62639c587eff40ae0b5a64a1cb726a',
    'panel/wireguard.py': 'd2e6dddb78083b9d87ef33223de6721aaf670e5b824d3f85f288495acafc545b',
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
    healthy(host, b"wireguard-apps-2")
    changes = {name: SOURCE / name for name in PREVIOUS}
    for asset in ("app.js", "app.css"):
        changes["staticfiles/panel/" + asset] = SOURCE / "panel/static/panel" / asset
    check(shutil.disk_usage(DB.parent).free > DB.stat().st_size * 4 + 64000000, "Insufficient space")
    for name in ["requirements.txt", "manage.py", "wsgi.py", "panel/migrations/0015_managed_permits.py", "settings.py", "deploy/wireguard/hub.py"]:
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
        run("systemctl", "stop", PROXY, PANEL)

    with tempfile.TemporaryDirectory(prefix="stage-", dir=DB.parent) as stage:
        staged = Path(stage) / "data.sqlite3"
        prior = Path(stage) / "prior.sqlite3"
        try:
            quiesce()
            with closing(sqlite3.connect(f"file:{DB}?mode=ro", uri=True)) as db, \
                    closing(sqlite3.connect(backup / "data.sqlite3")) as copy:
                check(db.execute("PRAGMA journal_mode").fetchone() == ("delete",), "Unexpected journal")
                db.backup(copy)
                counts = audit(copy)
                check(copy.execute("SELECT max(name) FROM django_migrations WHERE app='panel'").fetchone()
                      == ("0015_managed_permits",), "Need migration 0015")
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
            manage("migrate", "panel", "0017", "--noinput")
            manage("migrate", "--check")
            manage("shell", "-c",
                   "from django.template.loader import get_template; "
                   "[get_template('panel/' + n + '.html') for n in ('router','app_form','app_launcher','wg_status')]; "
                   "from panel.wg_proxy import proxy_enabled; assert proxy_enabled(); "
                   "from panel.wg_health import refresh_apps; refresh_apps()")
            check(staged.is_file() and not staged.is_symlink() and staged.stat().st_uid == uid, "Bad staged database")
            with closing(sqlite3.connect(f"file:{staged}?mode=ro", uri=True)) as db:
                check(audit(db) == counts, "Unexpected changes in existing records")
                check(db.execute("SELECT max(name) FROM django_migrations WHERE app='panel'").fetchone()
                      == ("0017_router_shortcuts",), "Missing launcher migration")
                print("Application health checks:", db.execute(
                    "SELECT count(*),sum(status='online') FROM panel_localapp").fetchone(), "(total, reachable)")
            check(not any(Path(str(DB) + ext).exists() for ext in ("-wal", "-shm", "-journal")), "Database busy")
            os.link(DB, prior)
            os.replace(staged, DB)
            swapped = True
            verify()
            run("systemctl", "start", PANEL, PROXY)
            healthy(host, b"wireguard-apps-4")
            proxy_check()
            run("systemctl", "start", *timers)
            check(all(active(unit) for unit in units + timers), "Unit check failed")
        except BaseException:
            if applied or swapped:
                quiesce()
                if swapped:
                    os.replace(prior, DB)
                for name in reversed(applied):
                    target = app / name
                    if (backup / name).exists():
                        replace(target, (backup / name).read_bytes(), backup / name)
                    else:
                        target.unlink(missing_ok=True)
            run("systemctl", "start", PANEL, PROXY, *timers)
            healthy(host, b"wireguard-apps-2")
            proxy_check()
            verify()
            print("Previous version running", flush=True)
            raise
    print("4c9ad69 runtime verified. Schema 0017, record counts, HTTPS login, HTTPS proxy, WireGuard peers, keys, ports and timers OK.", flush=True)
    times = run("wg", "show", "wg-panel", "latest-handshakes").splitlines()
    fresh = sum(0 <= time.time() - int(line.split()[-1]) < 180 for line in times)
    print("WireGuard peers:", len(times), "fresh handshakes:", fresh, flush=True)


if __name__ == "__main__":
    os.umask(0o077)
    main()
