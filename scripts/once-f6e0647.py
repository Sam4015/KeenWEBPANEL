"""One-time 549af42 to f6e0647 application upgrade for the existing activated hub."""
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
    'panel/context_processors.py': 'c548f4b40883615f200db3e777f5b29d3a3917002899a4f1c007fe8aa9b2bcdb',
    'panel/management/commands/check_status.py': 'd45e75ce292e02960d0320276fff783d35d04b123bc46accd2c9d5b49d12d1f8',
    'panel/management/commands/wg_check.py': '884aa05ccd4890b1ff3db708e033eb2d970c22baef0067ab827005a824273b3d',
    'panel/migrations/0019_automatic_wg_https.py': None,
    'panel/migrations/0020_router_profile_removal.py': None,
    'panel/models.py': 'a5386d14ec641c971b294afaee36918e873b2f31be5b67e7d8ba1d5d97e95976',
    'panel/static/panel/app.css': 'db5ac10006f111398c9e1499a59399a17c8beb33a78be38b7ef43e76d2b4158f',
    'panel/static/panel/app.js': '298a281d1d8edd708419c6da3ba8ba9c165b9996a86fce212b506cf17338c87e',
    'panel/templates/panel/access.html': None,
    'panel/templates/panel/app_form.html': '1258b884cc0893ac7b6a1504c80ff7fdcbf49cbd547a0f529d554e7adb3b3486',
    'panel/templates/panel/base.html': '785a4209b09a3355de7bae555906bd9a0f6f8a5048e766ee9d16d69777b0ac65',
    'panel/templates/panel/client_menu.html': '084182d5014043fa60d1912b5fd262a1f18e410234c7a040d5e683adf764a45e',
    'panel/templates/panel/clients.html': 'faed86e3471dae92cc04419d00150e32b9112f71a7be3ebcf9382089ec2ca0e3',
    'panel/templates/panel/create_dialog.html': '4bc3d421090a37796e11d08e96b272cdb107cebf0ef083749ef9bd2b12640390',
    'panel/templates/panel/removal.html': 'dab1788d6719e538825b80db61411483792f1e01729b08f84ccb3055de0afa64',
    'panel/templates/panel/router.html': 'a18caf45481b775484d9ac8fb93b160139c6586c3b07f7ba07cc8ecba891daca',
    'panel/templates/panel/rule_consent.html': '136c02f5b94bb527493b17430d6831c3474fcee121485c0b36e1b54da108fa05',
    'panel/templates/panel/wg_setup.html': 'ea6f721424dac5714cb212d4a9d3031a76322d099fc3b30b2f4cc20e10efb235',
    'panel/templates/panel/wireguard.html': '14fdf2747dde2ad46e04530986663f7192a4abb29b91924d7a6e82b18adbba94',
    'panel/urls.py': '399ebcec7698495028ca9de991f1ca3b2c0ce58bd885da6f125713b94693242d',
    'panel/wg_acl.py': 'e1f50d37ca32b12664d5ab3ccc95e8d121511f10f3628917ee1c1fa60ba97c8f',
    'panel/wg_firewall.py': '0d55c1538223f2d0a1a76e815d5f161119294098dadc2ca1a3f683b0c709d273',
    'panel/wg_proxy.py': '895c1b0c6d12f3be3dee7e7a90fea11684757adf9971f2532ac1ab0f565cc751',
    'panel/wg_removal.py': None,
    'panel/wg_setup.py': '4d842ec2827466f00fd6b3a1e9aa296343de7e8679cd55eda614fcdaf5a7d991',
    'panel/wg_transport.py': '6d26cb808937f49bbe722a896fcce6e522a8a5201f48b7a99ad93664a4eb721a',
    'panel/wg_views.py': '82621fe910a1127c618fab58a6e6322f1f344e44a6b00716ed00ca8595e0c743',
    'panel/wireguard.py': '810b7c861b2aeb2eed565d7f89c387b49b46a9bc460255e8277c641e9c9e2003',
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
    healthy(host, b"wireguard-client-ui-4")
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
                      == ("0018_client_removal_and_wg_rci",), "Need migration 0018")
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
            manage("migrate", "panel", "0020", "--noinput")
            manage("migrate", "--check")
            manage("shell", "-c",
                   "from django.template.loader import get_template; "
                   "[get_template('panel/' + n + '.html') for n in ('router','access','removal','proxy_entry','wg_setup','rule_consent','app_form','app_launcher','wg_status','clients','create_dialog','wireguard','interfaces','overview','base','settings','client_menu','app_options','maintenance','navigation','check')]; "
                   "from panel.wg_proxy import proxy_enabled; assert proxy_enabled()")
            check(staged.is_file() and not staged.is_symlink() and staged.stat().st_uid == uid, "Bad staged database")
            with closing(sqlite3.connect(f"file:{staged}?mode=ro", uri=True)) as db:
                check(audit(db) == counts, "Unexpected changes in existing records")
                check(db.execute("SELECT max(name) FROM django_migrations WHERE app='panel'").fetchone()
                      == ("0020_router_profile_removal",), "Missing migration 0020")
            check(not any(Path(str(DB) + ext).exists() for ext in ("-wal", "-shm", "-journal")), "Database busy")
            os.link(DB, prior)
            os.replace(staged, DB)
            swapped = True
            verify()
            run("systemctl", "start", PANEL, PROXY)
            healthy(host, b"firmware-status-20261212-v8-client-ui-6")
            proxy_check()
            verify()
            with closing(sqlite3.connect(f"file:{DB}?mode=ro", uri=True)) as db:
                check(db.execute("SELECT COUNT(*) FROM panel_wireguardpeer WHERE profile_cleanup != ''").fetchone()
                      == (0,), "Unexpected profile cleanup")
                check(db.execute("SELECT COUNT(*) FROM panel_connection WHERE wg_tls_pin != ''").fetchone()
                      == (0,), "Unexpected HTTPS enrollment")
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
            healthy(host, b"wireguard-client-ui-4")
            proxy_check()
            verify()
            print("Previous version running", flush=True)
            raise
    print("f6e0647 release verified. Backup, schema 0020, record counts, HTTPS login, HTTPS proxy, WireGuard peers, keys, ports and timers OK.", flush=True)
    times = [line for dev in ["wg-panel"] + [f"kwg-lan-{i}" for i in range(1, slots)]
             for line in run("wg", "show", dev, "latest-handshakes").splitlines()]
    fresh = sum(0 <= time.time() - int(line.split()[-1]) < 180 for line in times)
    print("WireGuard peers:", len(times), "fresh handshakes:", fresh, flush=True)


    # Report aggregate cached health only. Normal checks resume on their timers.
    with closing(sqlite3.connect(f"file:{DB}?mode=ro", uri=True)) as db:
        for label, query in [
            ("Pending deletions", "SELECT count(*) FROM panel_wireguardpeer WHERE deleting"),
            ("WG RCI online / total", "SELECT count(*) FILTER (WHERE status='online'),count(*) FROM panel_connection WHERE wg_peer_id IS NOT NULL"),
            ("Apps online / total", "SELECT count(*) FILTER (WHERE status='online'),count(*) FROM panel_localapp"),
        ]:
            print("Cached", label, *db.execute(query).fetchone(), flush=True)


if __name__ == "__main__":
    os.umask(0o077)
    main()
