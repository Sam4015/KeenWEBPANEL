"""One-time 3df4abe to 74c9a96 runtime and schema upgrade for the existing activated hub."""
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
PREVIOUS = {
    "deploy/wireguard/hub.py": 'addca319584e04e1469d22a1eec194809768ec12adcba632131eedc85a9928d0',
    "panel/management/commands/wg_check.py": 'd0b4565d0c94bfd8fe89564e9c0faf4e2b04a7391a2d212525e88dff70f5b8e0',
    "panel/migrations/0013_local_app_login.py": None,
    "panel/migrations/0014_local_app_lan.py": None,
    "panel/migrations/0015_managed_permits.py": None,
    "panel/models.py": '2dd55ed4257b58379712d820eef5a889346677ae9ef7fe21145ffb33c80d612d',
    "panel/static/panel/app.css": '3a97ed7f497762b4c49c5ea31e5ae0f793b2058a2a23cbf5b53921949880d303',
    "panel/static/panel/app.js": 'bfa46087ea0b37a176739b56016e8b3b895a0457aacc927cf983e53763ea526a',
    "panel/templates/panel/base.html": 'bab5464e350f4e60ebce65de6375cb15772bc16e0a4a9b1f7ae4f7aee9edc511',
    "panel/templates/panel/clients.html": '86752c26ea3555c1ba20ea77e38543ac1af16a31dcb8964af94a70d895b8740e',
    "panel/templates/panel/form.html": '11bcc9797bd1435b01d5ba13979372cc916dc791899495565ef0416684dbb5a4',
    "panel/templates/panel/panels.html": '5e36f4d7513c4ed76f0401504d59b337e03a1e686e1e1c506000167131812999',
    "panel/templates/panel/proxy_entry.html": '58fd66f4a63165db3cff9e8109f54c0540268ff6829b4971af58e2b2aef6ec75',
    "panel/templates/panel/wg_login.html": None,
    "panel/templates/panel/wireguard.html": '2e8c80b881a061b11c50f593bf206d900364203b0586c37bd2628aaa27bb0ab3',
    "panel/templatetags/__init__.py": None,
    "panel/templatetags/wg_apps.py": None,
    "panel/urls.py": '0b3bbbc95370930f3dfe4592a2f006a43d5c07405299f058eaac10e2fe9d56b8',
    "panel/wg_acl.py": None,
    "panel/wg_auth.py": None,
    "panel/wg_config.py": '0e35a7f7caeca7203c063d9dd4dffa20645701622b6d5a063c7e5171a213daab',
    "panel/wg_firewall.py": None,
    "panel/wg_proxy.py": '44762c8bc3204d32aaa7c7c7f39c909b4472df2bffb549106736b1477d6cdb9b',
    "panel/wg_transport.py": 'b31243ae640b8815691b094f0c51dd8c67bcb0f88a124307d491b91cde72229f',
    "panel/wg_views.py": 'b15103ab54231b1c83f15c29c9e6013a392010e4f00c68abcc70de0c2a1ae7fe',
    "panel/wireguard.py": 'd8201ca4d02868139aee03b4cfb77929e65c0f6ed99578fb9877c2cfcabebce9',
    "settings.py": 'b8c95da8a0fe0535cf42e0703cd8a3bd88b6ef6fff63ec716a5a860dc0d7c0e1',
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
    port = run("wg", "show", "wg-panel", "listen-port")
    healthy(host, b"wireguard-1-tls1")
    changes = {name: SOURCE / name for name in PREVIOUS}
    for asset in ("app.js", "app.css"):
        changes["staticfiles/panel/" + asset] = SOURCE / "panel/static/panel" / asset
    check(not active("keen-wg-proxy.service") and not live.get(b"WG_LAN_SLOTS"), "Unexpected proxy setup")
    check(shutil.disk_usage(DB.parent).free > DB.stat().st_size * 4 + 64000000, "Insufficient space")
    for name in ["requirements.txt", "manage.py", "wsgi.py", "panel/migrations/0012_wireguard.py"]:
        check((app / name).read_bytes() == (SOURCE / name).read_bytes(), "Unexpected " + name)
    check(not (app / "panel/templatetags").exists(), "Unexpected template tags")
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
    tags = app / "panel/templatetags"
    peers = run("wg", "show", "wg-panel", "peers")
    server = run("wg", "show", "wg-panel", "public-key")
    swapped = False

    def audit(db):
        check(db.execute("PRAGMA quick_check").fetchall() == [("ok",)], "SQLite integrity")
        check(not db.execute("PRAGMA foreign_key_check").fetchone(), "SQLite references")
        return [db.execute("SELECT COUNT(*) FROM panel_" + table).fetchone() for table in
                ("router", "connection", "wireguardpeer", "wireguardlease", "localapp", "user", "panellink")]

    def manage(*args):
        # Drop privileges before loading application code. Reuse the live service settings.
        variables = {k.decode(): v.decode() for k, v in live.items() if k.startswith((b"KEENETIC_", b"WG_"))}
        variables.update(PATH="/usr/sbin:/usr/bin:/sbin:/bin", KEENETIC_DATABASE=str(staged))
        subprocess.run(["runuser", "-u", USER, "--", app / ".venv/bin/python", "-B", app / "manage.py", *args],
                       env=variables, cwd=app, check=True)

    def verify():
        check(run("wg", "show", "wg-panel", "listen-port") == port, "WireGuard port changed")
        check(run("wg", "show", "wg-panel", "public-key") == server, "Hub key changed")
        check(run("wg", "show", "wg-panel", "peers") == peers, "Peers changed")

    def quiesce():
        run("systemctl", "stop", *timers)
        run("systemctl", "stop", *(t.removesuffix(".timer") + ".service" for t in timers))
        run("systemctl", "stop", PANEL)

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
                      == ("0012_wireguard",), "Need migration 0012")
            print("Verified backup", backup, flush=True)
            tags.mkdir(mode=0o700)
            run("setfacl", "-m", "u:" + USER + ":rx", tags)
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
            manage("migrate", "panel", "0015", "--noinput")
            manage("migrate", "--check")
            check(staged.is_file() and not staged.is_symlink() and staged.stat().st_uid == uid, "Bad staged database")
            with closing(sqlite3.connect(f"file:{staged}?mode=ro", uri=True)) as db:
                check(audit(db) == counts, "Unexpected changes in existing records")
                check(not db.execute("SELECT 1 FROM panel_wireguardpeer WHERE firewall_enabled").fetchone(),
                      "Firewall management must be disabled")
            check(not any(Path(str(DB) + ext).exists() for ext in ("-wal", "-shm", "-journal")), "Database busy")
            os.link(DB, prior)
            os.replace(staged, DB)
            swapped = True
            run("systemctl", "start", "keen-wg-refresh.service")
            verify()
            run("systemctl", "start", PANEL)
            healthy(host, b"wireguard-apps-2")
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
            if tags.is_dir() and not any(tags.iterdir()):
                tags.rmdir()
            run("systemctl", "start", PANEL, *timers)
            healthy(host, b"wireguard-1-tls1")
            verify()
            print("Previous version running", flush=True)
            raise
    print("74c9a96 runtime verified. Schema 0015, record counts, HTTPS login, WireGuard peers, key, port and timers OK.", flush=True)
    times = run("wg", "show", "wg-panel", "latest-handshakes").splitlines()
    fresh = sum(0 <= time.time() - int(line.split()[-1]) < 180 for line in times)
    print("WireGuard peers:", len(times), "fresh handshakes:", fresh, flush=True)
    wildcard = False
    for cert in Path("/etc/letsencrypt/live").glob("*/fullchain.pem"):
        test = subprocess.run(["openssl", "x509", "-in", cert, "-noout", "-checkend", "86400",
                               "-checkhost", "panel-check." + host], capture_output=True)
        if test.returncode == 0 and b"does match certificate" in test.stdout:
            wildcard = True
    print("Wildcard certificate available:", wildcard, "App proxy active:", active("keen-wg-proxy.service"), flush=True)


if __name__ == "__main__":
    os.umask(0o077)
    main()
