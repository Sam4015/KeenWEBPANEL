"""One-time code-only update from 3d804a0 to 3df4abe after activation."""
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
# Only these runtime files changed. No migrations, dependencies or service changes.
PREVIOUS = {
    "panel/management/commands/check_status.py": "3688335453770f82064f6c0417c94779639a7bb0c32e57ff210d26e40d401428",
    "panel/static/panel/app.css": "ac8e76ec76ad1ca784f5dc9da2728d424f2db36613869d3718cc948037c54cd3",
    "panel/static/panel/app.js": "3c6fe4dd17527b26549a132734f7d898ec6f5e8e6101cee7ce7bf34601ce7ffb",
    "panel/templates/panel/base.html": "bcb3d295a549a8c2d2de596e9f42160ca49b28b44828f7d067a55afe645b6e0d",
    "panel/templates/panel/wireguard.html": "66ca9950ce43217d241b63f7040f3201f3166575d69f7a0e9b6af5730b05056e",
    "panel/wg_transport.py": "73995e01b46d07f3bca0c648b3527ef3b3c22f110181a98ac4aed98625b1d57e",
    "panel/wg_views.py": "247133e57469b8536654654acec5725ac79816bc85da11dcd4000fedf820fb9e",
}


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(*cmd):
    return subprocess.check_output(cmd, text=True).strip()


def active(unit):
    return subprocess.call(["systemctl", "is-active", "--quiet", unit]) == 0


def replace(target, content):
    # Copy existing mode and ACL, including the service account's read access.
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as tmp:
        tmp.write(content)
    try:
        shutil.copymode(target, tmp.name)
        for key in os.listxattr(target):
            if key == "system.posix_acl_access":
                os.setxattr(tmp.name, key, os.getxattr(target, key))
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
    healthy(host, b"wireguard-1")
    changes = {name: SOURCE / name for name in PREVIOUS}
    for asset in ("app.js", "app.css"):
        changes["staticfiles/panel/" + asset] = SOURCE / "panel/static/panel" / asset
    for name in ["requirements.txt", "manage.py", "settings.py", "wsgi.py"]:
        check((app / name).read_bytes() == (SOURCE / name).read_bytes(), "Unexpected " + name)
    for name, src in changes.items():
        target = app / name
        check(target.resolve() == target and target.stat().st_uid == 0, "Unexpected ownership " + name)
        expected = PREVIOUS[str(src.relative_to(SOURCE))]
        check(hashlib.sha256(target.read_bytes()).hexdigest() == expected, "Unexpected version " + name)
        dest = backup / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(target, dest)
    shutil.copy2(env, backup / "panel.env")
    shutil.copy2("/etc/keen-wg/panel.env", backup / "wg.env")
    with closing(sqlite3.connect(f"file:{DB}?mode=ro", uri=True)) as db, \
            closing(sqlite3.connect(backup / "data.sqlite3")) as copy:
        db.backup(copy)
        check(copy.execute("PRAGMA quick_check").fetchall() == [("ok",)], "Bad SQLite backup")
        check(copy.execute("SELECT 1 FROM django_migrations WHERE name='0012_wireguard'").fetchone(), "Need 0012")
    print("Verified backup", backup, flush=True)
    timers = [t for t in ["keenetic-check-status.timer", "keenetic-check-panels.timer", *units[2:]] if active(t)]
    applied = []
    try:
        run("systemctl", "stop", *timers)
        run("systemctl", "stop", *(t.removesuffix(".timer") + ".service" for t in timers))
        run("systemctl", "stop", PANEL)
        for name, src in changes.items():
            replace(app / name, src.read_bytes())
            applied.append(name)
            check((app / name).read_bytes() == src.read_bytes(), "Write failed")
            run("runuser", "-u", USER, "--", "test", "-r", app / name)
        run("systemctl", "start", PANEL)
        healthy(host, b"wireguard-1-tls1")
        run("systemctl", "start", "keen-wg-refresh.service")
        check(port == run("wg", "show", "wg-panel", "listen-port"), "WireGuard port changed")
        run("systemctl", "start", *timers)
        check(all(active(unit) for unit in units + timers), "Unit check failed")
    except BaseException:
        if applied:
            run("systemctl", "stop", PANEL)
            for name in reversed(applied):
                shutil.copy2(backup / name, app / name)
        run("systemctl", "start", PANEL, *timers)
        healthy(host, b"wireguard-1")
        print("Previous version running", flush=True)
        raise
    times = run("wg", "show", "wg-panel", "latest-handshakes").splitlines()
    fresh = sum(0 <= time.time() - int(line.split()[-1]) < 180 for line in times)
    print("WireGuard peers:", len(times), "fresh handshakes:", fresh, flush=True)
    print("3df4abe runtime verified. HTTPS login, WireGuard port, sync and timers OK.", flush=True)


if __name__ == "__main__":
    main()
