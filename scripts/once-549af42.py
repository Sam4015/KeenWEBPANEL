"""One-time 3eeabfa to 549af42 application upgrade for the existing activated hub."""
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
    'panel/management/commands/wg_check.py': '2b91dcd92f315a6a830486a44f68ea54377fdee07cfced07a72ab4b4f54636bf',
    'panel/migrations/0018_client_removal_and_wg_rci.py': None,
    'panel/models.py': 'a206e870d0a00d028c293d45a62d09c957f60c97ff4aa8fc2bf7d56e6581ea69',
    'panel/static/panel/app.css': '3037e8d89fddd65343e496a5c65868c40f1cc77bb37e34381a7ef61b61d32426',
    'panel/static/panel/app.js': '834874485a3741262d8f1e4b0f1d34ce5e3a5041128ff136c81909f626eae0c2',
    'panel/templates/panel/base.html': 'edf9eefd5ba7ad0b73c01098509000adfc48a97d0d4853c41cfa8ef30564d6e2',
    'panel/templates/panel/client_menu.html': '24eb205231c29fe89b1402c807eadd2de1d6a1fa4205ac90427e5e9f35af93d2',
    'panel/templates/panel/clients.html': 'd111a33f2c51dc91142e3cd0e40645229c78f691fe26c9bf32f7dfca98470611',
    'panel/templates/panel/proxy_entry.html': '05647605553bf9b35a4e4f6bc2593a1ccc7e4e72c4d583b0b39944ea50d52eb0',
    'panel/templates/panel/removal.html': None,
    'panel/templates/panel/rule_consent.html': '525c81b02f9fd248bcf7dfcf6af96f595df5271f358a0e9a6a43192ee269335d',
    'panel/templates/panel/wireguard.html': 'bfbeea691d1ee6302e0af4c34332ae81c0b5ba733ee26aae60b490e8d8ba74f1',
    'panel/urls.py': '5183aaf9621cab60ee0d95e851542cf52c1d7cd9b8971a18a2f871326c89c535',
    'panel/wg_acl.py': '30b375e37886f45cdb8d9e94742de43bf0954af8872b0c50d11aa429a9cbfccc',
    'panel/wg_firewall.py': 'a9a57c8752aac49ba842fcda6d5e8784afcb052a636cbacc4dbda7877a4dc01e',
    'panel/wg_health.py': '19e4cd7b3a11f62ea4061eb88c6e15af60e0353821acc8bf0db38e42e4bb1dad',
    'panel/wg_proxy.py': '4a1f5c451f8d1fa01dbdc640109aa7dea7d8d4f1fa49fd6838c67626c0c57460',
    'panel/wg_setup.py': 'd7fe6ebdfd191705fab3b7d163d78f543e5e1981158134e3fb64bdc5fb7c125c',
    'panel/wg_views.py': '94719e1db389871ac4338aaa41cfdb3eb3ee9dcea4354dd95bc99daf8615bf9f',
    'panel/wireguard.py': 'b4f66dcf1dd814994936dd78ea49226b68d8edd0780228ac99c53d5eaabc91c6',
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
    healthy(host, b"wireguard-client-ui-3")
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
            manage("migrate", "panel", "0018", "--noinput")
            manage("migrate", "--check")
            manage("shell", "-c",
                   "from django.template.loader import get_template; "
                   "[get_template('panel/' + n + '.html') for n in ('router','removal','proxy_entry','wg_setup','rule_consent','app_form','app_launcher','wg_status','clients','create_dialog','wireguard','interfaces','overview','base','settings','client_menu','app_options','maintenance','navigation','check')]; "
                   "from panel.wg_proxy import proxy_enabled; assert proxy_enabled()")
            check(staged.is_file() and not staged.is_symlink() and staged.stat().st_uid == uid, "Bad staged database")
            with closing(sqlite3.connect(f"file:{staged}?mode=ro", uri=True)) as db:
                check(audit(db) == counts, "Unexpected changes in existing records")
                check(db.execute("SELECT max(name) FROM django_migrations WHERE app='panel'").fetchone()
                      == ("0018_client_removal_and_wg_rci",), "Missing migration 0018")
            check(not any(Path(str(DB) + ext).exists() for ext in ("-wal", "-shm", "-journal")), "Database busy")
            os.link(DB, prior)
            os.replace(staged, DB)
            swapped = True
            released = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())
            verify()
            run("systemctl", "start", PANEL, PROXY)
            healthy(host, b"wireguard-client-ui-4")
            proxy_check()
            verify()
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
            healthy(host, b"wireguard-client-ui-3")
            proxy_check()
            verify()
            print("Previous version running", flush=True)
            raise
    print("549af42 release verified. Backup, schema 0018, record counts, HTTPS login, HTTPS proxy, WireGuard peers, keys, ports and timers OK.", flush=True)
    times = [line for dev in ["wg-panel"] + [f"kwg-lan-{i}" for i in range(1, slots)]
             for line in run("wg", "show", dev, "latest-handshakes").splitlines()]
    fresh = sum(0 <= time.time() - int(line.split()[-1]) < 180 for line in times)
    print("WireGuard peers:", len(times), "fresh handshakes:", fresh, flush=True)


    # Keep device availability independent of rollback. Once normal ACL work
    # resumes, its durable ownership records must never be unwound.
    if app == Path("/srv/keenetic-router-manager"):
        try:
            run("systemctl", "start", "keen-wg-check.service")
            query = """
                SELECT a.status, a.check_message, p.firewall_message,
                       EXISTS(SELECT 1 FROM panel_managedpermit m WHERE m.peer_id=a.peer_id
                              AND m.destination=a.lan_ip AND m.port=a.port AND m.attached=1),
                       a.checked_at > ?, p.firewall_checked_at > ?
                FROM panel_localapp a JOIN panel_wireguardpeer p ON p.id=a.peer_id
                WHERE p.firewall_enabled=1 AND a.login_mode IN ('awg', 'awg_entware')
                    AND a.lan_ip <> '' AND a.port=2222
            """
            with closing(sqlite3.connect(f"file:{DB}?mode=ro", uri=True)) as db:
                rows = db.execute(query, (released, released)).fetchall()
            print("Application health: managed targets", len(rows), flush=True)
            for status, msg, rules, attached, fresh, synced in rows:
                result = "unreachable"
                if status == "online":
                    result = "HTTP success or redirect" if not msg else "HTTP authentication required"
                elif msg.startswith("Нет ответа"):
                    result = "timeout"
                elif msg.startswith("Соединение отклонено"):
                    result = "refused"
                condition = "unconfirmed"
                for match, label in [("Привязано правил", "verified"), ("ручное правило", "manual"),
                                     ("конфликт правил", "conflict"), ("не подтверждён", "unconfirmed"),
                                     ("привязка изменены", "rule changed"), ("формат правил", "format"),
                                     ("проверить правила", "invalid response"), ("не завершена", "RCI unavailable")]:
                    if match in rules:
                        condition = label
                print("Managed service:", result if fresh else "stale", "ACL:", condition if synced else "stale",
                      "attached:", bool(attached), flush=True)
        except Exception:
            print("Application health unavailable", flush=True)


if __name__ == "__main__":
    os.umask(0o077)
    main()
