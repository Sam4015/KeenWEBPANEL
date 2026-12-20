"""One-time increase of isolated WireGuard capacity to 32."""
import json, socket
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
PREVIOUS = {'panel/templates/panel/settings.html': '50c816fcc5df14f419a176454b998af4f24e7258b4e37811860d7c1cc53b540f', 'panel/urls.py': '609a18a4d218cd51dcf1d081b7082db4622e922d7732255a718b64dc539b9db7', 'panel/wireguard.py': 'b23fc266a5017032a1e4551b695f21f5ce2734463e0a0d69718c6967c6a8e24c'}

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

    def audit(db):
        check(db.execute("PRAGMA quick_check").fetchall() == [("ok",)], "SQLite integrity")
        check(not db.execute("PRAGMA foreign_key_check").fetchone(), "SQLite references")
        return [db.execute("SELECT COUNT(*) FROM panel_" + table).fetchone() for table in
                ("router", "connection", "wireguardpeer", "wireguardlease", "localapp", "user", "panellink", "managedpermit", "wandeny", "proxygrant")]

    def manage(*args):
        # Drop privileges before loading application code. Reuse the live service settings.
        variables = {k.decode(): v.decode() for k, v in live.items() if k.startswith((b"KEENETIC_", b"WG_"))}
        variables.update(PATH="/usr/sbin:/usr/bin:/sbin:/bin", KEENETIC_DATABASE=str(DB), WG_LAN_SLOTS="32")
        subprocess.run(["runuser", "-u", USER, "--", app / ".venv/bin/python", "-B", app / "manage.py", *args],
                       env=variables, cwd=app, check=True)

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

    lab = app == Path("/srv/keen-hub-ci")
    check(slots == (2 if lab else 8), "Unexpected initial slot count")
    net, port, lan = "10.77.0.0/24", 51871, "192.168.1.1"
    layout = Path("/run/keen-wg/layout")
    check(json.loads(layout.read_text()) == [net, port, slots, lan], "Unexpected hub layout")
    marker = b"firmware-status-20261212-v8-client-ui-13"
    healthy(host, marker)
    proxy_check()
    check(shutil.disk_usage(DB.parent).free > DB.stat().st_size * 4 + 64000000, "Insufficient space")
    for name in ["requirements.txt", "manage.py", "settings.py", "panel/migrations/0024_wan_http_only.py",
                 "panel/models.py", "panel/management/commands/wg_sync.py", "deploy/wireguard/hub.py"]:
        check((app / name).read_bytes() == (SOURCE / name).read_bytes(), "Unexpected " + name)
    check(Path("/usr/local/lib/keen-wg/hub.py").read_bytes() == (SOURCE / "deploy/wireguard/hub.py").read_bytes(),
          "Unexpected installed hub")
    changes = {}
    for name, digest in PREVIOUS.items():
        target = app / name
        check(target.resolve() == target and target.stat().st_uid == 0, "Unexpected file " + name)
        check(hashlib.sha256(target.read_bytes()).hexdigest() == digest, "Unexpected version " + name)
        dest = backup / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(target, dest)
        changes[target] = (dest, (SOURCE / name).read_bytes())
    shutil.copy2(env, backup / "panel.env")
    config = {}
    for file in ("hub.env", "panel.env"):
        target = Path("/etc/keen-wg") / file
        check(target.resolve() == target and target.stat().st_uid == 0, "Unexpected config path")
        body = target.read_text()
        for key, value in dict(WG_NETWORK=net, WG_PORT=port, WG_LAN_SLOTS=slots, WG_LAN_IP=lan).items():
            check([line for line in body.splitlines() if line.startswith(key+"=")] == [f"{key}={value}"],
                  "Unexpected " + key)
        dest = backup / ("wg-" + file)
        shutil.copy2(target, dest)
        config[target] = (dest, body.replace(f"WG_LAN_SLOTS={slots}\n", "WG_LAN_SLOTS=32\n").encode())
    devices = ["wg-panel"] + [f"kwg-lan-{i}" for i in range(1,32)]
    check(not set(devices[slots:]).intersection(link["ifname"] for link in json.loads(run("ip","-j","link"))),
          "Interface conflict")
    for p in range(port + slots, port + 32):
        for family, addr in [(socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")]:
            if family == socket.AF_INET6 and not socket.has_ipv6:
                continue
            with socket.socket(family, socket.SOCK_DGRAM) as probe:
                probe.bind((addr, p))
    ufw = not lab and shutil.which("ufw") and run("ufw","status").startswith("Status: active")
    interval = f"{port+slots}:{port+31}"
    rule = ["allow","proto","udp","from","0.0.0.0/0","to","any","port",interval]
    if ufw:
        check(interval not in run("ufw","status"), "Existing UFW interval requires review")
    timers = [t for t in ["keenetic-check-status.timer", "keenetic-check-panels.timer", *units[2:]] if active(t)]

    def freshness():
        return {row.split()[0] for row in run("wg","show","all","latest-handshakes").splitlines()
                if row.split()[0] in devices[:slots] and 0 <= time.time()-int(row.split()[-1]) < 180}

    def peers(db):
        rows = db.execute("SELECT p.public,l.ip FROM panel_wireguardpeer p LEFT JOIN panel_wireguardlease l "
                          "ON p.router_id=l.router_id WHERE p.enabled").fetchall()
        desired = {l: k for k,l in rows}
        actual = {f"10.77.0.{i+2}":key for i,dev in enumerate(devices[:slots])
                  for key in run("wg","show",dev,"peers").splitlines()}
        check(len(desired)==len(rows) and desired==actual, "Panel and hub do not agree")
        return desired

    def report(db):
        return db.execute("""SELECT count(*) FILTER (WHERE router_id IS NOT NULL),
            count(*) FILTER (WHERE router_id IS NULL AND released_at IS NULL),
            count(*) FILTER (WHERE router_id IS NULL AND julianday(released_at)>julianday('now','-15 minutes'))
            FROM panel_wireguardlease""").fetchone()

    def verify(size):
        check(json.loads(layout.read_text()) == [net, port, size, lan], "Unexpected active layout")
        check(state == snapshot(), "Unexpected peer, key, IP or port change")
        for field, expected in (("public-key",{d:state[1] for d in devices[:size]}),
                                ("listen-port",{d:str(port+i) for i,d in enumerate(devices[:size])})):
            values = dict(row.split() for row in run("wg","show","all",field).splitlines()
                          if row.split()[0] in devices)
            check(values == expected, "Unexpected devices for " + field)
        check(devices[size-1] in run("ip","-4","route","get",f"10.77.0.{size+1}"), "Missing isolated route")
        check(devices[size-1] in run("nft","list","table","inet","keen_wg_panel"), "Missing isolation")

    def start_hub():
        run("systemctl","start",*units[:2])
        run("systemctl","start","keen-wg-refresh.service")

    def resume(size):
        run("systemctl","start",PANEL,PROXY)
        healthy(host, marker)
        proxy_check()
        pid = run("systemctl","show",PANEL,"-p","MainPID","--value")
        check(f"WG_LAN_SLOTS={size}".encode() in (Path("/proc")/pid/"environ").read_bytes().split(b"\0"),
              "Panel capacity mismatch")
        verify(size)
        run("systemctl","start",*timers)
        check(all(active(unit) for unit in units + timers), "Unit check failed")

    applied = []
    restarting = opened = False
    try:
        quiesce()
        state = snapshot()
        recent = freshness()
        verify(slots)
        with closing(sqlite3.connect(f"file:{DB}?mode=ro", uri=True)) as db, closing(sqlite3.connect(backup/"data.sqlite3")) as copy:
            db.backup(copy)
            counts = audit(copy)
            check(copy.execute("SELECT max(name) FROM django_migrations WHERE app='panel'").fetchone()
                  == ("0024_wan_http_only",), "Need migration 0024")
            original = peers(copy)
            attached, legacy, waiting = report(copy)
            print("Initial slots, attached, undated, timed, free:", slots, attached, legacy, waiting,
                  slots-attached-legacy-waiting, flush=True)
            print("Initial peers and fresh:", len(original), len(recent), flush=True)
        print("Verified backup", backup, flush=True)
        for target, (dest, body) in changes.items():
            replace(target,body,dest)
            applied.append((target,dest))
            check(target.read_bytes() == body, "Write failed")
            run("runuser","-u",USER,"--","test","-r",target)
        manage("check")
        manage("shell","-c","from panel.wireguard import capacity; from django.template.loader import get_template; "
               "assert capacity()['total']==32 and 'wg_capacity' in get_template('panel/settings.html').template.source")
        restarting = True
        run("systemctl","stop",units[1],units[0])
        for target, (dest, body) in config.items():
            replace(target,body,dest)
            applied.append((target,dest))
            check(target.read_bytes()==body, "Config write failed")
        start_hub()
        verify(32)
        if ufw:
            reply=run("ufw",*rule)
            opened="Rule added" in reply
            check(opened,"Unable to confirm UFW change")
        expanded = True
        with closing(sqlite3.connect(f"file:{DB}?mode=ro",uri=True)) as db:
            check(peers(db)==original, "Peer mismatch")
            after = audit(db)
            check(counts[:3]+counts[4:-1]==after[:3]+after[4:-1], "Unexpected data changes")
            check(report(db)[:2]==(attached,0), "Reservation mismatch")
            db.execute("ATTACH DATABASE ? AS old",(f"file:{backup/'data.sqlite3'}?mode=ro",))
            for table, fields, condition in [("panel_wireguardlease","router_id,ip","router_id IS NOT NULL"),
                                             ("panel_wireguardpeer","router_id,public,encrypted_key,enabled","1")]:
                check(not db.execute(f"SELECT {fields} FROM old.{table} WHERE {condition} EXCEPT "
                                     f"SELECT {fields} FROM main.{table} LIMIT 1").fetchone(), "Profile changed")
        manage("shell","-c","from panel.wireguard import capacity; print('Final capacity',capacity())")
        resume(32)
    except BaseException:
        if applied:
            quiesce()
        if restarting:
            run("systemctl","stop",units[1],units[0])
        for target,dest in reversed(applied):
            replace(target,dest.read_bytes(),dest)
        if opened:
            subprocess.run(["ufw","--force","delete",*rule],check=False)
        if restarting:
            start_hub()
        run("systemctl","start",PANEL,PROXY,*timers)
        if restarting:
            resume(slots)
        print("Previous version running",flush=True)
        raise
    print("Verified 32 slots, original keys, addresses, ports, isolation, panel, proxy and timers. UFW added:",bool(opened),flush=True)
    if not lab:
        deadline=time.monotonic()+210
        while not recent.issubset(freshness()) and time.monotonic()<deadline:
            time.sleep(5)
    print("Fresh peers after expansion, previously fresh restored:",len(freshness()),len(recent & freshness()),flush=True)


if __name__ == "__main__":
    os.umask(0o077)
    main()
