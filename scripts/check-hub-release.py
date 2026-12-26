"""Read-only comparison before an ordinary update on a WireGuard installation."""
from pathlib import Path
import sqlite3
import sys


def verify(source, app, database):
    files = ["manage.py", "settings.py", "wsgi.py", "requirements.txt",
             "deploy/wireguard/hub.py", "deploy/keenetic-traffic.service"]
    for path in (source / "panel").rglob("*"):
        if path.is_file() and path.suffix in {".py", ".html", ".js", ".css"} and not path.name.startswith("test"):
            files.append(str(path.relative_to(source)))
    pairs = [(name, name) for name in files]
    pairs.extend((name, name.replace("panel/static/", "staticfiles/", 1))
                 for name in files if name.startswith("panel/static/"))
    differences = [dest for src, dest in pairs if not (app / dest).is_file()
                   or (source / src).read_bytes() != (app / dest).read_bytes()]
    with sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True) as db:
        applied = {row[0] for row in db.execute("SELECT name FROM django_migrations WHERE app='panel'")}
    missing = {p.stem for p in (source / "panel/migrations").glob("[0-9]*.py")} - applied
    if differences or missing:
        print("Отличаются файлы или миграции:", ", ".join(sorted(differences + list(missing))))
        sys.exit("Для обновления хаба нужен отдельный перенос с сохранением прав и настроек WireGuard.")


if __name__ == "__main__":
    verify(*map(Path, sys.argv[1:]))
