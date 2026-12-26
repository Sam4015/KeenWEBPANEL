#!/usr/bin/env bash
# Create an ordinary owner in the same database as the systemd service.
set -Eeuo pipefail
unit=keenetic-panel.service
property() { systemctl show "$unit" --property="$1" --value; }
app="$(property WorkingDirectory)"
user="$(property User)"
group="$(property Group)"
files="$(property EnvironmentFiles)"
env_file="${files%% *}"
env_file="${env_file#-}"
if [[ $EUID != 0 || ! -t 0 || "$app" != /* || ! -f "$app/manage.py" || ! -f "$env_file" ||
      -z "$user" || "$(id -u "$user")" == 0 ]]; then
    echo "Запустите через sudo в терминале на VPS с панелью от отдельного пользователя." >&2
    exit 1
fi
python="$app/.venv/bin/python"
[[ -x "$python" ]] || python="$app/venv/bin/python"
[[ -x "$python" ]] || { echo "Не найден Python панели." >&2; exit 1; }
systemd-run --quiet --wait --collect --pty -p "User=$user" -p "Group=${group:-$user}" \
    -p "WorkingDirectory=$app" -p "EnvironmentFile=$env_file" \
    "$python" -B manage.py shell -c '
from getpass import getpass
from django.contrib.auth import get_user_model
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError
from django.db import IntegrityError
try:
    account = get_user_model()(username=input("Логин панели: ").strip(), must_change_password=True)
    password = getpass("Временный пароль: ")
    if not password or password != getpass("Повторите пароль: "):
        raise SystemExit("Пароли пусты или не совпадают.")
    account.full_clean(exclude=["password"])
    validate_password(password, account)
    account.set_password(password)
    account.save(force_insert=True)
except ValidationError as error:
    raise SystemExit(" ".join(error.messages))
except IntegrityError:
    raise SystemExit("Не удалось создать пользователя. Проверьте уникальность логина.")
print("Пользователь создан. При первом входе потребуется смена пароля.")
'
