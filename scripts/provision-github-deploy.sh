#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

if (( EUID != 0 )); then
    echo "Запустите скрипт от root: sudo bash provision-github-deploy.sh 'ssh-ed25519 ...'" >&2
    exit 1
fi
if [[ $# -ne 1 ]]; then
    echo "Передайте публичный SSH-ключ одним аргументом." >&2
    exit 2
fi

read -r KEY_TYPE KEY_BLOB _ <<< "$1"
if [[ "$KEY_TYPE" != "ssh-ed25519" || -z "${KEY_BLOB:-}" ]]; then
    echo "Нужен корректный публичный ключ ssh-ed25519." >&2
    exit 2
fi
if ! command -v ssh-keygen >/dev/null 2>&1 || ! command -v visudo >/dev/null 2>&1; then
    echo "Не найдены ssh-keygen или visudo." >&2
    exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
SOURCE_BASE="https://raw.githubusercontent.com/Sam4015/KeenWEBPANEL/main"
for path in deploy/keenwebpanel-ssh-command deploy/keenwebpanel-deploy; do
    curl --fail --location --silent --show-error \
        "$SOURCE_BASE/$path" -o "$TMP_DIR/$(basename "$path")"
done
printf '%s %s keenwebpanel-github-actions\n' "$KEY_TYPE" "$KEY_BLOB" > "$TMP_DIR/deploy.pub"
ssh-keygen -lf "$TMP_DIR/deploy.pub" >/dev/null

DEPLOY_USER="keenetic-deploy"
DEPLOY_HOME="/home/$DEPLOY_USER"
if ! id "$DEPLOY_USER" >/dev/null 2>&1; then
    useradd --create-home --user-group --shell /bin/bash "$DEPLOY_USER"
fi
passwd -l "$DEPLOY_USER" >/dev/null 2>&1 || true

install -o root -g root -m 0755 "$TMP_DIR/keenwebpanel-ssh-command" /usr/local/bin/keenwebpanel-ssh-command
install -o root -g root -m 0755 "$TMP_DIR/keenwebpanel-deploy" /usr/local/sbin/keenwebpanel-deploy

printf '%s\n' "$DEPLOY_USER ALL=(root) NOPASSWD: /usr/local/sbin/keenwebpanel-deploy *" > /etc/sudoers.d/keenwebpanel-deploy
chmod 0440 /etc/sudoers.d/keenwebpanel-deploy
visudo -cf /etc/sudoers.d/keenwebpanel-deploy >/dev/null

install -d -o "$DEPLOY_USER" -g "$DEPLOY_USER" -m 0700 "$DEPLOY_HOME/.ssh"
AUTH_KEYS="$DEPLOY_HOME/.ssh/authorized_keys"
touch "$AUTH_KEYS"
chown "$DEPLOY_USER:$DEPLOY_USER" "$AUTH_KEYS"
chmod 0600 "$AUTH_KEYS"
if ! grep -Fq "$KEY_BLOB" "$AUTH_KEYS"; then
    printf 'restrict,command="/usr/local/bin/keenwebpanel-ssh-command" %s %s %s\n' \
        "$KEY_TYPE" "$KEY_BLOB" "keenwebpanel-github-actions" >> "$AUTH_KEYS"
fi

echo "Пользователь $DEPLOY_USER настроен: ключ ограничен принудительной командой деплоя."
echo "Создайте GitHub Actions secret DEPLOY_SSH_PRIVATE_KEY из приватной части соответствующей пары ключей."
