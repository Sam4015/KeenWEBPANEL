#!/bin/bash
# Run only after provisioning a dedicated test host and unprivileged Django user.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
[[ $EUID == 0 && $# == 2 ]] || { echo 'Usage (root): install-wg-test.sh 10.77.0.0/24 51871'; exit 2; }
[[ $1 =~ ^[0-9.]+/[0-9]+$ && $2 =~ ^[1-9][0-9]{3,4}$ ]] || exit 2
getent group keenetic-webpanel >/dev/null
command -v systemd-creds >/dev/null
apt-get install -y --no-install-recommends wireguard-tools nftables iproute2
install -d -m 0700 /etc/keen-wg /usr/local/lib/keen-wg
if [[ ! -e /etc/keen-wg/hub.cred ]]; then
    wg genkey | systemd-creds encrypt --with-key=host --name=hub.key - /etc/keen-wg/hub.cred.tmp
    mv /etc/keen-wg/hub.cred{.tmp,}
fi
printf 'WG_NETWORK=%s\nWG_PORT=%s\n' "$1" "$2" >/etc/keen-wg/hub.env.tmp
if [[ -f /etc/keen-wg/hub.env ]] && ! cmp -s /etc/keen-wg/hub.env{,.tmp}; then
    echo 'Existing network or port differs. Stop and migrate explicitly.'
    exit 1
fi
mv /etc/keen-wg/hub.env{.tmp,}
install -m 0600 deploy/wireguard/hub.py /usr/local/lib/keen-wg/
install -m 0644 deploy/wireguard/keen-wg*.service deploy/wireguard/keen-wg-sync.socket /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now keen-wg.service keen-wg-sync.socket
