#!/bin/sh
# Installs or updates Shield on a node that already runs the IKEv2 stack.
# Run as root from a directory holding this folder's files:
#   POOL=10.20.0.0/16 sh install.sh
# It does not touch strongSwan, FreeRADIUS or the agent: see the runbook (Shield).
set -eu
: "${POOL:?set POOL to the tunnel subnet of this node, e.g. 10.20.0.0/16}"
ADDRESS="${SHIELD_ADDRESS:-198.18.53.53}"
HERE="$(cd "$(dirname "$0")" && pwd)"

id shielddns >/dev/null 2>&1 || useradd --system --home /opt/shield-dns --shell /usr/sbin/nologin shielddns
install -d -m 755 /opt/shield-dns
for f in index.js dns.js lists.js update-lists.js; do
  install -m 644 "$HERE/$f" "/opt/shield-dns/$f"
done

install -d -m 755 /etc/ikev2-node
cat > /etc/ikev2-node/shield.env <<ENV
SHIELD_BIND=$ADDRESS
SHIELD_ALLOW_FROM=$POOL,$ADDRESS
SHIELD_LIST_DIR=/var/lib/shield-dns
SHIELD_UPSTREAMS=1.1.1.1,1.0.0.1
SHIELD_CONTROL_PORT=8081
ENV
chmod 644 /etc/ikev2-node/shield.env

for u in shield-dns.service shield-dns-update.service shield-dns-update.timer; do
  install -m 644 "$HERE/$u" "/etc/systemd/system/$u"
done
systemctl daemon-reload
systemctl start shield-dns-update.service     # first download of the lists
systemctl enable --now shield-dns-update.timer
systemctl enable shield-dns.service
systemctl restart shield-dns.service
ufw allow from "$POOL" to "$ADDRESS" port 53 comment 'Shield DNS for tunnels'
