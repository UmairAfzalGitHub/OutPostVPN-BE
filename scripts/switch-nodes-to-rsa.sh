#!/usr/bin/env bash
#
# Switch the IKEv2 nodes' Let's Encrypt certificates from ECDSA to RSA.
#
# Android's built-in IKEv2 client can't read an ECDSA signature, so Android
# connects fail until a node serves an RSA certificate (iOS and macOS accept
# both). See docs/RUNBOOK-rsa-certificates.md for the manual steps this
# automates.
#
# Run it on the Mac, from anywhere:
#   bash scripts/switch-nodes-to-rsa.sh            # every node
#   bash scripts/switch-nodes-to-rsa.sh fra ams    # only these (hostname prefixes)
#
# Safe to re-run: a node that is already RSA gets no new certificate (Let's
# Encrypt allows only 5 per hostname per week); it is only reloaded and checked.
# Stops at the first node that fails, so you can look before going on.

set -u

SSH_KEY="${SSH_KEY:-$HOME/.ssh/digitalocean_vpn_master}"

# hostname  ip   (keep in step with docs/RUNBOOK-add-server.md's registry)
NODES=(
  "lon.outposttechnologies.co 144.126.234.98"
  "fra.outposttechnologies.co 164.90.168.100"
  "ams.outposttechnologies.co 159.223.5.203"
  "nyc.outposttechnologies.co 192.34.58.185"
  "sin.outposttechnologies.co 168.144.38.9"
  "syd.outposttechnologies.co 134.199.148.91"
)

[ -f "$SSH_KEY" ] || { echo "SSH key not found: $SSH_KEY (set SSH_KEY=... to use another)"; exit 1; }

# Runs on the node, with HOST set. Prints one line per check; exits non-zero on
# the first problem.
read -r -d '' REMOTE <<'REMOTE_SCRIPT'
set -u
ok()   { echo "  ok    $*"; }
fail() { echo "  FAIL  $*"; exit 1; }

L=/etc/letsencrypt/live/$HOST
[ -d "$L" ] || fail "no certificate for $HOST on this droplet (found: $(ls /etc/letsencrypt/live | tr '\n' ' '))"
ok "this droplet holds the certificate for $HOST"

ALG=$(openssl x509 -in "$L/cert.pem" -noout -text | grep -m1 'Public Key Algorithm' | sed 's/.*: //')
if [ "$ALG" = "rsaEncryption" ]; then
  ok "already RSA: no new certificate, just reloading and checking"
else
  echo "  ..    current key is $ALG: switching to RSA"

  if ss -ltn | grep -q ':80 '; then fail "something is listening on port 80; certbot needs it free"; fi
  if ufw status | grep -q 'Status: active'; then
    ufw status | grep -qE '^80/tcp +ALLOW' || fail "port 80 is closed in ufw (fix: ufw allow 80/tcp)"
  fi
  ok "port 80 is open and free"

  B=/root/cert-backup-$(date +%F-%H%M%S)
  mkdir -p "$B" && cp -a /etc/letsencrypt "$B/" && cp -a /etc/swanctl/x509 /etc/swanctl/x509ca /etc/swanctl/private "$B/" \
    || fail "backup failed"
  ok "backup in $B"

  certbot certonly --standalone --non-interactive --key-type rsa --rsa-key-size 2048 \
    --cert-name "$HOST" -d "$HOST" --force-renewal < /dev/null > /tmp/certbot-rsa.log 2>&1 \
    || { tail -20 /tmp/certbot-rsa.log; fail "certbot failed (log above; old certificate untouched, backup in $B)"; }
  ok "new RSA certificate issued"
fi

sh /etc/letsencrypt/renewal-hooks/deploy/strongswan.sh < /dev/null || fail "the strongSwan deploy hook failed"
ok "installed into strongSwan and reloaded"

S=/etc/swanctl/x509/server.pem
openssl x509 -in "$S" -noout -text | grep -q 'Public Key Algorithm: rsaEncryption' || fail "strongSwan's certificate is not RSA"
ok "strongSwan's certificate is RSA"

[ "$(openssl x509 -in "$S" -noout -pubkey | sha256sum)" = "$(openssl pkey -in /etc/swanctl/private/server.key -pubout | sha256sum)" ] \
  || fail "the private key does not match the certificate"
ok "private key matches the certificate"

openssl verify -no-CApath -CAfile /usr/share/ca-certificates/mozilla/ISRG_Root_X1.crt \
  -untrusted "$L/chain.pem" -verify_hostname "$HOST" "$S" 2>&1 | grep -q ': OK$' \
  || fail "the chain does not verify up to ISRG Root X1"
ok "chain verifies for $HOST up to ISRG Root X1"

# The leaf's block runs from its subject line to the next blank line.
swanctl --list-certs --type x509 | awk -v h="CN=$HOST" 'index($0, h) && /subject/ {on=1} on && /^ *$/ {on=0} on' \
  | grep -qE 'pubkey: +RSA.*has private key' \
  || { swanctl --list-certs --type x509 | head -20; fail "strongSwan has not loaded the RSA certificate with its key"; }
ok "strongSwan has it loaded, with its private key"

grep -q '^key_type = rsa' "/etc/letsencrypt/renewal/$HOST.conf" || fail "renewals are not set to RSA"
ok "renewals stay RSA"

echo "  ..    test renewal against Let's Encrypt's staging servers (can take a few minutes)"
certbot renew --dry-run --cert-name "$HOST" < /dev/null > /tmp/certbot-dry.log 2>&1
grep -q 'Congratulations' /tmp/certbot-dry.log || { tail -20 /tmp/certbot-dry.log; fail "the test renewal failed (log above)"; }
ok "test renewal passes"
exit 0
REMOTE_SCRIPT

# Which nodes: all, or those whose hostname starts with an argument.
SELECTED=()
for n in "${NODES[@]}"; do
  host=${n%% *}
  if [ $# -eq 0 ]; then SELECTED+=("$n"); continue; fi
  for want in "$@"; do [[ $host == "$want"* ]] && SELECTED+=("$n"); done
done
[ ${#SELECTED[@]} -gt 0 ] || { echo "No node matches: $*"; exit 1; }

DONE=()
for n in "${SELECTED[@]}"; do
  host=${n%% *}; ip=${n##* }
  echo
  echo "=== $host ($ip)"
  # The node-side script goes as the command itself (not on stdin, with -n), so
  # nothing on the node can read or hold the session's input open, and the
  # connection ends as soon as the script does.
  if ssh -n -i "$SSH_KEY" -o BatchMode=yes -o ConnectTimeout=15 -o StrictHostKeyChecking=accept-new \
       -o ServerAliveInterval=20 -o ServerAliveCountMax=6 \
       "root@$ip" "HOST='$host' bash -c $(printf '%q' "$REMOTE")"; then
    DONE+=("$host")
  else
    echo
    echo "Stopped at $host. Nothing after it was touched."
    [ ${#DONE[@]} -gt 0 ] && echo "Already done: ${DONE[*]}"
    exit 1
  fi
done

echo
echo "All done: ${DONE[*]}"
echo "Now connect an Android phone to each of them. To watch one while you do:"
echo "  ssh -i $SSH_KEY root@<ip> \"journalctl -u strongswan -f | grep -E 'authentication of|established|failed'\""
