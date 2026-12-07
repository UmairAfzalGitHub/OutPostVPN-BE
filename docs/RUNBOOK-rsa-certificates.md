# Runbook: switch a node's certificate to RSA (fixes Android)

**Why.** Every node got its Let's Encrypt certificate from a plain `certbot certonly`,
and certbot's default key type is **ECDSA**. strongSwan signs the IKEv2 handshake with
that key. iOS and macOS read ECDSA signatures; Android's built-in IKEv2 client does not.
On the phone the connection dies about a second in, and `adb logcat` shows:

```
AuthenticationFailedException: Unrecognized ASN.1 objects for Signature algorithm and Hash
IKE Session fatal error in CreateIkeLocalIkeAuth
```

The fix is server side only: reissue each node's certificate with an **RSA** key. Nothing
changes for iOS or macOS (they accept RSA too), the hostname and remote ID stay the same,
and no app update is needed.

**Effect on users.** Tunnels that are already up are not touched (they authenticated
already). Only new connections use the new certificate. It takes about two minutes per
node; do it at a quiet time anyway.

---

## Quickest way: the script

`scripts/switch-nodes-to-rsa.sh` does steps 2 to 7 below on every node over SSH, from the
Mac, and stops at the first node with a problem:

```bash
bash scripts/switch-nodes-to-rsa.sh            # all six
bash scripts/switch-nodes-to-rsa.sh fra ams    # just these
```

A node that is already RSA gets no new certificate, only a reload and the checks, so it is
safe to re-run. Afterwards, test each node from an Android phone (step 8). The manual steps
below are for doing one node by hand or understanding what the script does.

---

## The servers

All six are DigitalOcean droplets. You log in as `root` with the key
`~/.ssh/digitalocean_vpn_master` on the Mac.

| Order | Server id | Hostname (`HOST`) | IP | Log in with |
|---|---|---|---|---|
| 1 | `gb-lon-01` | `lon.outposttechnologies.co` | `144.126.234.98` | `ssh -i ~/.ssh/digitalocean_vpn_master root@144.126.234.98` |
| 2 | `de-fra-01` | `fra.outposttechnologies.co` | `164.90.168.100` | `ssh -i ~/.ssh/digitalocean_vpn_master root@164.90.168.100` |
| 3 | `nl-ams-01` | `ams.outposttechnologies.co` | `159.223.5.203` | `ssh -i ~/.ssh/digitalocean_vpn_master root@159.223.5.203` |
| 4 | `us-nyc-01` | `nyc.outposttechnologies.co` | `192.34.58.185` | `ssh -i ~/.ssh/digitalocean_vpn_master root@192.34.58.185` |
| 5 | `sg-sin-01` | `sin.outposttechnologies.co` | `168.144.38.9` | `ssh -i ~/.ssh/digitalocean_vpn_master root@168.144.38.9` |
| 6 | `au-syd-01` | `syd.outposttechnologies.co` | `134.199.148.91` | `ssh -i ~/.ssh/digitalocean_vpn_master root@134.199.148.91` |

(IPs as resolved on 2026-12-07; if one has changed, `dig +short <hostname>` gives the current one.)

**Do London first, then test it with an Android phone (step 8) before doing the rest.**
London is the free server, so it's the one most testers hit.

**No key on this Mac?** Log in through the browser instead:
<https://cloud.digitalocean.com> → **Droplets** → click the droplet (named after its
city) → **Access** → **Launch Droplet Console**. You land in a root shell; every step
below works the same there.

---

## Steps for one server

Run steps 2 to 7 on the server, once per server. Only `HOST` changes between servers.

### 1. Log in (on the Mac)

Copy the "Log in with" command for the server from the table, e.g. for London:

```bash
ssh -i ~/.ssh/digitalocean_vpn_master root@144.126.234.98
```

The first time, answer `yes` to the fingerprint question. The prompt becomes
`root@<droplet-name>:~#`.

### 2. Say which server this is

```bash
HOST=lon.outposttechnologies.co
```

Use the server's own hostname from the table. Check it matches the certificate on the box:

```bash
ls /etc/letsencrypt/live/
```

It must list exactly that hostname. If it doesn't, stop: you're on the wrong droplet or
`HOST` is wrong.

### 3. Confirm it's ECDSA today

```bash
openssl x509 -in /etc/letsencrypt/live/$HOST/cert.pem -noout -text | grep 'Public Key Algorithm'
```

- `id-ecPublicKey` → ECDSA, this is the problem. Carry on.
- `rsaEncryption` → already RSA. Skip to step 7 to check strongSwan loaded it.

### 4. Check certbot can run

certbot's standalone mode needs TCP port 80 open and free:

```bash
ufw status | grep -E '^80/tcp'          # must show: 80/tcp  ALLOW  Anywhere
ss -ltnp | grep ':80 ' || echo "port 80 is free"
```

If `ufw` doesn't show port 80, run `ufw allow 80/tcp`. If something is listening on 80,
find out what it is before going on (nothing should be, on these nodes).

### 5. Back up the current certificate

So you can go back if anything goes wrong:

```bash
B=/root/cert-backup-$(date +%F)
mkdir -p $B && cp -a /etc/letsencrypt $B/ && cp -a /etc/swanctl/x509 /etc/swanctl/x509ca /etc/swanctl/private $B/
ls $B
```

### 6. Reissue the certificate as RSA

```bash
certbot certonly --standalone --non-interactive \
  --key-type rsa --rsa-key-size 2048 \
  --cert-name $HOST -d $HOST --force-renewal
```

Expect `Successfully received certificate.` certbot saves `key_type = rsa` in
`/etc/letsencrypt/renewal/$HOST.conf`, so the automatic renewals stay RSA.

> Let's Encrypt allows **5 certificates per week for the same hostname**. Run this once
> per server; if it fails, fix the cause before retrying.

If it asks whether to change the key type of the existing certificate, choose **(U)pdate**.
With `--non-interactive` it shouldn't ask.

### 7. Load it into strongSwan, then check

The renewal hook (set up when the node was built) copies the certificate, key and
chain into `/etc/swanctl/` and reloads strongSwan. certbot only runs it by itself on
renewals, so run it now:

```bash
sh /etc/letsencrypt/renewal-hooks/deploy/strongswan.sh
```

Then check all of these:

```bash
# a) The certificate strongSwan serves is RSA         -> rsaEncryption
openssl x509 -in /etc/swanctl/x509/server.pem -noout -text | grep 'Public Key Algorithm'

# b) The private key matches it                        -> two identical lines
openssl x509 -in /etc/swanctl/x509/server.pem -noout -pubkey | sha256sum
openssl pkey -in /etc/swanctl/private/server.key -pubout | sha256sum

# c) The chain checks out for an older phone           -> OK
openssl verify -no-CApath -CAfile /usr/share/ca-certificates/mozilla/ISRG_Root_X1.crt \
  -untrusted /etc/letsencrypt/live/$HOST/chain.pem -verify_hostname $HOST /etc/swanctl/x509/server.pem

# d) strongSwan has the new one loaded                 -> shows "RSA" and the new "not before" date
swanctl --list-certs --type x509 | head -12

# e) Renewals will stay RSA                            -> key_type = rsa
grep key_type /etc/letsencrypt/renewal/$HOST.conf

# f) Renewal still works                               -> "Congratulations, all simulated renewals succeeded"
certbot renew --dry-run --cert-name $HOST 2>&1 | grep -E 'Congratulations|failed'
```

If any of a) to e) is wrong, go to "Undo" below.

### 8. Test from a phone

Leave this running on the server:

```bash
journalctl -u strongswan -f | grep -E 'authentication of|established|failed'
```

Then connect to this server from the **Android** phone, and once from an iPhone or Mac.
For each, you should see lines like:

```
authentication of 'lon.outposttechnologies.co' (myself) with RSA_EMSA_PKCS1_SHA2_256 successful
IKE_SA ikev2-eap[12] established between 144.126.234.98[lon.outposttechnologies.co]...
```

On the phone, the app should show Connected. Press `Ctrl+C` to stop watching.

### 9. Log out

```bash
exit
```

Then do the next server from the table, starting again at step 1.

---

## Undo (go back to the old certificate)

Either restore the backup from step 5:

```bash
B=/root/cert-backup-YYYY-MM-DD          # the folder step 5 made
cp -a $B/letsencrypt/. /etc/letsencrypt/
sh /etc/letsencrypt/renewal-hooks/deploy/strongswan.sh
```

or issue a fresh ECDSA certificate (counts toward the 5 per week):

```bash
certbot certonly --standalone --non-interactive --key-type ecdsa --cert-name $HOST -d $HOST --force-renewal
sh /etc/letsencrypt/renewal-hooks/deploy/strongswan.sh
```

Either way, Android stops connecting again; iOS and macOS keep working.

---

## Done when

| Server | RSA (step 7a) | Android connects (step 8) |
|---|---|---|
| `gb-lon-01` | ☐ | ☐ |
| `de-fra-01` | ☐ | ☐ |
| `nl-ams-01` | ☐ | ☐ |
| `us-nyc-01` | ☐ | ☐ |
| `sg-sin-01` | ☐ | ☐ |
| `au-syd-01` | ☐ | ☐ |

New servers get RSA from the start: `RUNBOOK-add-server.md` §A3 now passes `--key-type rsa`.
