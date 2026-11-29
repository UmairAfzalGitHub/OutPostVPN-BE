# Shield resolver

Filtering DNS that runs on a VPN node. Tunnels with Shield switched on are given
its address as their DNS server; all others keep the public resolvers.

## How it fits together

1. The app asks for Shield: `POST /v1/sessions { serverID, shield: true }`.
2. The control plane allows it for Premium devices and passes it to the node agent.
3. The agent adds a RADIUS reply attribute (`MS-Primary-DNS-Server`) for that
   credential, if the resolver is healthy. FreeRADIUS gives every other tunnel the
   public resolvers.
4. The resolver answers blocked names with `0.0.0.0` / `::` and forwards the rest.
5. It counts blocked requests per tunnel address. The agent collects the counts and
   credits them to credentials; the control plane stores daily totals per device.

Setting up a node: [`../docs/RUNBOOK-add-server.md`](../docs/RUNBOOK-add-server.md), section "Shield".

## Privacy

No names are logged or stored, here or anywhere else. Counts only.

## Configuration (`/etc/ikev2-node/shield.env`)

| Variable | Default | Meaning |
|---|---|---|
| `SHIELD_BIND` | `127.0.0.1` | address to serve DNS on (`198.18.53.53` on nodes) |
| `SHIELD_PORT` | `53` | |
| `SHIELD_ALLOW_FROM` | `127.0.0.0/8` | client ranges that get answers: the tunnel pool |
| `SHIELD_LIST_DIR` | `/var/lib/shield-dns` | where the lists are |
| `SHIELD_UPSTREAMS` | `1.1.1.1,1.0.0.1` | resolvers for names that aren't blocked |
| `SHIELD_CONTROL_PORT` | `8081` | loopback only: `GET /health`, `POST /drain` |

## Blocklists

Refreshed daily by `shield-dns-update.timer`. A failed or suspiciously small
download keeps the previous list. To stop a name being blocked, add it to
`/var/lib/shield-dns/allow.txt` (one per line; subdomains included); it is picked
up within a minute.

| Category | List | Credit and licence |
|---|---|---|
| Ads | [EasyList](https://easylist.to/) | The EasyList authors, CC BY-SA 3.0 or GPL-3.0 |
| Trackers | [EasyPrivacy](https://easylist.to/) | The EasyList authors, CC BY-SA 3.0 or GPL-3.0 |
| Malware | [HaGeZi Threat Intelligence Feeds, mini](https://github.com/hagezi/dns-blocklists) | HaGeZi, GPL-3.0 |

Only rules that block a whole domain can be enforced by DNS; the rest of
EasyList and EasyPrivacy is skipped. The apps must credit these sources.

Not used, on purpose: the combined StevenBlack hosts file (some of its sources
are non-commercial) and URLhaus (commercial use may need a paid subscription).

## What it can't do

- Ads served from the same domain as the content (many video ads) still appear.
- Apps that use their own encrypted DNS bypass it.
- If the resolver stops, tunnels already using it lose name lookups until systemd
  restarts it. New connections fall back to ordinary DNS while it is down.
