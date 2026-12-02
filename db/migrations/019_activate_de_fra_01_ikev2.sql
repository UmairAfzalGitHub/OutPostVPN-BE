-- Activate the Frankfurt node (de-fra-01) on native IKEv2/IPsec.
--
-- The droplet (164.90.168.100, resized to 1 GB) now runs strongSwan + FreeRADIUS +
-- the IKEv2 node agent + Shield, built from docs/RUNBOOK-add-server.md. WireGuard
-- was removed from it. Until now the row was parked as 'mock' by 014.
--
--   endpoint      = the node HOSTNAME only (IKE uses UDP 500/4500, so no port). It
--                   must match the Let's Encrypt cert the phones validate.
--   ike_remote_id = the cert identity (SAN); same as endpoint.
--   ca_cert       = NULL; clients use the system trust store.
--   tunnel_subnet = the strongSwan virtual-IP pool (swanctl pools.vip_pool).
--   agent_url     = the node agent over TLS. It uses the self-signed agent cert
--                   committed as certs/de-fra-01-agent.crt (SAN = this IP), which
--                   services/provisioner/nodeHttp.js already trusts.
--
-- Non-secret operational values only; the agent secret lives in env vars.

UPDATE servers
SET provisioner   = 'ikev2',
    endpoint      = 'fra.outposttechnologies.co',
    ike_remote_id = 'fra.outposttechnologies.co',
    ca_cert       = NULL,
    tunnel_subnet = '10.21.0.0/16',
    agent_url     = 'https://164.90.168.100:8443',
    enabled       = true,
    updated_at    = now()
WHERE id = 'de-fra-01';
