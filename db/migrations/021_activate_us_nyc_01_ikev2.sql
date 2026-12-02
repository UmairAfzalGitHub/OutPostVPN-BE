-- Activate the New York node (us-nyc-01) on native IKEv2/IPsec.
--
-- The droplet (192.34.58.185, resized to 1 GB) now runs strongSwan + FreeRADIUS +
-- the IKEv2 node agent + Shield, built from docs/RUNBOOK-add-server.md. WireGuard
-- was removed from it. Until now the row was parked as 'mock' by 014.
-- Same shape as 019 and 020; the agent cert is certs/us-nyc-01-agent.crt.

UPDATE servers
SET provisioner   = 'ikev2',
    endpoint      = 'nyc.outposttechnologies.co',
    ike_remote_id = 'nyc.outposttechnologies.co',
    ca_cert       = NULL,
    tunnel_subnet = '10.23.0.0/16',
    agent_url     = 'https://192.34.58.185:8443',
    enabled       = true,
    updated_at    = now()
WHERE id = 'us-nyc-01';
