-- Activate the Singapore node (sg-sin-01) on native IKEv2/IPsec.
--
-- The droplet (168.144.38.9, resized to 1 GB) now runs strongSwan + FreeRADIUS +
-- the IKEv2 node agent + Shield, built from docs/RUNBOOK-add-server.md. WireGuard
-- was removed from it. Until now the row was parked as 'mock' by 014.
-- Same shape as 019 (Frankfurt); the agent cert is certs/sg-sin-01-agent.crt.

UPDATE servers
SET provisioner   = 'ikev2',
    endpoint      = 'sin.outposttechnologies.co',
    ike_remote_id = 'sin.outposttechnologies.co',
    ca_cert       = NULL,
    tunnel_subnet = '10.22.0.0/16',
    agent_url     = 'https://168.144.38.9:8443',
    enabled       = true,
    updated_at    = now()
WHERE id = 'sg-sin-01';
