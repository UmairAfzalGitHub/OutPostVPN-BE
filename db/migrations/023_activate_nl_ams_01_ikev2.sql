-- Activate the Amsterdam node (nl-ams-01) on native IKEv2/IPsec.
--
-- A new 1 GB droplet (159.223.5.203) running strongSwan + FreeRADIUS + the IKEv2 node agent
-- + Shield, built from docs/RUNBOOK-add-server.md. Until now the row was parked as
-- 'mock'. Same shape as 019 to 021; the agent cert is certs/nl-ams-01-agent.crt.

UPDATE servers
SET provisioner   = 'ikev2',
    endpoint      = 'ams.outposttechnologies.co',
    ike_remote_id = 'ams.outposttechnologies.co',
    ca_cert       = NULL,
    tunnel_subnet = '10.25.0.0/16',
    agent_url     = 'https://159.223.5.203:8443',
    enabled       = true,
    updated_at    = now()
WHERE id = 'nl-ams-01';
