-- Activate the Sydney node (au-syd-01) on native IKEv2/IPsec.
--
-- A new 1 GB droplet (134.199.148.91) running strongSwan + FreeRADIUS + the IKEv2 node agent
-- + Shield, built from docs/RUNBOOK-add-server.md. Until now the row was parked as
-- 'mock'. Same shape as 019 to 021; the agent cert is certs/au-syd-01-agent.crt.

UPDATE servers
SET provisioner   = 'ikev2',
    endpoint      = 'syd.outposttechnologies.co',
    ike_remote_id = 'syd.outposttechnologies.co',
    ca_cert       = NULL,
    tunnel_subnet = '10.24.0.0/16',
    agent_url     = 'https://134.199.148.91:8443',
    enabled       = true,
    updated_at    = now()
WHERE id = 'au-syd-01';
