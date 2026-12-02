-- Free tier: London (gb-lon-01) is the only free server. Every other server is
-- Premium. Supersedes the choice in 008_premium_tiering.sql (New York was free).
-- Flip a different id here, or list several, to change which servers are free.

UPDATE servers SET is_premium = (id <> 'gb-lon-01'), updated_at = now();
