-- A tunnel is lent to a device for a few hours, not kept. When the loan ends the relay gives the
-- tunnel new keys, so the profile that was handed out stops working, and reports them; only then
-- is the tunnel lent again. expires_at is NULL while a tunnel is free.
ALTER TABLE relay_slots ADD COLUMN expires_at TEXT;
UPDATE relay_slots SET expires_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '+3 hours') WHERE discord_id IS NOT NULL;

-- SHA-256 of the key the relay reports those new keys with. Its own key, so that the server it
-- runs on holds nothing that can bind accounts or list anyone's tunnels.
ALTER TABLE relay ADD COLUMN key_hash TEXT;
