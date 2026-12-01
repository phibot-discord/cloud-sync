-- The relay is now ../cloud-sync-proxy: one WireGuard endpoint on one UDP port, which lets in
-- any number of devices, each by a key pair of its own. So a tunnel is no longer one of a fixed
-- pool of ports with keys to rotate: it is a key pair made when a device asks, valid until
-- expires_at, and never reused.
DROP TABLE relay_slots;

ALTER TABLE relay ADD COLUMN port INTEGER;
ALTER TABLE relay ADD COLUMN server_public_key TEXT;

CREATE TABLE relay_tunnels (
  public_key  TEXT PRIMARY KEY,
  private_key TEXT NOT NULL,
  discord_id  TEXT NOT NULL,
  device      TEXT NOT NULL,
  created_at  TEXT NOT NULL,
  expires_at  TEXT NOT NULL
);
CREATE INDEX relay_tunnels_owner ON relay_tunnels (discord_id, expires_at);
CREATE INDEX relay_tunnels_expiry ON relay_tunnels (expires_at);
