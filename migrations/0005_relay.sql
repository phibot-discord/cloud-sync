-- The hosted relay: a pool of WireGuard tunnels, each with its own UDP port and keys, handed
-- out one per device. mitmproxy serves one client per tunnel, hence a tunnel per device.

-- Where the relay is and the certificate authority its devices have to trust.
CREATE TABLE relay (
  id         INTEGER PRIMARY KEY CHECK (id = 1),
  host       TEXT NOT NULL,
  ca_cert    TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

-- discord_id is NULL until the tunnel is given to someone's device.
CREATE TABLE relay_slots (
  port              INTEGER PRIMARY KEY,
  client_key        TEXT NOT NULL,
  server_public_key TEXT NOT NULL,
  discord_id        TEXT,
  device            TEXT,
  assigned_at       TEXT
);
CREATE INDEX relay_slots_owner ON relay_slots (discord_id);
