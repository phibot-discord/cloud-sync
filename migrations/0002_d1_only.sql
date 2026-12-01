-- Everything now lives in D1: save files (previously R2) and login attempt counters (previously KV).

-- A save file's bytes. NULL until the client has uploaded them.
ALTER TABLE files ADD COLUMN content BLOB;

-- Sign-in / sign-up attempt counters for rate limiting. A row stops counting at expires_at.
CREATE TABLE attempts (
  key        TEXT PRIMARY KEY,
  count      INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
