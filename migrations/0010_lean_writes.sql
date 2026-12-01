CREATE TABLE tap_tokens_new (
  kid          TEXT PRIMARY KEY,
  access_token TEXT NOT NULL,
  mac_key      TEXT NOT NULL,
  user_id      TEXT NOT NULL,
  created_at   TEXT NOT NULL
);
INSERT INTO tap_tokens_new (kid, access_token, mac_key, user_id, created_at)
  SELECT kid, access_token, mac_key, user_id, created_at FROM tap_tokens;
DROP TABLE tap_tokens;
ALTER TABLE tap_tokens_new RENAME TO tap_tokens;
CREATE INDEX tap_tokens_user ON tap_tokens (user_id, created_at);

CREATE TABLE unknown_requests_new (
  id     INTEGER PRIMARY KEY,
  ts     TEXT NOT NULL,
  method TEXT NOT NULL,
  path   TEXT NOT NULL,
  query  TEXT NOT NULL,
  ua     TEXT,
  host   TEXT
);
INSERT INTO unknown_requests_new (id, ts, method, path, query, ua, host)
  SELECT id, ts, method, path, query, ua, host FROM unknown_requests;
DROP TABLE unknown_requests;
ALTER TABLE unknown_requests_new RENAME TO unknown_requests;
