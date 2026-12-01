-- One row per player. `id` doubles as the LeanCloud _User objectId.
CREATE TABLE users (
  id            TEXT PRIMARY KEY,
  username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
  pw_salt       TEXT NOT NULL,
  pw_hash       TEXT NOT NULL,
  pw_iter       INTEGER NOT NULL,
  openid        TEXT NOT NULL UNIQUE,
  unionid       TEXT NOT NULL,
  session_token TEXT NOT NULL UNIQUE,
  short_id      TEXT NOT NULL UNIQUE,
  nickname      TEXT,
  extra         TEXT NOT NULL DEFAULT '{}',
  created_at    TEXT NOT NULL,
  updated_at    TEXT NOT NULL
);

-- One-time OAuth codes handed to the game's login WebView.
CREATE TABLE auth_codes (
  code           TEXT PRIMARY KEY,
  user_id        TEXT NOT NULL,
  code_challenge TEXT,
  expires_at     INTEGER NOT NULL
);

-- MAC tokens issued in place of TapTap's. The game caches these on device.
CREATE TABLE tap_tokens (
  kid          TEXT PRIMARY KEY,
  access_token TEXT NOT NULL UNIQUE,
  mac_key      TEXT NOT NULL,
  user_id      TEXT NOT NULL,
  created_at   TEXT NOT NULL
);
CREATE INDEX tap_tokens_user ON tap_tokens (user_id, created_at);

-- LeanCloud _File rows; the bytes live in R2 under `key`.
CREATE TABLE files (
  id           TEXT PRIMARY KEY,
  user_id      TEXT NOT NULL,
  key          TEXT NOT NULL UNIQUE,
  name         TEXT NOT NULL,
  mime_type    TEXT NOT NULL,
  meta         TEXT NOT NULL DEFAULT '{}',
  upload_token TEXT NOT NULL UNIQUE,
  uploaded     INTEGER NOT NULL DEFAULT 0,
  size         INTEGER,
  created_at   TEXT NOT NULL,
  updated_at   TEXT NOT NULL
);
CREATE INDEX files_user ON files (user_id, created_at);

-- LeanCloud _GameSave rows. `data` is the object as the client wrote it
-- (name, summary, modifiedAt, gameFile pointer, ...), LeanCloud-encoded.
CREATE TABLE game_saves (
  id         TEXT PRIMARY KEY,
  user_id    TEXT NOT NULL,
  data       TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX game_saves_user ON game_saves (user_id, updated_at);

-- Requests the game made that this server does not implement (no bodies).
CREATE TABLE unknown_requests (
  id     INTEGER PRIMARY KEY AUTOINCREMENT,
  ts     TEXT NOT NULL,
  method TEXT NOT NULL,
  path   TEXT NOT NULL,
  query  TEXT NOT NULL,
  ua     TEXT
);
