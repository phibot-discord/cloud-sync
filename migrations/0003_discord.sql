-- Players are identified by their Discord account; password sign-in is gone.

-- The users table is rebuilt. This guard makes the migration fail instead if any account exists.
CREATE TABLE _users_must_be_empty (n INTEGER CHECK (n = 0));
INSERT INTO _users_must_be_empty SELECT COUNT(*) FROM users;
DROP TABLE _users_must_be_empty;

DROP TABLE users;
CREATE TABLE users (
  id            TEXT PRIMARY KEY,
  discord_id    TEXT NOT NULL UNIQUE,
  discord_name  TEXT NOT NULL,
  openid        TEXT NOT NULL UNIQUE,
  unionid       TEXT NOT NULL,
  session_token TEXT NOT NULL UNIQUE,
  short_id      TEXT NOT NULL UNIQUE,
  nickname      TEXT,
  extra         TEXT NOT NULL DEFAULT '{}',
  created_at    TEXT NOT NULL,
  updated_at    TEXT NOT NULL
);

DROP TABLE attempts;

-- A sign-in in progress. The game's login screen holds poll_key and waits; the browser it
-- opened goes through Discord (state = id) and then confirms with confirm_key.
--   pending -> authenticated (Discord said who) -> approved | denied
CREATE TABLE logins (
  id             TEXT PRIMARY KEY,
  poll_key       TEXT NOT NULL,
  confirm_key    TEXT,
  user_code      TEXT NOT NULL,
  sdk_state      TEXT,
  code_challenge TEXT,
  for_game       INTEGER NOT NULL,
  status         TEXT NOT NULL DEFAULT 'pending',
  user_id        TEXT,
  expires_at     INTEGER NOT NULL
);
