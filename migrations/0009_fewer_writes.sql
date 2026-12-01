-- D1 bills every row written, and one more for each index the write touches. These changes take
-- written rows out of an ordinary sync.

-- files: found by id everywhere now (the id is in the upload token and in the download URL), so
-- the unique indexes on key and upload_token have no reader left. SQLite cannot drop a UNIQUE
-- constraint in place, so the table is rebuilt.
CREATE TABLE files_new (
  id           TEXT PRIMARY KEY,
  user_id      TEXT NOT NULL,
  key          TEXT NOT NULL,
  name         TEXT NOT NULL,
  mime_type    TEXT NOT NULL,
  meta         TEXT NOT NULL DEFAULT '{}',
  upload_token TEXT NOT NULL,
  uploaded     INTEGER NOT NULL DEFAULT 0,
  size         INTEGER,
  created_at   TEXT NOT NULL,
  updated_at   TEXT NOT NULL,
  content      BLOB
);
INSERT INTO files_new (id, user_id, key, name, mime_type, meta, upload_token, uploaded, size, created_at, updated_at, content)
  SELECT id, user_id, key, name, mime_type, meta, upload_token, uploaded, size, created_at, updated_at, content FROM files;
DROP TABLE files;
ALTER TABLE files_new RENAME TO files;
CREATE INDEX files_user ON files (user_id, created_at);

-- game_saves: updated_at leaves the index, so that updating a save (every sync) writes one row
-- instead of two. A player has a handful of saves at most; sorting them needs no index.
DROP INDEX game_saves_user;
CREATE INDEX game_saves_user ON game_saves (user_id);

-- trace: AUTOINCREMENT keeps a counter in another table, one more written row per insert.
DROP TABLE trace;
CREATE TABLE trace (
  id     INTEGER PRIMARY KEY,
  ts     TEXT NOT NULL,
  method TEXT NOT NULL,
  host   TEXT NOT NULL,
  path   TEXT NOT NULL,
  query  TEXT NOT NULL,
  status INTEGER NOT NULL,
  note   TEXT NOT NULL,
  ua     TEXT NOT NULL
);
