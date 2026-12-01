-- What the game asked and what it was told, newest few hundred: enough to see afterwards why a
-- sync did what it did. Paths and query strings only: no bodies, no tokens, no file keys.
CREATE TABLE trace (
  id     INTEGER PRIMARY KEY AUTOINCREMENT,
  ts     TEXT NOT NULL,
  method TEXT NOT NULL,
  host   TEXT NOT NULL,
  path   TEXT NOT NULL,
  query  TEXT NOT NULL,
  status INTEGER NOT NULL,
  note   TEXT NOT NULL,
  ua     TEXT NOT NULL
);
