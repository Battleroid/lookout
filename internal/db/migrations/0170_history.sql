-- Change history: the two tables derived from the inventory, and nothing else
-- copied from it. stack_fingerprints holds each managed stack's last seen
-- fingerprint (JSON of names, image refs and IDs, states, health, restart
-- counts, the OOM flag and the last OOM event time, route keys and volume
-- names; never env, labels or command lines). changes holds the events
-- found by diffing a new build against it, kept for 180 days. Fingerprints
-- are never pruned. Each list filter (stack, kind) and the last-change
-- lookup searches its own index.
CREATE TABLE stack_fingerprints (
  stack      TEXT PRIMARY KEY,
  fp         TEXT NOT NULL,                     -- JSON history.StackFP
  updated_at INTEGER NOT NULL                   -- when fp last changed
) STRICT;

CREATE TABLE changes (
  id      INTEGER PRIMARY KEY,
  at      INTEGER NOT NULL,                     -- the build's apply time
  stack   TEXT NOT NULL,
  kind    TEXT NOT NULL,
  subject TEXT NOT NULL,                        -- container, route key or volume; '' for the stack
  detail  TEXT NOT NULL
) STRICT;
CREATE INDEX changes_stack_at ON changes (stack, at DESC, id DESC);
CREATE INDEX changes_at ON changes (at DESC, id DESC);
CREATE INDEX changes_kind_at ON changes (kind, at DESC, id DESC);
