-- review ledger — append-only
-- no UPDATE, no DELETE; status lives on the newest row for a finding

CREATE TABLE finding (
  id            TEXT PRIMARY KEY,
  repo          TEXT NOT NULL,
  sha           TEXT NOT NULL,
  lens          TEXT NOT NULL,
  file          TEXT NOT NULL,
  line          INT  NOT NULL,
  function      TEXT NOT NULL,
  flow          JSONB NOT NULL,
  breaks_at     TEXT NOT NULL,
  what_goes_wrong TEXT NOT NULL,
  impact        TEXT NOT NULL,
  test          TEXT NOT NULL,
  reachability  TEXT NOT NULL CHECK (reachability IN ('DEFAULT','NON-DEFAULT')),
  enabling      TEXT,
  status        TEXT NOT NULL DEFAULT 'open',
  round         INT  NOT NULL DEFAULT 0,
  quiet_streak  INT  NOT NULL DEFAULT 0,
  evidence_hash TEXT,
  created_at    TIMESTAMPTZ DEFAULT now()
);

CREATE TABLE evidence (
  id         TEXT PRIMARY KEY,
  finding_id TEXT NOT NULL REFERENCES finding(id),
  kind       TEXT NOT NULL,   -- trace | output | quote | diff | note
  body       TEXT NOT NULL,
  author     TEXT NOT NULL,
  round      INT  NOT NULL,
  created_at TIMESTAMPTZ DEFAULT now()
);

CREATE TABLE verdict (
  id         TEXT PRIMARY KEY,
  finding_id TEXT NOT NULL REFERENCES finding(id),
  round      INT  NOT NULL,
  verdict    TEXT NOT NULL,
  against    TEXT NOT NULL,
  scores     JSONB NOT NULL,
  next_cmd   TEXT,
  created_at TIMESTAMPTZ DEFAULT now()
);

REVOKE UPDATE, DELETE ON finding, evidence, verdict FROM app;
