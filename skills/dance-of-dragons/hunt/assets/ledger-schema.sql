-- Dance of Dragons Part 3: Append-Only Ledger Schema
-- Author: Aarish Bhesania
-- Scope: Authorised local review only. No network. Portable SQL: TEXT and
-- INTEGER only; JSON stored as TEXT (validate in the application layer).
--
-- APPEND-ONLY RULE
--   Rows are never updated or deleted. Every change is a new row:
--   a status transition, a new piece of evidence, or a new verdict.
--   Current state of a finding is its latest row by (round, row id).
--   History is the audit trail; rewriting it invalidates the ledger.
--
--   Enforcement, in order of preference:
--   1. Where the engine supports privileges, grant INSERT and SELECT only
--      to the writing role and revoke the rest, for example:
--        REVOKE UPDATE, DELETE ON finding, evidence, verdict FROM <role>;
--        GRANT  INSERT, SELECT ON finding, evidence, verdict TO <role>;
--   2. Where it does not (for example a local SQLite file), enable the
--      optional triggers at the end of this file and keep the file under
--      version control so any rewrite is visible in the diff.
--   3. Application code must expose insert and read paths only. No update
--      or delete helper, flag, or admin override.
--
-- STATUS TRANSITIONS (recorded as new finding rows, never edits)
--   open -> challenged -> testing -> confirmed | not-a-bug | stalled | inconclusive
--   Any state may move to stalled or inconclusive with a reason in `against`
--   or the verdict row. A terminal state (confirmed, not-a-bug) may be
--   reopened only by a new row citing new evidence; the old row stands.
--
-- STALL DETECTOR
--   evidence_hash is the SHA-256 (lowercase hex, 64 chars) of the canonical
--   evidence payload for that round. If a round produces the same
--   evidence_hash as the previous round for the same finding, nothing new
--   was learned: increment quiet_streak. Reset quiet_streak to 0 when the
--   hash changes. At the configured threshold (default 3 quiet rounds),
--   record status 'stalled' with next_cmd naming what would unblock it.
--
-- CONVENTIONS
--   id: caller-supplied stable text id (finding: F-0000; evidence/verdict:
--       E-0000 / V-0000). row_id is the insertion order and breaks ties.
--   sha: pinned full commit SHA reviewed. Never a branch name or HEAD.
--   created_at: ISO 8601 UTC text, e.g. 2026-12-26T00:00:00Z.
--   scores: JSON object as TEXT, e.g. {"reachability":2,"impact":3}.
--           Keys are defined by the review rubric; unknown keys are kept.
--   No secrets, credentials, or personal data in any column.

CREATE TABLE IF NOT EXISTS finding (
    row_id        INTEGER PRIMARY KEY,  -- Insertion order; latest row wins.
    id            TEXT NOT NULL,        -- Stable finding id, e.g. F-0001.
    repo          TEXT NOT NULL,
    sha           TEXT NOT NULL,        -- Pinned full commit SHA.
    lens          TEXT NOT NULL,        -- A | B | C | D | E | H | front
    file          TEXT NOT NULL,        -- Repo-relative path.
    line          INTEGER NOT NULL,     -- 1-based, non-blank at sha.
    function      TEXT NOT NULL,
    flow          TEXT NOT NULL,        -- JSON array of {file,line,symbol,note}, min 2 hops.
    breaks_at     TEXT NOT NULL,        -- path:line:symbol, equals last flow hop.
    what_goes_wrong TEXT NOT NULL,
    impact        TEXT NOT NULL,
    test          TEXT NOT NULL,        -- Exact runnable command from repo root.
    reachability  TEXT NOT NULL,        -- DEFAULT | NON-DEFAULT
    enabling      TEXT NOT NULL,        -- 'none (default path)' or exact flag/config + default.
    siblings      TEXT NOT NULL,        -- JSON array of {file,line,verdict}; [] needs a note in evidence.
    status        TEXT NOT NULL,        -- open|challenged|testing|confirmed|not-a-bug|stalled|inconclusive
    round         INTEGER NOT NULL,     -- Review round, starts at 1, increments per new row set.
    quiet_streak  INTEGER NOT NULL,     -- Consecutive rounds with unchanged evidence_hash.
    evidence_hash TEXT NOT NULL,        -- SHA-256 hex of canonical evidence payload this round.
    scores        TEXT NOT NULL,        -- JSON object as TEXT.
    against       TEXT NOT NULL,        -- Strongest counter-argument / why it may not be a bug. '' if none yet.
    next_cmd      TEXT NOT NULL,        -- Exact next command to run. '' only at terminal status.
    created_at    TEXT NOT NULL         -- ISO 8601 UTC.
);

CREATE TABLE IF NOT EXISTS evidence (
    row_id        INTEGER PRIMARY KEY,
    id            TEXT NOT NULL,        -- Stable evidence id, e.g. E-0001.
    finding_id    TEXT NOT NULL,        -- References finding.id (no FK: append-only, portable).
    round         INTEGER NOT NULL,
    kind          TEXT NOT NULL,        -- test-run|log|trace|diff|note|artefact|sibling-check
    ref           TEXT NOT NULL,        -- Artefact path, command, or location of the material.
    evidence_hash TEXT NOT NULL,        -- SHA-256 hex of the evidence payload/artefact.
    summary       TEXT NOT NULL,        -- What this evidence shows, one or two sentences.
    created_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS verdict (
    row_id        INTEGER PRIMARY KEY,
    id            TEXT NOT NULL,        -- Stable verdict id, e.g. V-0001.
    finding_id    TEXT NOT NULL,        -- References finding.id.
    round         INTEGER NOT NULL,
    status        TEXT NOT NULL,        -- Resulting status after this verdict (see transitions).
    scores        TEXT NOT NULL,        -- JSON object as TEXT at verdict time.
    against       TEXT NOT NULL,        -- Counter-argument considered; required for not-a-bug.
    rationale     TEXT NOT NULL,        -- Why this verdict, citing evidence ids.
    next_cmd      TEXT NOT NULL,        -- Exact next command; '' only at terminal status.
    quiet_streak  INTEGER NOT NULL,     -- Streak at verdict time (stall detector input).
    evidence_hash TEXT NOT NULL,        -- Hash of evidence the verdict rests on.
    created_at    TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_finding_id_round  ON finding  (id, round, row_id);
CREATE INDEX IF NOT EXISTS idx_evidence_finding  ON evidence (finding_id, round, row_id);
CREATE INDEX IF NOT EXISTS idx_verdict_finding   ON verdict  (finding_id, round, row_id);
CREATE INDEX IF NOT EXISTS idx_finding_status    ON finding  (status);

-- Current state of every finding (latest row per id). Portable form:
--   SELECT f.* FROM finding f
--   WHERE f.row_id = (SELECT MAX(row_id) FROM finding WHERE id = f.id);
-- Stall check for one finding (latest two rounds, same hash = quiet):
--   SELECT round, evidence_hash, quiet_streak FROM finding
--   WHERE id = 'F-0001' ORDER BY row_id DESC LIMIT 2;

-- OPTIONAL append-only triggers (SQLite syntax; adapt or omit per engine).
-- Uncomment to hard-fail any UPDATE or DELETE on the ledger tables.
-- CREATE TRIGGER finding_no_update  BEFORE UPDATE ON finding
--   BEGIN SELECT RAISE(ABORT, 'ledger is append-only'); END;
-- CREATE TRIGGER finding_no_delete  BEFORE DELETE ON finding
--   BEGIN SELECT RAISE(ABORT, 'ledger is append-only'); END;
-- CREATE TRIGGER evidence_no_update BEFORE UPDATE ON evidence
--   BEGIN SELECT RAISE(ABORT, 'ledger is append-only'); END;
-- CREATE TRIGGER evidence_no_delete BEFORE DELETE ON evidence
--   BEGIN SELECT RAISE(ABORT, 'ledger is append-only'); END;
-- CREATE TRIGGER verdict_no_update  BEFORE UPDATE ON verdict
--   BEGIN SELECT RAISE(ABORT, 'ledger is append-only'); END;
-- CREATE TRIGGER verdict_no_delete  BEFORE DELETE ON verdict
--   BEGIN SELECT RAISE(ABORT, 'ledger is append-only'); END;
