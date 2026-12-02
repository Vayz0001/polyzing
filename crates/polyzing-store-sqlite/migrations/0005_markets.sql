-- U30: the Gamma market catalogue, the token map and source cursors (A §3.5, §5, §10.2).
--
-- Every table here is global, shared data: public Polymarket metadata and source positions that
-- no tenant owns, so none has a tenant_id and no read filters by one (A §10.2).
--
-- Condition and token ids are their 32 bytes (a token is its big-endian uint256), times Unix
-- milliseconds. Protocols are 'ctf_v1' or 'pm_v2'.

-- One market per condition, as the latest Gamma read found it. outcomes_json is
-- [{"label", "token"}] in index order with tokens in their decimal text form; tags_json is the
-- list of tag slugs. synced_at is when PolyZing last wrote the row.
CREATE TABLE markets (
    condition_id BLOB PRIMARY KEY CHECK (length(condition_id) = 32),
    question TEXT NOT NULL,
    slug TEXT CHECK (slug IS NULL OR length(slug) BETWEEN 1 AND 200),
    outcomes_json TEXT NOT NULL,
    tags_json TEXT NOT NULL,
    end_date INTEGER,
    protocol TEXT NOT NULL CHECK (protocol IN ('ctf_v1', 'pm_v2')),
    closed INTEGER NOT NULL CHECK (closed IN (0, 1)),
    updated_at INTEGER NOT NULL,
    synced_at INTEGER NOT NULL
) STRICT;

-- Market URLs are looked up by slug; a slug is not unique in Gamma, so this is no constraint.
CREATE INDEX markets_slug ON markets (slug) WHERE slug IS NOT NULL;

-- What /v2/tokens or the catalogue said about an outcome token. Tokens are immutable, so a row
-- is written once and kept.
CREATE TABLE tokens (
    token_id BLOB PRIMARY KEY CHECK (length(token_id) = 32),
    condition_id BLOB NOT NULL CHECK (length(condition_id) = 32),
    outcome TEXT,
    outcome_index INTEGER CHECK (outcome_index IS NULL OR outcome_index >= 0),
    protocol TEXT NOT NULL CHECK (protocol IN ('ctf_v1', 'pm_v2')),
    question TEXT,
    slug TEXT CHECK (slug IS NULL OR length(slug) BETWEEN 1 AND 200)
) STRICT, WITHOUT ROWID;

-- One row per cursor: cursor_key is '<kind>:<subject>', such as 'gamma_watermark:updated_at',
-- 'covered_from:wallet:0x...' or 'resolution_stage:0x...'. block holds covered_from; at holds
-- reconciled_through and the Gamma watermarks; stage and revision hold a resolution stage.
CREATE TABLE source_cursors (
    cursor_key TEXT PRIMARY KEY,
    block INTEGER CHECK (block IS NULL OR block >= 0),
    at INTEGER,
    stage TEXT CHECK (stage IS NULL OR stage IN
        ('closed', 'resolution_proposed', 'resolution_disputed', 'resolved')),
    revision INTEGER CHECK (revision IS NULL OR revision BETWEEN 0 AND 65535),
    CHECK ((cursor_key LIKE 'covered_from:%') = (block IS NOT NULL)),
    CHECK ((cursor_key LIKE 'reconciled_through:%' OR cursor_key LIKE 'gamma_watermark:%')
        = (at IS NOT NULL)),
    CHECK ((cursor_key LIKE 'resolution_stage:%') = (stage IS NOT NULL AND revision IS NOT NULL))
) STRICT, WITHOUT ROWID;
