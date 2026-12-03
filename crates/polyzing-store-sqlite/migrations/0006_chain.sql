-- U31: the chain cursor, coverage gaps and the stored fills of followed wallets (A §3.3, §10.2).
--
-- Every table here is global, shared data that no tenant owns, so none has a tenant_id and no
-- read filters by one (A §10.2). Hashes, wallets and token ids are their bytes (a token is its
-- big-endian uint256), times Unix milliseconds, amounts micro-units. Filters are 'trades',
-- 'resolutions' or 'wallet:0x...'.

-- The last finalized block swept for every running filter: one row, written only by a batch's
-- FinalityCommit, and never moved back.
CREATE TABLE chain_cursor (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    block INTEGER NOT NULL CHECK (block >= 0),
    hash BLOB NOT NULL CHECK (length(hash) = 32),
    time INTEGER NOT NULL
) STRICT;

-- A range of blocks a filter does not cover, for the health page.
CREATE TABLE gaps (
    id INTEGER PRIMARY KEY,
    filter TEXT NOT NULL CHECK (filter IN ('trades', 'resolutions') OR filter LIKE 'wallet:0x%'),
    from_block INTEGER NOT NULL CHECK (from_block >= 0),
    through_block INTEGER NOT NULL CHECK (through_block >= from_block),
    reason TEXT NOT NULL CHECK (reason IN ('idle_start', 'backfill_cap')),
    recorded_at INTEGER NOT NULL
) STRICT;

CREATE INDEX gaps_recorded_at ON gaps (recorded_at);

-- One trade leg of a followed wallet per (tx, wallet, token, side, role), at its newest revision,
-- kept 90 days for dry runs and the wallet page (A §6.8, §10.4).
CREATE TABLE fills (
    tx BLOB NOT NULL CHECK (length(tx) = 32),
    wallet BLOB NOT NULL CHECK (length(wallet) = 20),
    token BLOB NOT NULL CHECK (length(token) = 32),
    side TEXT NOT NULL CHECK (side IN ('buy', 'sell')),
    role TEXT NOT NULL CHECK (role IN ('taker', 'maker')),
    revision INTEGER NOT NULL CHECK (revision BETWEEN 0 AND 65535),
    protocol TEXT NOT NULL CHECK (protocol IN ('ctf_v1', 'pm_v2')),
    exchange BLOB NOT NULL CHECK (length(exchange) = 20),
    block INTEGER NOT NULL CHECK (block >= 0),
    block_hash BLOB NOT NULL CHECK (length(block_hash) = 32),
    occurred_at INTEGER NOT NULL,
    shares INTEGER NOT NULL CHECK (shares >= 0),
    notional INTEGER NOT NULL CHECK (notional >= 0),
    price INTEGER NOT NULL CHECK (price BETWEEN 0 AND 1000000),
    fill_count INTEGER NOT NULL CHECK (fill_count BETWEEN 0 AND 65535),
    condition_id BLOB CHECK (condition_id IS NULL OR length(condition_id) = 32),
    -- 'retracted' after a reorg of block_hash: kept for audit, never read as a fill.
    state TEXT NOT NULL CHECK (state IN ('current', 'retracted')),
    PRIMARY KEY (tx, wallet, token, side, role)
) STRICT, WITHOUT ROWID;

CREATE INDEX fills_wallet_time ON fills (wallet, occurred_at);
