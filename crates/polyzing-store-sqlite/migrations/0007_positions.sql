-- U33: the finalized positions of followed wallets (A §5, §10.2).
--
-- Every row is global, shared data that no tenant owns, so there is no tenant_id and no read
-- filters by one (A §10.2). Wallets and tokens are their bytes (a token is its big-endian
-- uint256, so byte order is numeric order), amounts micro-units.

-- One row per wallet and token, written only by a batch's FinalityCommit before its cursor
-- advance, by the forward-only rule of FinalizedPosition: a row older by applied_through than
-- the stored one is ignored; a newer or same-block one replaces it.
CREATE TABLE positions (
    wallet BLOB NOT NULL CHECK (length(wallet) = 20),
    token BLOB NOT NULL CHECK (length(token) = 32),
    protocol TEXT NOT NULL CHECK (protocol IN ('ctf_v1', 'pm_v2')),
    size INTEGER NOT NULL CHECK (size >= 0),
    cost_basis INTEGER NOT NULL CHECK (cost_basis >= 0),
    baseline_block INTEGER NOT NULL CHECK (baseline_block >= 0),
    applied_through INTEGER NOT NULL CHECK (applied_through >= 0),
    -- 'known', or the reason the size is unknown.
    state TEXT NOT NULL CHECK (state IN ('known', 'chain_down', 'late_log', 'audit_mismatch',
        'finality_stalled', 'baseline_failed', 'gap')),
    PRIMARY KEY (wallet, token)
) STRICT, WITHOUT ROWID;
