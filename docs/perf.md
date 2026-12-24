# Performance

Measured numbers for the budgets in ARCHITECTURE.md section 19, the benchmarks that produce them,
and the misses that need an owner decision. Every benchmark is an `#[ignore]` test, so ./check
compiles them but never runs them. No budget, constant or production code was changed to make a
number pass.

## How to run

Run one benchmark at a time, in release, on a quiet machine:

```sh
cargo test --release -p polyzing-delivery --test it u39_bench -- --ignored --nocapture --test-threads=1
cargo test --release -p polyzing-store-sqlite --test it u39_bench_commit -- --ignored --nocapture --test-threads=1
cargo test --release -p polyzing-store-sqlite --test it u39_bench_backup -- --ignored --nocapture --test-threads=1
cargo test --release -p polyzing-core --test it u39_bench -- --ignored --nocapture --test-threads=1
cargo test --release -p polyzing-sources --test it u39_bench -- --ignored --nocapture --test-threads=1
cargo test --release -p polyzing-e2e --test it u39_bench_ingest -- --ignored --nocapture --test-threads=1
cargo test --release -p polyzing-e2e --test it u39_bench_delivery -- --ignored --nocapture --test-threads=1
cargo test --release -p polyzing --test it u39_bench_latency -- --ignored --nocapture --test-threads=1
cargo test --release -p polyzing --test it u39_bench_memory -- --ignored --nocapture --test-threads=1
MALLOC_ARENA_MAX=2 cargo test --release -p polyzing --test it u39_bench_memory -- --ignored --nocapture --test-threads=1
```

Each test prints its numbers on lines starting with its name (`commit_engine`, `commit_256`,
`backup_1gb`, `book_frames`, `eval`, `chain_logs`, `clob_parse`, `rpc_volume`, `ingest`,
`db_growth`, `commit_to_send`, `block_to_commit`, `rss`). Temporary databases go to `TMPDIR`;
set `TMPDIR=/dev/shm` to take the disk out of a number. The backup test needs about 3 GB free
there.

Everything runs against loopback fakes. No benchmark touches a live network.

## Method

- Times come from `SystemClock` in whole milliseconds, since clippy bans `Instant::now` outside
  `clock.rs`. Sub-millisecond work is timed over many iterations.
- A percentile is the sample at index `p × (n − 1)` rounded to the nearest index, not the
  nearest-rank definition.
- Where a quantity cannot be observed from outside the app (COMMIT, the start of a send), the
  bench gives a bracket from times it can take, and the verdict uses the bound that can fail.
- The 1-minute load average is recorded before and after each run. The host is shared with
  other builds, so a run whose load was over 2 at either point is marked **noisy**. The misses
  below repeated across passes at loads from 1 to 27.

## Machine

| Item | Value |
|---|---|
| CPU | Neoverse-N1 (aarch64), 4 cores, 1 thread per core, 1 socket |
| RAM | 24 GB (24,548,032 kB) |
| Disk | Oracle Cloud block volume, 200 GB, network-attached and reported as rotational; ext4 (`relatime,discard,commit=30`). A 4 KiB `O_DSYNC` write takes about 2.3 ms |
| tmpfs | `/dev/shm`, used for the "tmpfs" comparisons |
| OS | Ubuntu 24.04.5 LTS, kernel 7.0.0-1017-oracle |
| rustc | 1.100.0 (0ef1bc386 2026-11-09), cargo 1.100.0 |
| Build | `--release` with Cargo's default release profile (opt-level 3, no LTO, 16 codegen units); the workspace sets no `[profile.release]` |
| Date | 2026-12-08 |

## Results

| Budget (A §19) | Measured | Verdict | Load before / after | Benchmark |
|---|---|---|---|---|
| Chain logs 500/s | U31 rig, S1 source path into a fake engine: median 2,515 logs/s on tmpfs, 189/s on disk (blocks of 400 S1 logs) | Source path PASS in the rig; the real path is not measured (note 1) | 7.36 / 7.36 (tmpfs); 7.54 / 7.36 (disk), noisy | `u39_bench_sources::s1_logs_per_second_through_the_chain_task` |
| Ingest 500 events/s | 513 created events/s sustained (10,000 single-event posts, 32 clients, all 201); 1,714 created events/s in batches of 100 | PASS, noisy | 1.67 / 9.42 | `u39_bench_ingest` |
| Bursts of 2,000 | 2,000 posts at once: all 2,000 created, answered in 1.92 s. In a run at load 7-8, 1,326 were created and 674 answered 503 with `Retry-After` | PASS, noisy (see note 2) | 1.67 / 9.42 (7.36 / 8.46 for the 503 run) | `u39_bench_ingest` |
| Book frames 3,000/s on under 1 core | Component-cost estimate, not a measured shard: parsing a recorded frame takes 14.5 µs (69,050 frames/s) and applying a price change 302 ns (3.31 M/s), so about 68,000 frames/s on one core | PASS as an estimate | 7.54 / 7.36 (parse, noisy); 2.28 / 2.28 (apply, noisy) | `u39_bench_book`, `u39_bench_sources::clob_frames_parsed_per_second_on_one_core` |
| 256-item commit p99 under 10 ms (`synchronous=FULL`, the two queries of 6.7, deliveries running) | One engine batch of 256 trade legs with the production delivery actors running. Market flow (8 legs fire): **p99 30 ms** (alone 13 ms). Half the legs fire (128 alerts, 256 rows): **p99 634 ms** (alone 107 ms). The two queries: p99 2-6 ms. Details below | **MISS** (see note 3) | 1.30 / 2.39, noisy | `polyzing-delivery` `u39_bench_commit_actors` |
| Block time to COMMIT p50 1.2 s, p95 2.0 s | In-process part only, per trade from the log sent: COMMIT lies between the transition time (p50 1, p95 3, max 4 ms) and the first poll that saw the alert (p50 19, p95 32, max 681 ms). 40 trades timed; all 50 alerted, warm-up included. The network part is not measured | In-process part well inside the budget; no end-to-end number (see note 4) | 13.29 / 4.20, noisy | `u39_bench_latency` |
| COMMIT to send start: Discord p95 250 ms | Upper bound on COMMIT to send start (post sent to request seen) p50 25, **p95 34**, p99 759 ms. The 201 to request seen, a lower bound on COMMIT to the test seeing the request only: p50 18, p95 25 ms. 200 requests | PASS on the upper bound, noisy (see note 5) | 2.39 / 1.67 | `u39_bench_delivery` |
| COMMIT to send start: webhook p95 300 ms | Upper bound p50 24, **p95 34**, p99 887 ms; 201 to request seen p50 17, p95 25 ms. 50 requests | PASS on the upper bound, noisy | 2.39 / 1.67 | `u39_bench_delivery` |
| 300 MB RSS at 600 book tokens, 10k rules, 1,000 wallets | The `polyzing serve` child alone, 600 books shown live; in the 697 MB run only, the recorded depth was probed in the child on 24 sampled tokens, 12 right before and 12 right after the read, checking their top two bid levels, not every level of all 600 books, and the 12 probes before the read each removed one bid before RSS was read: **629-804 MB** with glibc's default arenas (629, 804, 630, 697 MB in four runs); **132-135 MB** with `MALLOC_ARENA_MAX=2` (two runs). Started empty: 41-42 MB | **MISS** with the default allocator (see note 6) | default: 7.22 / 2.48, 7.12 / 11.59, 17.06 / 14.60, 10.98 / 27.23; arenas 2: 2.48 / 1.57, 11.59 / 16.45; noisy | `u39_bench_memory` |
| DB growth under 50 MB/day at 10k alerts/day | 30 MB per 10,000 alerts: 68.4 MB after 22,001 alerts and 44,000 delivery rows, counted through the API, measured after a checkpoint. Retention is not counted | PASS, noisy | 1.67 / 9.42 | `u39_bench_ingest` |
| About 1 GB/day RPC with S1 on | Modelled JSON traffic, not wire bytes: 2,195 MB/day = live logs 1,144 + logs fetched again by sweeps and backfills 929 + heads 69 + other calls 51 | **MISS** (see note 7) | 7.54 / 7.36, noisy | `u39_bench_sources::rpc_volume_with_s1_on` |
| 1 GB backup with a bounded commit gap (U06b at full size) | 1.107 GB copied with `VACUUM INTO` in 6.5 s; 717 writer commits meanwhile; longest time without a commit 482 ms, the end of the backup included (bound 2 s); `integrity_check` ok. A 20 s and a 3 s stall of the commit loop both fail it | PASS (the 2 s bound is U39's own), noisy | 7.94 / 7.57 | `u39_bench_backup` |

Not a budget, but measured alongside: 10,000 rules (1,000 wallet trade rules, 8,600 market rules
with a notional `where`, 400 connector rules) build their index in 5 ms, and candidates plus
`where` plus severity run at 5.6 M trade legs/s on one core (load 2.28 / 2.28).

### Commit latency in detail

`u39_bench_commit_actors` (in `polyzing-delivery`, since only that crate can run the actors) reads
"a 256-item commit" as one engine batch: up to 256 lane items, flushed at 256 (A §6.7). Each
round is 256 public trade legs: the seen-facts and alert queries for their keys, then
`commit_batch` with a `seen_facts` row per leg and, for each leg that fires, its public event row
and an alert with a delivery row to each of two webhook destinations. Rule counters and usage are
left out. `run_actors` runs as in the app, with a sender that accepts at once. Batches run back to
back, 400 timed after 20 warm-up. Load 1.30 / 2.39 on disk; 8.13 / 12.45 on tmpfs:

| Batch | Disk alone p50 / p99 | Disk with actors p50 / p95 / p99 / max | tmpfs alone p99 | tmpfs with actors p99 | COMMITs for 400 batches | Rows committed / sent |
|---|---|---|---|---|---|---|
| Market flow, 8 of 256 fire | 10 / 13 ms | 20 / 28 / 30 / 32 ms | 12 ms | 24 ms | 814 | 6,400 / 799 |
| Half fire, 128 of 256 | 63 / 107 ms | 252 / 578 / 634 / 641 ms | 74 ms | 2.33 s | 802 | 102,400 / 748 |

The writer jobs per COMMIT were about 2.36-2.45, an estimate: the batches plus twice the rows
sent, taking each sent row as one `mark_sent` and one outcome job, which the bench does not
count one by one; claims are left out. The slowest batch per 50 grew with the backlog of rows not yet
sent, in the half-fire run from 99 ms at 17,776 rows to 641 ms at 106,727 rows, and in the market
flow run from 18 ms at 970 rows to 32 ms at 5,879 rows.

The earlier store bench (`polyzing-store-sqlite` `u39_bench_commit`) stays as a store stress case:
256 store items, not engine inputs, and stand-in delivery loops that claim 32 rows and mark and
complete them one by one, without the actors' due times, in-flight limits or concurrent sends.
In this round (load 12-13, very noisy) its alert-heavy case reached p99 781 ms with deliveries,
and its per-50-round maximum rose with the backlog, as the reviewers saw (69 ms to 721 ms with
2,531 of 102,400 rows done in their run). Its tail depends on the run length and the backlog.

## Notes

1. **Chain logs.** The benchmark runs on U31's rig: fake providers on loopback and a fake
   engine that commits one `seen_facts` row per fact. On disk each of those commits is an fsync,
   which caps the rig near 200-300 logs/s; that is a diagnostic of the rig. The tmpfs number
   measures the S1 source path into the fake engine. The real path, the chain task with the real
   engine and its batched durable commits, is not measured.
2. **Bursts.** At load 1.7 every post of a 2,000 burst was created. At load 7-8, a third were
   answered 503 with `Retry-After`, the designed answer of a full lane; the client is expected to
   retry. The budget does not say whether a burst may be spread by 503s.
3. **256-item commit.** A batch where few legs fire is at 13 ms p99 alone on disk and 12 ms on
   tmpfs, so close to the budget but over it. With the actors running, their jobs queue on the
   same writer and the p99 is 30 ms. A batch where half the legs fire costs about 63 ms alone on
   disk and 42 ms on tmpfs, so it is CPU-bound in SQLite (128 alert, 128 event and 256 delivery
   rows with their indexes), not only fsync-bound. With the actors the tail grows with each
   destination's row count: the reviewers' `EXPLAIN QUERY PLAN` of `CLAIMABLE` in `outbox.rs` searches
   the `deliveries_claim` index `(tenant_id, destination_id, status, next_attempt_at)` with only
   `tenant_id` and `destination_id` bound, since `status` is not, so a claim walks every row of
   the destination, sent rows included until retention removes them, and then sorts the
   candidates in a temporary B-tree for its `ORDER BY priority, seq, id`. Only that sort grows
   with the queued rows alone. With batches back to back, the actors sent about one row per
   destination per batch (799 of 6,400 and 748 of 102,400 rows), so in this run the backlog was
   close to the row count and the two cannot be told apart. The numbers depend on the run length
   and on the rows per destination.

   U59 (owner question 1, option (c)) took the finished rows out of the claim. Migration 0018 adds
   four partial indexes and widens one:

   - `deliveries_unsent` `(tenant_id, destination_id, priority, seq, id)` on pending, retrying
     and leased rows: a destination's unfinished rows in claim order, so the claim walks them in
     order and needs no temporary B-tree.
   - `deliveries_unsent_alert` `(alert_id, destination_id, transition_n)` on unfinished
     transition rows: what a later transition of the alert waits for first.
   - `deliveries_digested_alert` `(alert_id, destination_id, transition_n)` on digested members:
     a later transition waits for one while its window's digest row is unfinished.
   - `deliveries_unsent_digests` `(tenant_id, destination_id, seq)` on unfinished digest rows:
     whether a digest row has an unfinished one before it is one search by `seq` (digest ids,
     derived through SHA-256, carry no order).
   - `deliveries_digest` becomes `(digest_id, alert_id)`: a window's members as before, and its
     digest row, the one without an alert, by key.

   The alert and digest indexes lead with the global alert or digest id, not `tenant_id`, as
   0002's `deliveries_alert` and `deliveries_digest` already did for lookups by id (A §10.2,
   §11). No read crosses tenants: the ids are unique across tenants, and each dependency check is
   correlated to a row `d` already filtered by tenant and destination, reaching only rows of
   `d`'s own alert or window.

   `CLAIMABLE` repeats each partial index's WHERE term word for word so SQLite can use it, and
   names each dependency check's index with `INDEXED BY`, so a plan through another index fails
   to prepare. `INDEXED BY` fixes only the index, not the search range or the join order; the
   plan test (each alias with its search key) and the VM-step tests are what guard those. A transition with `transition_n > 1` first looks for an
   earlier unfinished transition of its alert, and only if there is none walks its alert's
   earlier digested transitions, looking up each one's window by key; a first transition returns
   before either search. A digest row makes one `seq` search for an earlier unfinished digest
   row, then makes the same two checks for each member that is a later transition of its alert,
   skipping its own window. `next_due` uses the same predicate and reaches the destination's rows
   through `deliveries_claim` with `status` bound.

   Bounds: a claim or `next_due` costs the destination's unfinished rows it walks; plus, for a
   correction with no unfinished transition before it, its alert's earlier digested transitions
   (one lookup each, at most `transition_n - 1`); a correction queued behind an unfinished one
   stops at one index search. A digest row adds its window's members, each costing what a
   transition costs. Nothing grows with sent or other finished non-digested rows, with the number
   of unfinished windows except through their own digest rows, or with the square of a window.
   Per-alert digested history is walked: a member of a sent window stays `digested`, so an alert
   that is digested often costs the first correction in its queue one lookup per earlier
   digested transition. The reviewers measured where that term reaches `next_due`'s 2 s read
   limit: at about 430,000-450,000 digested members of sent windows (75 alerts with 2,016
   windows each took 0.72 s), which is 20-30 days of corrections at the flood rate; the code
   before U59 was 15-40 times slower on the same shapes. U59b (below) bounds this term while
   the destination has no other unfinished digest row, and leaves it linear while it has one.

   These bounds rely on an invariant of the digest closer (`polyzing-delivery` `digest.rs`): a
   closed window keeps only the latest transition of each alert, and the members it supersedes
   are marked `Filtered`, so a closed window holds at most one `digested` member per alert.
   Without it, one alert with N members in a closed window would have each member walk the
   others, N² lookups for one digest row. While unfinished, a transition row is in `deliveries_unsent` and
   `deliveries_unsent_alert`, a digest row in `deliveries_unsent` and `deliveries_unsent_digests`;
   a digested member is in `deliveries_digested_alert`, and in `deliveries_digest` as before.

   Counted in SQLite VM steps, which do not depend on the host's load (`outbox::tests`). The
   Before column gives the revision each test fails on:

   | Case | Before | After |
   |---|---|---|
   | Claim of 8 rows, no history / 100,000 finished rows of the destination | 2,195 / 1,227,207 (before U59) | 2,688 / 2,688 |
   | Claim of a queued transition and a queued digest whose alerts have 2,000 sent transitions each, against none | (passes before) | 779 against 741 |
   | The same with 1,000 / 2,000 digested transitions of each alert in a sent window | (passes before) | 33,801 / 66,801, linear |
   | `next_due`, 30 alerts each with 480 digested transitions and a chain of 240 queued corrections; chains alone; history with chains of 1 | 83,167,701; 223,360; 347,031 (fifth revision, 2897b01) | 426,170; 209,440; 218,240 |
   | Claim of a transition and a digest row beside two unfinished windows of disjoint alerts, 1,000 / 2,000 members each | 15,068,845 / 60,136,845 (second revision, cc39064) | 14,739 / 28,739 |
   | Claim of a transition beside two such windows leased, 0 / 2,000 members each | 420 / 24,420 (cc39064) | 393 / 393 |
   | `next_due` beside two such windows, 1,000 / 2,000 members each | 15,080,367 / 60,160,367 (cc39064) | 14,249 / 28,249 |
   | `next_due`, 100 / 5,000 retrying first transitions beside 2 / 200 windows: (100, 2), (100, 200), (5,000, 2), (5,000, 200) | 14,594,957 at (5,000, 200) (third revision, 1d73ecf, one due transition) | 7,528, 16,636, 247,628, 256,736 |
   | The claim, same grid with 50 due first transitions | 102,953 beside 200 windows against 12,269 beside 2 (1d73ecf) | 11,342, 13,322, 60,342, 62,322 |
   | 20 / 400 unfinished digest rows whose ids fall as `seq` rises: `next_due`; claim with every digest row due | 5,088 / 510,108 (fourth revision, 255afa5) | 3,455 / 20,935; 11,181 / 27,141 |
   | `next_due`, 2,000 / 20,000 corrections beside 288 windows, and 20,000 beside 2 | 82,148,814 at (20,000, 288) against 1,800,260 at (20,000, 2) (255afa5) | 151,385 / 1,393,385, and 1,380,229 |

   `first_transitions_skip_every_dependency_search` fails when any one `transition_n > 1` guard
   is removed: 5,050 first transitions cost 247,628 steps with the guards and 282,986 or more
   without one, and two digest rows of 1,000 first-transition members 14,249 and 21,249. Two
   behaviour tests check what is claimed, not its cost: a digest row whose member's alert has an
   earlier transition in another unfinished window is not claimed, even when that window's digest
   row has the later `seq`; and a digest row waits for an earlier unfinished digest row but not
   for one of the same `seq`. Each fails when its check is removed (or, for the second, made
   `<=`). The actors' backlog above is made of unfinished rows.

   U59b bounds the digested-history walk without a schema change. A digested member of a sent
   window can hold nothing back: the walk only looks for a window whose digest row is
   unfinished, and that row is at the window's destination. So both history checks (a
   transition's, and a digest row's for its members) first search `deliveries_unsent_digests`
   for an unfinished digest row of the tenant and destination other than the candidate (alias
   `u`), and walk only if there is one. SQLite turns that `EXISTS` into the check's outermost
   loop, leaves it after one pass, and the plan test pins it there, so the walk runs once and
   not once per unfinished digest row. Measured on one alert whose earlier transitions are each
   the only member of a window of their own, sent, with one claimable row behind them:

   | Case | Before (U59, 4dbf445) | After |
   |---|---|---|
   | Claim of a correction behind 1 / 1,000 / 2,000 digested transitions, no other unfinished digest row; `next_due` | 422 / 15,407 / 30,407; 167 / 15,152 / 30,152 | 395 / 395 / 395; 140 / 140 / 140 |
   | The same for a digest row whose member follows them | 465 / 18,447 / 36,447; 210 / 18,192 / 36,192 | 424 / 424 / 424; 169 / 169 / 169 |
   | Correction behind 1,000 / 2,000 beside one leased digest row; `next_due` | 15,418 / 30,418; 15,252 / 30,252 | 15,430 / 30,430; 15,262 / 30,262 |
   | Digest row, the same | 18,457 / 36,457; 18,238 / 36,238 | 18,475 / 36,475; 18,256 / 36,256 |
   | Correction behind none / 1,000 beside 50 leased digest rows (claim) | 873 / 15,908 | 873 / 15,920 |
   | The U59 alert-history claim, 1,000 / 2,000 digested transitions per alert (a correction beside a queued digest row, and that digest row) | 33,801 / 66,801 | 15,791 / 30,791 |
   | `next_due`, 30 alerts with 480 digested transitions: chains of 240; history with chains of 1 | 426,170; 218,240 | 210,100; 2,170 |
   | `next_due`, 2,000 / 20,000 corrections beside 288 leased windows | 151,385 / 1,393,385 | 175,403 / 1,633,403 |
   | Claim of 8 rows, no history / 100,000 finished rows | 2,688 / 2,688 | 2,693 / 2,693 |

   Measured here in VM steps: the case with another unfinished digest row is still linear in the
   alert's digested history, about 15 steps per earlier transition for a correction and 18 for a
   digest row's member, the same as before U59b. The probe costs a correction about 12 steps
   when it finds a row, which is the rise in the corrections row.
   `chained_corrections_do_not_walk_their_alerts_digested_history_beside_an_unfinished_digest`
   keeps the chain shape with one unrelated leased digest row, so the walks run; it fails
   (52,280,068 steps against 438,977 + 218,698) when the digested-history check is moved ahead
   of the unfinished-transition check.

   Not re-measured: the reviewers' wall-clock estimate above (the 2 s read limit at about
   430,000-450,000 digested members of sent windows) was taken on U59 and still describes the
   walked case, so it applies while any other window of the destination waits to be sent, for
   example while its digest row retries. Bounding that case would need a schema change, which
   needs the owner's approval and stays out of U59b: a column on each digested member saying
   whether its window's digest row is still unfinished, set when the closer writes the digest
   row, cleared when that row finishes (sent, failed, expired or skipped) and set again when
   `requeue_skipped` makes it unfinished, with a partial index on
   `(alert_id, destination_id, transition_n)` over the members whose window is unfinished. The
   walk would then read only those members, so a member of a sent window would cost nothing.
   `the_digested_history_is_not_walked_while_no_other_digest_row_is_unfinished` fails on U59
   (30,407 steps behind 2,000 against 422 behind one); a correction whose window's digest row is
   the only unfinished one still waits for it
   (`a_correction_waits_for_its_alerts_window_when_that_digest_row_is_the_only_unfinished_one`).
4. **Block time to COMMIT.** The fakes are on loopback, so the network part, log arrival after
   block time (p50 0.83 s, p95 1.28 s in the architecture's measurements), is not measured, and
   no end-to-end percentile is given: percentiles measured separately do not add up to a
   percentile of the sum. Each bracket is matched to its trade by the `tx` in the alert's facts.
   The first 10 blocks are reported but not timed: the feed starts stale, with the Data API
   failover beside it, until heads come. Every trade must alert, warm-up included. In fix round 1
   the very first trade never alerted. U39F found the cause in the bench: the fake chain stamps a
   block with its time rounded down to whole seconds, and the first block was mined about 20 ms
   after the rule was saved, so its block time came before the rule's activation, and the engine
   records but never delivers such a fact (A §3.3, §6.3). The bench now mines the first block at
   the next whole second after the rule is saved and S1 has subscribed. S1 legs never wait for a block close;
   a followed wallet's S2/S3 group closes on the next head, which adds one block time by design
   and is not measured.
5. **COMMIT to send start.** The fakes record no arrival times, so the test stamps each arrival
   as it waits for the fake's request count. The ingest post is sent before COMMIT and its 201
   comes after it, and the test sees a request after its send started, so "post sent to request
   seen" bounds COMMIT to send start from above. "201 to request seen" bounds only COMMIT to the
   test seeing the request from below; the test sees a request some time after the fake got it,
   so it is no bound on COMMIT to send start or to receipt. Its p99 (759-887 ms) comes from a few slow
   events; the upper bound includes the wait for the alert's own COMMIT, so it can overstate. In a run at load
   6 the upper bound's p95 was 522 ms for both kinds, over the Discord budget; in runs at load
   2-8 it was 34-54 ms. A quiet pass should confirm it.
6. **RSS.** The app runs as a child process, so the RSS is its own: the fakes, the harness and
   their request histories are in the test's process. Before RSS is read, each of the 600 book
   rules must fire for its own token, which shows 600 live books; then each book gets its recorded
   depth back. Alerts outlive a reconnect but books do not, since a new socket starts its books
   over. So the sockets that subscribed are read from the fake right before the live check and
   right after the RSS read, and must be the same, each still open: the same 2 sockets were there
   from the live check to after the read in every run since fix round 2. The fake only queues
   frames, so since fix round 3 the restored depth is also checked in the child, on 12 tokens
   right before the RSS read and 12 others right after it: each gets a fresh `book.price_move`
   rule on a 5m window no other rule uses, then a `price_change` that removes its highest
   recorded bid without reporting best levels. Each rule must fire from that bid to the next
   recorded one, which only a book holding the recorded depth does (the probed tokens' highest
   bid is neither 0.50 nor 0.60, the bids the live check left). In the 697 MB run all 24 did,
   in 4.8 s before and 4.5 s after the read; with the restores left out (a mutation, with fewer
   filler rules) none fired and the bench failed. The health page's `clob_books` row is only
   logged; the 630 MB and 697 MB runs captured it, "healthy" right before and right after the
   read and unchanged since before the books were sent. Most of the default allocator's 629-804
   MB is freed memory glibc keeps in per-thread arenas: with `MALLOC_ARENA_MAX=2` the same load
   takes 132-135 MB. Making the rules and wallets through the API took 265-275 s in fix round 1,
   494-982 s in fix round 2 and 1,043 s in fix round 3, at loads from 7 to 27.
7. **RPC volume.** The calls are counted on the fakes over 30 blocks of 22 S1 logs (about 11
   logs/s with 2 s blocks), each provider's history counted from its own start, and priced at
   the JSON sizes of the recorded `eth_getLogs` answer: 1,087 bytes a log in `eth_getLogs`, 1,204
   as a live notification. Framing, TLS and compression are not counted. No recorded `newHeads`
   exists, so a head is assumed to be 1,600 bytes and every other call 2,000 bytes. The live logs
   alone come to 1,144 MB a day. The `eth_getLogs` ranges of sweeps and backfills summed to 27
   block coverages over the 30 blocks; each coverage is priced as a full block of 22 logs,
   whatever the range returned, which adds 929 MB.
8. **WAL after a clean stop.** After the ingest benchmark the app stopped and left a WAL of about
   650 MB beside a 68 MB database (the store runs with `wal_autocheckpoint=0`). This is not a
   budget. Since U61 a clean stop runs `wal_checkpoint(TRUNCATE)` on the writer after its last
   commit, so the WAL is left empty; see owner question 5.
9. **Helper copies.** The percentile helper is repeated in four bench files and U06b's
   `create_log`/`fill` in `u39_bench_backup`, because U39 owns only its own files. A shared
   testkit helper would need the owner's approval.
10. **Gamma bandwidth (U67).** The live recording L24 run-05 (35 min, 3 followed wallets, one
   book token, lifecycle on) has 1,931 Gamma GETs and 1.0 GB of bodies, the decoded JSON the
   recorder keeps. About 860 MB of it (86%, 1,064 pages of 100, 106,000 open markets) is the
   first sync of an empty store, which runs once per install, not on a timer, so the 35 minutes
   do not scale to a day. From minute 8 on (27 min) the steady state is about 6.5 GB a day of
   decoded bodies:

   | Request group | Requests | Body MB | GB/day |
   |---|---|---|---|
   | `closedTime` first page (20) | 162 | 27.3 | 1.46 |
   | `closedTime` next pages | 137 | 26.3 | 1.40 |
   | `createdAt` first page (20) | 162 | 25.2 | 1.34 |
   | `createdAt` next pages | 147 | 22.3 | 1.19 |
   | by condition (up to 44 ids) | 166 | 20.0 | 1.07 |

   Of the 12,160 markets the ordered reads listed, 1,163 were new: each 10 s read re-reads the
   30 s overlap, at least a page of 20, and after a burst (40 markets created within 4 s at the
   hour, dozens closed at once) the overlap holds the burst until 30 s have passed. A market is
   8-10 KB: `events` 36%, `tags` 15%, `description` 12%. The client asks for gzip, and these
   bodies gzip 13-15 times (reads by condition 8 times), so on the wire the steady state is
   about 0.5 GB a day. Whether Gamma serves gzip was not confirmed from the recording, which
   keeps no response headers (the research notes say it does); no ETag or Last-Modified is
   known either, and the cache buster rules out the CDN's 300 s cache. Reads by condition
   repeated no market within the hour, as designed.
   Remaining candidates: reads by condition (1.07 GB a day decoded, bound by their documented
   hourly freshness), and dropping fields such as `events`, for which no Gamma parameter is
   known. Considered and not taken: reads of only what is new between overlap reads every
   60 s, which replayed on the recording cut the ordered reads from 5.39 to 2.55 GB a day
   decoded, about 0.2 GB a day on the wire (0.5 to 0.3). It finds a market Gamma shows late
   (about one new market in ten, by up to 6 s) within 60 s instead of 10 s, a freshness loss
   for listing alerts, for a saving that does not matter on a self-hosted box, and it departs
   from A §3.5.
11. **Writer caches.** The write connection ran on SQLite's 2,000 KiB page cache and rusqlite's 16
    cached statements. It now keeps 16 MiB (`pragmas::WRITER_CACHE_KIB`) and 128 statements, and
    the per-item rule-state, suppression and counter writes and `highest_seq` are cached
    statements. The SQL is unchanged. Measured on 2026-12-23 against 8bd9144, four runs each,
    interleaved on this host, on disk:

    | Case | Before | After |
    |---|---|---|
    | `commit_engine` half fire with actors, p50 / p99 | 67-69 / 79-83 ms | 59-60 / 72-75 ms |
    | `commit_engine` half fire alone, p50 / p99 | 60-71 / 68-81 ms | 53 / 60-62 ms |
    | `commit_engine` market flow with actors, p50 / p99 | 15-16 / 18-28 ms | 14-17 / 19-21 ms |
    | Ingest in batches of 100 | 2,099-2,230 events/s | 2,581-2,653 events/s |
    | Ingest, single posts from 32 clients | 972-1,029 events/s | 939-1,019 events/s |

    The 10 ms budget for a 256-item commit is still missed. A 64 MiB cache was no faster than 16.
    The page-cache target is about 14 MiB higher; page overhead and the cached statements come on
    top, and RSS was not measured again. The two caches and the cached statements were shipped
    together: apart, 128 statements alone made little difference and 16 MiB alone most of it. A
    fat-LTO, one-codegen-unit build did not move commits or ingest (it parsed CLOB frames about 9%
    faster), so the release profile is unchanged.

## Owner questions

1. **256-item commit p99.** On this host one engine batch of 256 legs misses 10 ms even alone
   (13 ms when 8 fire, 107 ms when 128 fire), and with the actors running the p99 is 30 ms and
   634 ms, growing with the destination's rows (note 3). Options: (a) keep the budget for batches
   where few legs fire and set a separate one for alert-heavy batches, (b) treat this host's
   network-attached disk as out of profile and measure on local NVMe, (c) open a unit to make the
   claim cost independent of a destination's row count, (d) open a unit to give batches priority
   over delivery jobs, or to batch the actors' writes, since with back-to-back batches the actors
   sent about one row per destination per batch. Only (c) caps the claim cost: the claim walks
   every row of a destination, sent ones too until retention, so actors kept caught up by (d)
   would still pay for a destination's whole history.
   **Decision: (c), done in U59** (note 3): a claim's cost no longer depends on the rows a
   destination or an alert has finished. `u39_bench_commit_actors` on disk measured U59's third
   revision (commit 1d73ecf), not the final one, once on 2026-12-13 at load 8.58 before and 11.47 after, so noisy (the market flow
   batch alone took p99 31 ms against 13 ms in the quiet run above): market flow alone p50 21,
   p99 31 ms, with actors p50 25, p95 36, p99 46, max 113 ms; half fire alone p50 187, p99 657 ms,
   with actors p50 174, p95 445, p99 611, max 931 ms, 474 of 102,400 rows sent. With the actors,
   the half-fire slowest batch per 50 stayed between 459 and 931 ms from the first window (17,763
   rows not yet sent) to the last (106,994), where before U59 it rose with the destination's
   rows, from 99 ms to 641 ms in the quiet run above. This run does not show the 10 ms budget
   met: batches missed it alone too, and only a quiet host can judge it. The reviewers' A/B of
   the store bench `u39_bench_commit` at the final revision (de552c5) against the code before
   U59, at load 2-3: `alert_heavy` with deliveries p99 273 ms before, 84 ms after;
   `mostly_seen` with deliveries p99 48 ms before, 19 ms after; no regression with no deliveries
   running. Those batches also miss the 10 ms budget.
2. **RSS.** The app alone takes 629-804 MB with glibc's default arenas against 300 MB, and 132-135 MB
   with `MALLOC_ARENA_MAX=2`. Options: (a) set `MALLOC_ARENA_MAX=2` in `docs/polyzing.service`,
   the Dockerfile and the self-hosting guide, (b) switch the allocator (a new dependency),
   (c) raise the budget. **Decided: (a), applied.** `MALLOC_ARENA_MAX=2` is set in
   `docs/polyzing.service`, the Dockerfile's runtime stage and `docker-compose.example.yml`,
   and explained in `docs/self-hosting.md` ("Memory"). The RSS row above still records the
   default allocator's MISS.
3. **RPC volume.** The modelled JSON traffic is 2,195 MB/day against about 1 GB; the live S1 logs
   alone are about 1.1 GB at 11 logs/s. Options: (a) raise the budget to about 2.2 GB/day,
   (b) open a unit so sweeps skip blocks whose logs arrived live, which saves about 930 MB,
   (c) record a real `newHeads` notification to replace the head-size assumption.
4. **Backup commit gap.** The 2 s bound in `u39_bench_backup` is U39's own, since none is
   written down. Measured gaps were 326-485 ms with the end of the backup counted (482 ms in
   the run that reads the last commit and the longest gap under one lock), and 424-1,047 ms in
   earlier runs that did not count the end. The bound covers only the backup's own run: a stall
   still open when the backup returns counts only up to that moment, so a long stall that begins
   during a short backup can pass. Confirm the bound or give one.
5. **WAL size after a clean stop.** Should a clean stop run a checkpoint? About 650 MB of WAL was
   left after 22,000 alerts. **Decided: yes (U61).** On a clean stop (SIGTERM, SIGINT, or the
   stop before an exit 75 restart while the writer still runs) the writer runs one
   `wal_checkpoint(TRUNCATE)` after its last commit and logs the outcome once. It waits at most
   500 ms for a reader or another lock holder, does not start once it is 1 s before the 10 s
   shutdown limit and is interrupted from then on if it runs. The writer publishes its last commit
   before the checkpoint, so the web's close grace runs alongside it. A checkpoint that is busy,
   cut short or fails leaves the WAL in place, and the next start recovers from it.
6. **Bursts under load.** At load 7-8 a third of a 2,000 burst was answered 503. Is a burst
   that the app spreads with 503 and `Retry-After` within the budget?
