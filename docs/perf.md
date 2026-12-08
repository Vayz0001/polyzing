# Performance

Measured numbers for the budgets in ARCHITECTURE.md section 19, the benchmarks that produce them,
and the misses that need an owner decision. Every benchmark is an `#[ignore]` test, so ./check
compiles them but never runs them. No budget, constant or production code was changed to make a
number pass.

## How to run

Run one benchmark at a time, in release, on a quiet machine:

```sh
cargo test --release -p polyzing-store-sqlite --test it u39_bench_commit -- --ignored --nocapture --test-threads=1
cargo test --release -p polyzing-store-sqlite --test it u39_bench_backup -- --ignored --nocapture --test-threads=1
cargo test --release -p polyzing-core --test it u39_bench -- --ignored --nocapture --test-threads=1
cargo test --release -p polyzing-sources --test it u39_bench -- --ignored --nocapture --test-threads=1
cargo test --release -p polyzing-e2e --test it u39_bench_ingest -- --ignored --nocapture --test-threads=1
cargo test --release -p polyzing-e2e --test it u39_bench_delivery -- --ignored --nocapture --test-threads=1
cargo test --release -p polyzing --test it u39_bench_latency -- --ignored --nocapture --test-threads=1
cargo test --release -p polyzing --test it u39_bench_memory -- --ignored --nocapture --test-threads=1
```

Each test prints its numbers on lines starting with its name (`commit_256`, `backup_1gb`,
`book_frames`, `eval`, `chain_logs`, `clob_parse`, `rpc_volume`, `ingest`, `db_growth`,
`commit_to_send`, `block_to_commit`, `rss`). Temporary databases go to `TMPDIR`; set
`TMPDIR=/dev/shm` to take the disk out of a number. The backup test needs about 3 GB free there.

Everything runs in-process against loopback fakes. No benchmark touches a live network.

## Method

- Times come from `SystemClock` in whole milliseconds, since clippy bans `Instant::now` outside
  `clock.rs`. Sub-millisecond work is timed over many iterations.
- Percentiles are nearest-rank over every sample.
- The 1-minute load average is recorded before and after each run. The host is shared with
  other builds, so a run whose load was over 2 at either point is marked **noisy**. The misses
  below repeated across three passes at loads from 1 to 27, so noise does not explain them.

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
| Chain logs 500/s | Chain task on tmpfs: median 2,312 logs/s (blocks of 400 S1 logs). On disk: median 279/s | PASS (see note 1) | 1.84 / 1.84 (tmpfs); 1.89 / 1.84 (disk) | `u39_bench_sources::s1_logs_per_second_through_the_chain_task` |
| Ingest 500 events/s | 789 events/s sustained (10,000 single-event posts, 32 clients); 1,956 events/s in batches of 100 | PASS, noisy | 2.46 / 3.53 | `u39_bench_ingest` |
| Bursts of 2,000 | 2,000 posts at once: all 201, answered in 1.04 s | PASS, noisy | 2.46 / 3.53 | `u39_bench_ingest` |
| Book frames 3,000/s on under 1 core | Apply: 3.37 M frames/s (297 ns each, 600 books of 20 levels a side). Parse: 72,897 recorded frames/s (13.7 µs each). Parse and apply together: about 71,000 frames/s on one core | PASS | 1.84 / 1.77 (apply); 1.89 / 1.84 (parse) | `u39_bench_book`, `u39_bench_sources::clob_frames_parsed_per_second_on_one_core` |
| 256-item commit p99 under 10 ms (`synchronous=FULL`, the two queries of 6.7, deliveries running) | Mostly-seen batch (248 facts, 8 alerts): p50 11, p95 14, **p99 17** ms. Alert-heavy batch (128 facts, 128 alerts, 256 delivery rows): p50 56, p95 64, **p99 182** ms. The two queries: p50 1, p99 3-4 ms. Group commit: 1.50-1.51 writer jobs per COMMIT | **MISS**, noisy (see note 2) | 1.50 / 2.67 | `u39_bench_commit` |
| Block time to COMMIT p50 1.2 s, p95 2.0 s | In-process part, log sent to the alert's transition time: p50 1, p95 1, max 3 ms. Upper bound, log sent to the alert seen by a poll: p50 16, p95 49, max 146 ms. With the network part added (log arrival p50 0.83 s, p95 1.28 s, not measured here): about 0.85 s p50 and 1.33 s p95 | PASS (network part excluded, see note 3) | 0.88 / 1.89 | `u39_bench_latency` |
| COMMIT to send start: Discord p95 250 ms | 200 rows over 4 Discord webhooks: p50 16, p95 20, p99 22 ms | PASS, noisy | 3.53 / 0.67 | `u39_bench_delivery` |
| COMMIT to send start: webhook p95 300 ms | 50 rows: p50 16, p95 19, p99 21 ms | PASS, noisy | 3.53 / 0.67 | `u39_bench_delivery` |
| 300 MB RSS at 600 book tokens, 10k rules, 1,000 wallets | Default glibc malloc: the app's share 556 MB (peak 608 MB for the whole process). With `MALLOC_ARENA_MAX=2`: 203 MB (peak 255 MB), noisy | **MISS** with the default allocator (see note 4) | 1.29 / 1.08 (default); 1.08 / 2.60 (`MALLOC_ARENA_MAX=2`) | `u39_bench_memory` |
| DB growth under 50 MB/day at 10k alerts/day | 30 MB per 10,000 alerts with 2 delivery rows each, measured after a checkpoint. Retention is not counted | PASS, noisy | 2.46 / 3.53 | `u39_bench_ingest` |
| About 1 GB/day RPC with S1 on | Estimate 2,129 MB/day: live logs 1,144 + logs fetched again by sweeps and backfills 860 + heads 69 + other calls 54 | **MISS** (see note 5) | 1.89 / 1.84 | `u39_bench_sources::rpc_volume_with_s1_on` |
| 1 GB backup with a bounded commit gap (U06b at full size) | 1.107 GB copied with `VACUUM INTO` in 5.8 s; 1,021 writer commits meanwhile; longest gap between commits 545 ms (bound 2 s); `integrity_check` ok | PASS (the 2 s bound is U39's own) | 0.67 / 1.29 | `u39_bench_backup` |

Not a budget, but measured alongside: 10,000 rules (1,000 wallet trade rules, 8,600 market rules
with a notional `where`, 400 connector rules) build their index in 5 ms, and candidates plus
`where` plus severity run at 5.0 M trade legs/s on one core (load 1.84 / 1.77).

### Commit latency on tmpfs

The same commit benchmark with `TMPDIR=/dev/shm` (no fsync cost), load 2.67 / 2.46, noisy:

| Batch | Alone p50 / p99 | With deliveries p50 / p95 / p99 | Jobs per COMMIT |
|---|---|---|---|
| Mostly seen | 4 / 5 ms | 4 / 8 / 9 ms | 1.33 |
| Alert heavy | 29 / 33 ms | 25 / 182 / 232 ms | 1.26 |

## Notes

1. **Chain logs.** The benchmark runs on U31's rig: fake providers on loopback and a fake
   engine that commits one `seen_facts` row per fact. On disk each of those commits is an
   fsync, which caps the rig near 280 logs/s. The production engine commits a block's facts as
   one batch, so the tmpfs number (2,312/s) is the closer measure of the chain task itself. Both
   include the rig's waits, so they are lower bounds.
2. **256-item commit.** A batch of facts that are mostly already seen is close to the budget
   (on disk p99 10-13 ms alone and 16-18 ms with deliveries; on tmpfs 5-8 ms alone and 9-16 ms
   with deliveries). A batch where every fact
   fires an alert with two delivery rows costs about 50 ms on disk and 29 ms on tmpfs with nothing
   else running, so it is CPU-bound in SQLite (128 alert rows, 256 delivery rows and their
   indexes), not only fsync-bound. With delivery actors running, their claim, mark-sent and
   complete jobs queue on the same writer, and the p99 rises to 180-250 ms on both disk and
   tmpfs. Three passes agree.
3. **Block time to COMMIT.** The fakes are on loopback, so the network part, log arrival after
   block time, is not measured. The architecture's figures for it (p50 0.83 s, p95 1.28 s) are
   added to the in-process numbers; adding two p95 values overstates the combined p95. S1 legs
   never wait for a block close. A followed wallet's S2/S3 group closes on the next head, which
   adds one block time by design and is not measured.
4. **RSS.** The in-process number includes the test harness and the fakes, which run in the same
   process, so the "app's share" is RSS after the load minus RSS before the app started. With
   glibc's default arenas the share ranged from 556 to 911 MB across three passes. With
   `MALLOC_ARENA_MAX=2` it was 202-203 MB in two passes, so most of the excess is freed memory that glibc keeps in
   per-thread arenas rather than live data. Making the rules and wallets through the API took
   209-320 s.
5. **RPC volume.** The calls are counted on the fakes over 30 blocks of 22 S1 logs (about 11
   logs/s with 2 s blocks), and priced at the sizes of the recorded `eth_getLogs` answer: 1,087
   bytes a log in `eth_getLogs`, 1,204 as a live notification. No recorded `newHeads` exists, so
   a head is assumed to be 1,600 bytes and every other call 2,000 bytes. The live logs alone come
   to 1,144 MB a day. The sweeps fetched logs for 25 of the 30 blocks again, which adds 860 MB.
6. **WAL after a clean stop.** After the ingest benchmark the app stopped and left a WAL of about
   640 MB beside a 68 MB database (the store runs with `wal_autocheckpoint=0`). This is not a
   budget.

## Owner questions

1. **256-item commit p99.** On this host an alert-heavy batch misses 10 ms even alone (p99 about
   65 ms on disk, 33 ms on tmpfs), and with deliveries running the p99 is 180-250 ms. A mostly
   seen batch is at 16-18 ms on disk with deliveries and 9-16 ms on tmpfs. Options: (a) keep the budget for
   mostly-seen batches and set a separate one for alert-heavy batches, (b) treat this host's
   network-attached disk as out of profile and measure on local NVMe, (c) open a unit to reduce
   writer work per alert or to give batches priority over delivery jobs.
2. **RSS.** The default allocator gives 556-911 MB against 300 MB; `MALLOC_ARENA_MAX=2` gives
   about 200 MB. Options: (a) set `MALLOC_ARENA_MAX=2` in `docs/polyzing.service`, the Dockerfile
   and the self-hosting guide, (b) switch the allocator (a new dependency), (c) raise the budget.
3. **RPC volume.** The estimate is 2,129 MB/day against about 1 GB; the live S1 logs alone are
   about 1.1 GB at 11 logs/s. Options: (a) raise the budget to about 2.2 GB/day, (b) open a unit
   so sweeps skip blocks whose logs arrived live, which saves about 860 MB, (c) record a real
   `newHeads` notification to replace the head-size assumption.
4. **Backup commit gap.** The 2 s bound in `u39_bench_backup` is U39's own, since none is
   written down. Measured gaps were 424-1,047 ms. Confirm the bound or give one.
5. **WAL size after a clean stop.** Should a clean stop run a checkpoint? About 640 MB of WAL was
   left after 22,000 alerts.
