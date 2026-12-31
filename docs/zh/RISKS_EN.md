# Risk Register — Large-Scale AIC Issuance Scenarios

> Identified: 2026-08-20. Risk assessment for the memory-is-truth engine (`engine` package + `recordbuffer`) under large-scale AIC issuance workloads (mass issuance / bulk revocation / high-frequency queries). Kept in sync with `docs/zh/IMPLEMENTATION_PLAN.md` and `docs/zh/NEXT_STEPS.md`.

## Severity Legend

- 🔴 **High risk** — Security, consistency, or hard throughput ceiling. Fix first.
- 🟠 **Medium risk** — Performance degradation at scale, or OOM / slow-path risk under load.
- 🟡 **Low risk** — Ops / observability / capacity planning gaps.

---

## 🔴 R1 — DA nonce single-row writes (AIC-specific write amplification)

**Location:** `engine/writes.go` `StoreDANonce` / `ConsumeNonce`

Every AIC issuance consumes one DelegationAuthorization nonce. `StoreDANonce` enqueues a single-row INSERT into the serial writer channel (`writerCh`), **bypassing the batch write pipeline**. At 7K–11K TPS issuance that is 7K single-row DB writes per second, all serialized behind a single worker — a hidden bottleneck growing linearly with issuance rate.

**Fix:** Route DA nonce storage through the RecordBuffer batch path (WAL-protected batch upsert), or merge distinct nonces into periodic batch writes.

**Status: ✅ Fixed (2026-08-20)** — `RecordBuffer` changed to a tagged `Item` pipeline (`KindCert` / `KindDANonce`); `StoreDANonce` writes nonces to WAL, and batch flush persists them via the new `db.BulkStoreDANonces` multi-row INSERT. Tests: `TestBulkStoreDANonces`, `TestRecordBufferAddDANonceSyncPersistsBatch`, `TestStoreDANonceBatchConvergence`.

## 🔴 R2 — DA nonce crash window (replayable vulnerability)

**Location:** `engine/writes.go` `StoreDANonce` + `engine/load.go`

Memory is truth: the DA nonce is marked used in the in-memory `NonceSet` first, then queued for async persistence. If the process crashes between the memory mark and enqueue → nonce lost after restart → the same DA signature can be replayed to issue a second AIC. The `da_nonces` table is the eventual persistence target but is unprotected during this window.

**Fix:** Persist (or WAL fsync) before the nonce becomes memory-authoritative, or force WAL fsync before confirming each AIC issuance.

**Status: ✅ Fixed (2026-08-20)** — `RecordBuffer.AddDANonceSync` synchronously fsyncs the WAL before returning; without WAL, `StoreDANonce` falls back to synchronous DB persistence. The nonce is persisted before issuance confirmation; restart recovery replays from WAL into the `da_nonces` table + memory. Tests: `TestStoreDANonceWALCrashRecovery` (kill -9 child process), `TestStoreDANonceNoWALFallbackSync`, `TestRecordBufferDANonceWALReplay`.

**Updated (2026-08-27)** — WAL-less (non-file backend: PostgreSQL/MySQL) `StoreDANonce` now buffers the nonce through the batch write pipeline (`RecordBuffer.AddDANonce` → `BulkStoreDANonces`) instead of a synchronous single-row INSERT per request. The old path was the AIC per-request throughput wall (~3,200 certs/s ceiling, all WAL fsync per nonce). Memory remains authoritative for replay checks immediately; the backend `da_nonces` table converges on the next bulk flush. The unflushed crash window on WAL-less backends is now an **accepted tradeoff** (documented on `StoreDANonce` and `AddDANonce`) — a crash before the flush can drop unpersisted nonces, allowing a replayed DA signature until the DB converges again. WAL-enabled backends keep full crash safety. Tests: `TestStoreDANonceNoWALBatchAndReplay`, `TestDANonceNoWALBatchConvergence`, `TestRecordBufferAddDANonceNoWALBatches`.

## 🔴 R3 — Bulk revocation as N serial UPDATEs

**Location:** `engine/writes.go` `RevokeCertsBatch` / `RevokeCertsByPrincipalUid` / `RevokeCertsBySubCA`

Bulk revocation of N certificates executes N UPDATEs one by one inside a single writer goroutine. Revoking 100K certificates ≈ 100K serial UPDATEs (~1ms each → ~100 seconds). The memory flip is already fast under a single lock; DB convergence becomes the bottleneck.

**Fix:** Persist each bulk revocation with a single batch statement (`UPDATE ... CASE WHEN` / temp-table JOIN / multi-row VALUES), preserving the writer's ordering guarantees.

**Status: ✅ Fixed (2026-08-20)** — Added `db.BulkRevokeCertificates`: per ~199-row chunk, one `UPDATE ... revoke_reason=CASE ... WHERE (...) AND status='V'` (CASE expression carries per-row reason); `Engine.RevokeCertsBatch` now calls it instead of N serial UPDATEs. Tests: `TestBulkRevokeCertificates` (300 rows across 2 chunks, per-row reason, idempotent rerun), `TestRevokeCertsBatchBulkConvergence`.

---

## 🟠 R4 — Single write pipeline is a hard ceiling

**Location:** `engine/engine.go` `writerCh` + `recordbuffer.RecordBuffer`

A single RecordBuffer (single drain goroutine + single flush mutex) + a single writer goroutine serialize all persistence. Measured 7K–11K TPS is near the limit; going beyond requires scaling the write path.

**Fix:** Shard the write pipeline (multi-worker partitioned by key) or increase writer concurrency while preserving ordered semantics.

**Status: ✅ Fixed (2026-08-20)** — Backend writers changed to a sharded pool (`EngineOptions.WriteWorkers`, default 4). Operations are routed via `writerShardForKey` (FNV-1a hash): same-key operations (nonce Store→Consume, certificate issue→revoke, sub-CA re-insert) stay ordered within a single goroutine; different keys run in parallel. `FlushAll` sets a barrier across all shards. Ordering guarantees of `RevokeCertsBatch`/`FlushAll` preserved (flush INSERTs first; bulk operations are idempotent). Tests: `TestWriterShardForKeyStable`, `TestShardedWriterNonceOrdering`, `TestShardedWriterAllShardsActive`, `TestRevokeCertsBatchOrderingAcrossShards`. Certificate bulk insertion remains on the RecordBuffer batch path (SQLite's single-writer lock makes parallel flushes counterproductive).

## 🟠 R5 — Single certificate-index lock

**Location:** `engine/cert_index.go` `CertIndex` / `certIndexShard`

All inserts and revocations took the single `CertIndex.mu` write lock; each lock hold does 5–6 map writes + a heap push. Under 50K+ TPS the write lock serializes issuance.

**Fix:** shard the index by CA (or by key hash) with per-shard locks.

**Status: ✅ FIXED (2026-12-31, verified against existing implementation)** — `CertIndex` now has 16 independently locked shards (`certIndexShards`) selected by FNV-1a hash of `ca_name+serial`. Each record's primary/secondary map entries and eviction heap live in its owning shard, so point insert/get/revoke lock one shard only; cross-shard secondary queries scan and merge. Global `count` / `residentBytes` budgets use atomics. Tests: `TestCertIndexShardedLayout`, `TestCertIndexShardedConcurrentPuts`; `-race` CI covers concurrent index access.

## 🟠 R6 — Full result materialization + unbounded sorting

**Location:** `engine/cert_index.go` `filterSortedSetPage` + `getBySPKI` / `getByUid` / `getByAgent`

Queries originally returned the entire matching set sorted O(n log n). 100K certificates for one principal = full copy + sort per query, blocking the calling goroutine.

**Fix:** Paginate high-cardinality lookups + return caps + cursors.

**Status: ✅ Fixed (2026-08-20)** — Added `CertCursor` (opaque cursor: NotBefore descending + serial descending position); `getBySPKI` / `getByUid` / `getByAgent` now accept `(limit, after)` and paginate via `filterSortedSetPage` — using a bounded min-heap to keep only the best `limit+1` candidates (O(n) scan + O(n log limit) heap operations, materializing only `limit+1` records), returning an exact `hasMore`. `limit<=0` keeps the old full-result contract. Engine-level `GetCertBySPKIHash` / `ListCertsByPrincipalUid` / `ListCertsByAgentID` expose the same signature (recs, next cursor, hasMore, error). Tests: `TestPagedGetCertBySPKIHash` (250 records sharing SPKI, NotBefore-clustered), `TestPagedListCertsByAgentID` (status-filtered), `TestPagedListCertsByPrincipalUid` — all traverse page by page asserting uniqueness + canonical order.

## 🟠 R7 — Slow startup rebuild at scale

**Location:** `engine/load.go` (paginated 1000/step, parallel per-page index ingestion, bulk revoked-window rebuild)

Loading 1M certs = 1000 page queries + 1M index inserts. Startup previously processed each page row-by-row sequentially and inserted revoked records with per-record sorted-slice insertion.

**Fix:** parallel load + progress metrics + optional deferred indexing.

**Status: ✅ FIXED (2026-12-31)** — startup still pages 1000 rows to bound peak memory, now populates the sharded certificate index in parallel (`loadWorkers=4` for pages >=256), collects revoked records and inserts them in one `RevokedSet.putAll` sort/merge pass (avoids O(n²) per-row order-slice insertion), logs progress every 100k certs (`engine: rebuild progress`) and the final duration (`engine: full rebuild complete`). `Loading()` remains true until the rebuild completes. Tests: `TestEngineRebuildPaginated` (1100 rows incl. revoked metadata), `TestEngineRebuildAICPagination`, `TestCertIndexShardedConcurrentPuts`; `-race` CI. Deferred secondary indexing remains an optional future optimization for >1M rows.

## 🟡 R8 — No byte budget for memory residency

**Location:** `engine/options.go` `MaxCerts` (by count, default 200K)

Each resident `CertRecord` includes cert_der (1–4KB) + AIC JSON + 5 secondary-index pointers ≈ 200K records exceed 1GB. Eviction considers only NotAfter, not access heat — long-lived active AICs stay resident forever.

**Fix:** Byte budget / per-CA caps + hot/warm tiering.

**Status: ✅ Fixed (2026-08-20)** — Added `EngineOptions.MaxResidentBytes` (default 2 GiB), enforced together with `MaxCerts` in `CertIndex.insertIfAbsent`: when the resident byte estimate (base overhead + cert_der + string fields, maintained as `CertIndex.residentBytes` on put/remove/evict) exceeds budget, expired certificates are evicted first; otherwise `IssueCert` returns `ErrBackpressure`. AIC extensions are accounted the same way (`AICIndex.residentBytes`). Both exposed via `CertIndex.ResidentBytes()` / `AICIndex.ResidentBytes()` and the `CertResidentBytes` / `AICResidentBytes` metrics. Tests: `TestByteBudgetRejectsOversizedInsert`, `TestByteBudgetEvictsExpiredFirst`, `TestAICResidentBytes`.

## 🟡 R9 — Unbounded growth of aic_extensions table

**Location:** `engine/engine.go` janitor + `engine/load.go` AIC pagination

One record per AIC; the janitor cleans only nonces and certificates, not AIC extensions belonging to expired certificates → unbounded table growth slowing every startup.

**Fix:** Janitor cleans AIC extensions whose certificates have left the hot window.

**Status: ✅ Fixed (2026-08-20)** — `CertIndex.evictExpired` now returns the `(ca, serial)` keys of evicted certificates; the janitor cascades to the new `AICIndex.removeByCert` (deleting from the byCert / byAgent / byUid maps) and queues `db.DeleteAICExtension`, using the same shard key as `UpsertAICExtension` (`ca/serial`) so deletes order after inserts / same-serial re-issuance. AIC rows for hot certificates are retained. Tests: `TestJanitorPrunesAICForEvicted` (memory + backend assertions), `TestJanitorSkipsAICForMissingCert`.

## 🟡 R10 — Missing AIC-specific metrics

**Location:** `engine/engine.go` `Metrics` / `PrometheusMetrics`

Missing: issue/revoke rates, eviction breakdown, AIC index size, resident bytes, pipeline latency histogram, WAL size.

**Fix:** Add gauge/counter/histogram.

**Status: ✅ Fixed (2026-08-20)** — `Metrics` adds `CertIssued` / `CertRevoked` counters (wired into `IssueCert` + all 4 revocation paths), `AICPruned` (janitor AIC cleanup), `CertResidentBytes` / `AICResidentBytes` (R8 accounting), `WalBytes` (recordbuffer WAL file size), `FlushDuration` histogram (4 buckets, rendered cumulatively in Prometheus output). `PrometheusMetrics` renders all: `varwof_engine_cert_issued_total`, `varwof_engine_cert_revoked_total`, `varwof_engine_aic_pruned_total`, `varwof_engine_cert_resident_bytes`, `varwof_engine_aic_resident_bytes`, `varwof_engine_wal_bytes`, `varwof_engine_flush_duration_seconds` (histogram). Tests: `TestMetricsCounters`, `TestPrometheusMetricsNewFields`, `TestRevokeCountersBulk`.

---

## Fix Order (confirmed 2026-08-20)

1. ~~R1 + R2 — DA nonce batch pipeline + crash safety~~ ✅ (2026-08-20)
2. ~~R3 — Single-statement bulk UPDATE revocation~~ ✅ (2026-08-20)
3. ~~R4 — Write pipeline sharding / worker pool~~ ✅ (2026-08-20)
4. ~~R6 + R9 — Query pagination + AIC janitor cleanup~~ ✅ (2026-08-20)
5. ~~R8 + R10 — Memory budget + metrics~~ ✅ (2026-08-20)

## 🟡 R11 — RBAC user/Token index consistency wedge (2026-08-27)

Authentication read paths (authByToken / authByBasic / authFromAIC / gateway
delegation) and user/Token management writes all go through the serve wrapper
methods (engine-first, DB-fallback; write-through = persist to DB first, then
refresh/remove the resident row). Two accepted wedges remain:

1. **OOB-create invisibility**: a user/Token created directly in the DB
   (CLI / second instance, bypassing serve) is not resident → that account's
   authentication falls back to the DB (still usable, no feature loss), but does
   not enjoy the memory fast path until the next full restart load.
2. **OOB-delete residue (mirror image of certs)**: a user/Token deleted in the
   DB but still resident keeps authenticating from memory (memory-is-truth) —
   the opposite direction of the cert out-of-band "read falls back and sees DB
   writes". Mitigation: in-tree delete/update/password-rotation all go through
   write-through, keeping memory and backend in step; pure-DB deletions require
   a restart or routing the op through the wrapper.

**Status: 🟡 Accepted trade-off (2026-08-27, reviewed 2026-12-31)** — consistent with the R2
no-WAL stance (memory is authoritative; out-of-band operations degrade to DB
round-trips / restart convergence). Documented in `docs/REQUIREMENTS.md` and the
serve wrapper method comments. Review 2026-12-31: write-through wrappers cover create/delete/password/operator-cert/token paths and engine-first/DB-fallback reads remain as designed; residual OOB-delete requires restart or the wrapper path; no code change. Tested: `TestEngineLoginTokenMemoryAuthoritative`,
`TestEngineOutOfBandUserFallback`, `TestEngineUpdateUserPasswordInvalidatesTokens`,
`TestEngineUserWriteThroughAPI` (serve, race-clean) +
`TestUserTokenLoadAndAuthLookups`, `TestTokenIndexExpiryAndEnabled`,
`TestUserIndexMutations`, `TestTokenIndexLoadPutDelete` (engine).

## 🔴 R12 — Write pipeline blocks forever on a half-open backend connection (2026-08-27)

**Location:** `db/batch.go` / `db/da_nonces.go` / `recordbuffer/record_buffer.go`

When a MySQL connection goes half-open (peer dead/reset), the inner
`bulkInsertChunk→Exec→mysqlConn.readPacket` blocks **forever with no read
deadline** while the flush holds `flushMu` for the whole pass: the drain
goroutine wedges → pending is pinned at maxPending (every request 503) →
`Stop()→FlushAll()` deadlocks on the same lock → graceful shutdown hangs. The
previously documented "MySQL+engine write pipeline collapse: 21GB memory + 
connection reset by peer" is this failure family (the 21GB part was proven via
dmesg to be an OOM kill: `oom-kill bench-smoke anon-rss ~21GB`; the current
build is bounded by the 2GiB `MaxResidentBytes` budget and no longer reproduces it).

**Fix:**
1. `db/db.go`: the mysql branch of `OpenWithDialect` now injects
   `ensureMySQLTimeouts` (adds `timeout=10s&readTimeout=30s&writeTimeout=30s`
   only when absent; skips `@unix(` DSNs); new `ExecContext` (context-aware
   rebind+adapt batch Exec).
2. `db/batch.go` / `db/da_nonces.go`: new `BulkInsertCertRecordsCtx` /
   `BulkStoreDANoncesCtx` plus chunk-level ctx variants; the legacy entries
   delegate to `context.Background()`.
3. `recordbuffer/record_buffer.go`: `flushLocked` / `replayWAL` bulk writes are
   wrapped in `context.WithTimeout(..., flushDBTimeout=2min)` — a half-open
   connection now returns an error after at most 2 minutes and the pass retries
   instead of blocking indefinitely.

**Status: ✅ FIXED (2026-08-27)** — also raised the PG/MySQL bulk chunk from
39 rows to 500 rows per statement (`certChunkSize`; SQLite keeps the 999-variable
bound), cutting write round-trips ~13× and lifting MySQL AIC @100ms from 4,325 to
**6,034 certs/s**. Real-DB verification: MySQL regular @100ms (original crash
scenario) 7,575 certs/s, AIC @100ms 6,034 certs/s, AIC @600ms 4,114/s — all
exit=0 with a full report; PG AIC @600ms 4,054/s (no regression). `-race` green.
New unit tests: `TestEnsureMySQLTimeouts`, `TestBulkInsertCertRecordsCtxCancelled`,
`TestBulkStoreDANoncesCtxCancelled`.

Fix status for each item tracked in `docs/NEXT_STEPS.md` and `docs/zh/NEXT_STEPS.md`.

> **Real-database verification complete (2026-08-20)**: `BulkStoreDANonces` / `BulkRevokeCertificates` dialect branches verified on local PostgreSQL 15 and MariaDB 10.11 — added `TestPGBulkStoreDANonces` / `TestPGBulkRevokeCertificates` / `TestMySQLBulkStoreDANonces` / `TestMySQLBulkRevokeCertificates` (each run creates a fresh database; batch store + duplicate-ignore/idempotent rerun + 32-byte validation + cross-chunk per-row reason). `go test -tags postgres` / `-tags mysql ./...` full suites green.

## 🔴 R13 — Full-buffer DA nonce store thundering-herds onto flushMu (2026-08-27)

**Location:** `recordbuffer/record_buffer.go` (`AddDANonce` / `AddDANonceSync`)

When the record buffer reaches `maxPending`, `AddDANonce` performed a
synchronous `FlushAll()` on every request. `FlushAll` holds `flushMu` for the
entire pass (a bulk insert of **all** pending records, O(backlog)), so once the
buffer filled — sustained AIC load fills it at ~18s with the default 20k
pending — every request goroutine serialized behind the same `flushMu`: the
whole server froze with pending pinned at maxPending. Under the engine bench
this surfaced as a hard throughput collapse: the 40s AIC @100ms run plateaued at
~108k successes (identical to the 20s run) with p99 growing to ~22s and ~2,000
goroutines blocked in `FlushAll`, while the drain goroutine was still mid-flush
of an 85k-record batch.

**Fix:** the synchronous append paths no longer flush themselves. When full,
`waitForCapacity()` signals the drain loop and sleeps on a close-and-replace
broadcast channel (`capacitySignal`) that the drain fires on every flush pass;
all waiters wake at once the moment capacity frees. If the drain cannot free
capacity within `fullWaitTimeout` (5s), `AddDANonce` returns the new
`recordbuffer.ErrBackpressure`, which `Engine.StoreDANonce` normalizes onto
`engine.ErrBackpressure` so the serve caller responds 503 (issuance fails, no
certificate is minted, replay protection is never weakened). This is genuine
backpressure — a full buffer means the backend cannot absorb writes — degraded
gracefully instead of a server-wide deadlock.

**Status: ✅ FIXED (2026-08-27)** — 40s AIC @100ms (MySQL, engine, 2500 agents)
restored from the ~108k plateau to **~163k successes (~4.1k certs/s)**, which is
exactly the sustained MySQL bulk-insert ceiling (~8k records/s incl. DA nonces,
measured: 500-row chunks ≈ 7.3k certs/s standalone); no goroutines block in
`FlushAll` anymore; backpressure surfaces as clean 503s. 20s runs burst to
~5.3k certs/s above the ceiling (buffer absorbs), settling to ~4k/s sustained.
New unit tests: `TestRecordBufferAddDANonceWaitsForCapacity`,
`TestRecordBufferAddDANonceConcurrentWaits`,
`TestRecordBufferAddDANonceBackpressureTimeout`. `-race` green across
`recordbuffer/`/`engine/`/`db/`.
