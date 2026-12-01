# Security Policy & Threat Model

## 1. System Boundary & Threat Model (`T0` – `T3`)

A-NIDS Canonical Events separates **Layer 1 (Forensic Native Archive)** from **Layer 2 (Canonical Normalization, Validation, Feature Extraction & Interchange)**. Security guarantees are defined explicitly against four adversary/operational tiers:

| Tier | Adversary / Operational Capability | Enforced Guarantees | Explicit Out-of-Scope Boundaries |
| :--- | :--- | :--- | :--- |
| **T0 — Benign Operational Drift & High-Rate Bursts** | Small NTP clock drift between sensors and the archive/normalizer, microsecond/sub-microsecond alert or socket bursts (`GRO/LRO`), non-canonical IPv6 representations, mixed-case/trailing-dot DNS/SNI names, cumulative Suricata drop counters. | Bounded sensor clock-skew normalization with explicit telemetry (`ClockSkewAdjusted` / `ClockSkewMilliseconds`), collision-free `v2` fallback event identities, RFC 5952 IP canonicalization, and deterministic contract validation. | Severe clock corruption exceeding configured skew bounds is quarantined rather than masked. |
| **T1 — Local Disk Write Access Without Secret Key** | Read/write/delete access to `archive.ndjson`, `.anchor`, `.tmp`, `.purge-journal`, or local symlinks/junctions, **without** access to the external HMAC signing key or isolated checkpoint witness. | Keyed `HMAC-SHA256` chain verification rejects record tampering, middle deletion, reordering, unchained legacy downgrade (`ChainHash = null`), and forged `.anchor` / `.purge-journal` files; symlink/reparse-point targets are rejected. Tail truncation is detected when `IArchiveCheckpointStore` resides on an isolated trust domain. | If no external checkpoint witness is configured—or if the checkpoint file is stored on the same writable filesystem with identical permissions—whole-file tail truncation to an earlier valid prefix cannot be detected from `archive.ndjson` alone. |
| **T2 — Compromised Sensor / Malicious Network Traffic** | Single compromised `Ingestor` token attempting to spoof another `sensorId` or backdate/future-date `archiveTimestampUtc`; network adversary sending year-`2099` timestamps, spoofed random source IPs, duplicate-key JSON smuggling, or traffic spikes to poison baselines. | Scoped ingestor tokens (`ArchiveIngestorScope`), server-assigned monotonic archive timestamps, RFC 8259 duplicate-key rejection (including `\uXXXX` escape decoding), bounded watermark skew, `O(1) LRU` entity caps, and Huber-clamped EWMA baselines. | False observations fabricated by a compromised sensor *within its own authorized `sensorId` scope* are cryptographically authentic to that sensor and require cross-sensor correlation to detect. |
| **T3 — Full Host / Root Compromise** | Root/Administrator access on the archive host with ability to read process memory (`HMAC` / `ECDSA` keys) and rewrite local storage simultaneously. | Local symmetric/asymmetric keys in process memory cannot prevent retroactive re-signing on the compromised host unless checkpoints are pushed immediately to an **off-host append-only witness / WORM sink**. | Forward-Secure Sealing (FSPRG key erasure) and payload encryption at rest (`AES-256-GCM`) are deferred outside the current baseline. |

---

## 2. Documented Engineering Trade-Offs

### 2.1 Layer 1 Raw Evidence Preservation vs. Layer 2 Strict JSON Parsing (`NEW-02`)
- **Layer 1 (`INativeArchive.Append`)** intentionally archives raw sensor payloads prior to structural JSON normalization so forensic evidence of broken or adversarial sensor output is preserved with a cryptographic content hash (`RawRecordHash`).
- **Layer 2 (`NativeArchiveEntry.ParsePayload` & `CanonicalNormalizationPipeline`)** enforces strict RFC 8259 parsing (`MaxDepth = 32`, no comments/trailing commas, and strict rejection of duplicate object keys after decoding `\uXXXX` escapes via `DuplicateJsonPropertyException`) so parser-differential smuggling never enters `IdempotentEventStore`, `StatefulFeatureEngine`, or SIEM exports.

### 2.2 Sub-Millisecond Alert & Socket `EventId` Disambiguation, IP Stability & Pre-v1.0 Migration (`PIPE-03`, `NEW-01`)
- When an upstream shipper provides a stable `NativeRecordId`, `EventId` derives deterministically from `(SensorId, SensorEpoch, NativeRecordId, EventType)`.
- Where `NativeRecordId` is absent:
  - `SuricataEveAlertAdapter` derives `SourceRecordId` from `(flow_id, gid, signature_id, rev, tx_id, pcap_cnt, eventTime.UtcTicks)` (`100ns` tick resolution + Suricata rule/transaction/packet discriminators), eliminating sub-millisecond and GRO/LRO burst collisions while remaining whitespace-insensitive.
  - **Explicit Edge-Case Policy (No `tx_id` / `pcap_cnt`):** If a live capture omits both `tx_id` and `pcap_cnt` and two records carry the *exact same* `(flow_id, gid, signature_id, rev, 100ns UtcTicks)` with different JSON content, `IdempotentEventStore` intentionally treats the second record as a conflicting duplicate (`EventConflictException` -> preserved in `Quarantine` with `ConflictsDetected++`, never silently dropped) rather than appending `RawRecordHash` and disabling conflict detection.
  - `EndpointTelemetryAdapter` derives `SourceRecordId` from `(host_id, pid, socket_action, ip_protocol, canonical_src_ip, src_port, canonical_dst_ip, dst_port, eventTime.UtcTicks)`.
  - **IP Canonicalization Stability Contract:** Because `IpAddressNormalizer` outputs (RFC 5952 lowercase compressed IPv6, stripped `%zone`, IPv4-mapped `::ffff:x.y.z.w` collapsed to IPv4) feed into `EndpointTelemetryAdapter` fallback IDs and `StatefulFeatureEngine` entity keys, any future change to `IpAddressNormalizer` formatting rules is a breaking identity change and requires an explicit version bump.
  - **Pre-v1.0 Breaking Change Note:** Prior to hardening, fallback IDs in `SuricataEveAlertAdapter`, `EndpointTelemetryAdapter`, and `SuricataEveFlowAdapter` (without `flow_id`) used `ToUnixTimeMilliseconds()` alone. Replaying pre-hardening test archives lacking `NativeRecordId` intentionally produces the new `100ns` + discriminator `EventId`s (`breaking-by-design` prior to first production release).

### 2.3 Official Normalization Entry Point (`NET-02`)
- `CanonicalNormalizationPipeline` is the official production entry point from Layer 1 to Layer 2: it verifies `NativeArchiveEntry.VerifyIntegrity()`, binds `Time.ArchivedTime`, enforces `ContractValidator.Validate`, and deduplicates via `IdempotentEventStore`.
- `ISensorAdapter.Normalize` is a low-level per-sensor transformation contract intended to be invoked by `CanonicalNormalizationPipeline` (and unit tests).

### 2.4 Clock-Skew Telemetry Export Locations (`PIPE-02`)
When bounded clock-skew normalization activates (`<= 5s` default), `ObservationQuality` records `ClockSkewAdjusted = true` and `ClockSkewMilliseconds`, exported exclusively inside standard vendor/extension containers:
- **OCSF 1.3.0:** `unmapped.anids_extension.clock_skew_adjusted` and `unmapped.anids_extension.clock_skew_ms`.
- **Elastic ECS 8.11.0:** `anids.clock_skew_adjusted` and `anids.clock_skew_ms`.
- **OpenTelemetry Logs 1.0.0:** `Attributes["anids.clock_skew_adjusted"]` and (when present) `Attributes["anids.clock_skew_ms"]`.

### 2.5 Keyed Archive Sidecar Metadata (`.meta`) & Pre-v1.0 Compatibility (`SEC-01`, `SEC-02`)
- Keyed archives (`HmacSha256ArchiveChainSigner`) enforce `AllowUnchainedLegacyRecords = false` and persist a domain-separated signed `.meta` sidecar (`anids-meta-v1`) binding `ArchiveStreamId` (a random 128-bit ID independent of filesystem path) and `CurrentPurgeGeneration` to `.anchor` (`anids-anchor-v1`) and `.purge-journal` (`anids-purge-journal-v1`).
- **Pre-v1.0 Breaking Change Note:** Pre-hardening HMAC test archives written without a `.meta` sidecar or with unsigned `.anchor` files are intentionally rejected (`breaking-by-design` prior to v1.0 production release). Unkeyed `Sha256ArchiveChainSigner` retains legacy compatibility for pre-chain migration tests.

### 2.6 Byte-Layer Sanitization, Streaming Lateness & Health Propagation Semantics (`NET-01`, `PIPE-01`, `DET-01/02`)
- **Byte Accounting (`NET-01`):** When `L3Bytes < L4PayloadBytes` (including under `Truncated = true`), `MissingReasonNormalizer` preserves the observed `L3Bytes` and nullifies the inflated `L4PayloadBytes` without quarantining the event:
  - `MissingReasons["l4_payload_bytes"] = inconsistent_source` (and `CaptureDegraded = true`) when `missed_bytes > 0` (capture-loss TCP sequence gaps).
  - `MissingReasons["l4_payload_bytes"] = inconsistent_source_no_capture_loss` when `missed_bytes == 0` or absent (e.g., bad TCP checksum / NIC offload anomalies).
- **Late-Event Side Output (`BoundedLatenessRouter`):** Events classified `TooLateRouted` are routed to the bounded in-memory `LateEventStream` (`MaxLateEvents = 10,000` default; FIFO eviction increments `DroppedLateCount` if undrained). This affects only real-time sliding-window gating and **never** drops events from `IdempotentEventStore` or OCSF/ECS/OTel exports.
- **Future Watermark Guard (`PIPE-01`):** `MaxFutureClockSkew` is **enabled by default (`5 minutes`)** against `TimeProvider` / `IngestTime`; historical replays (e.g., 2017 logs ingested in 2026) sit in the past relative to `IngestTime` and are unaffected.
- **Sensor Health Propagation (`DET-01/02`):** `SensorHealthStateTracker` is monotonic OR-only — it raises `CaptureDegraded = true` during active sensor degradation windows and **never** clears per-record `CaptureDegraded = true` set by `missed_bytes > 0`.

### 2.7 Explicit UTC / Timezone Offset Requirement for String Timestamps
- String timestamps parsed by `JsonHelper` (e.g., Suricata `timestamp` or endpoint `event_time`) **must** include an explicit UTC designator (`Z`) or numeric timezone offset (e.g., `+0000`, `+02:00`).
- **Intentional Quarantine of Naive Timestamps:** Offset-less ("naive") timestamps (such as `"2019-01-02T03:53:24.798186"`) are **intentionally rejected and routed to `Quarantine`** with an explicit `FormatException` reason rather than guessing local or UTC time. Silently assuming a timezone can shift events by hours across distributed sensors and corrupt cross-sensor correlation and watermark ordering.
- Native Suricata EVE output always includes a timezone offset (e.g., `+0000`); encountering naive timestamps indicates upstream log rewriting or misconfiguration that operators should fix at the source (as clearly surfaced in the quarantine `Reason`).

### 2.8 Cross-Platform Archive Single-Writer Locking (`RES-06` Deferred)
- `AppendOnlyFileNativeArchive` opens the active archive with `FileShare.Read`, which enforces OS-level single-writer exclusion on **Windows** while allowing concurrent readers.
- On **Linux/Unix**, .NET maps `FileShare.Read` to an advisory shared lock (`flock(LOCK_SH)`), which does **not** block a second concurrent writer process. Enforcing cross-process single-writer exclusion on Linux requires an explicit exclusive `.lock` sidecar file (tracked as deferred hardening item **`RES-06`**); until then, Linux deployments must guarantee at most one active writer process per archive file operationally.
