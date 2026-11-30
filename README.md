# A-NIDS Canonical Event Representation & Schema Normalization (C# / .NET 8)

Complete reference implementation of the two-layer A-NIDS Canonical Event Contract (`anids.canonical_event` v1.2.0) in C# (.NET 8).

## Features Implemented

1. **Two-Layer Event Contract & Hardened Layer 1 Storage**
   - `IArchiveStore` (`InMemoryNativeArchive`, `AppendOnlyFileNativeArchive`) accessed strictly via scoped sessions (`OpenSession(ArchiveToken)`) authenticated with **ECDSA NIST P-256** (`EcdsaArchiveTokenIssuer` / `EcdsaArchiveAuthenticator`) and `RoleBasedArchiveAccessPolicy` (`Ingestor`, `Analyst`, `Admin`).
   - Durable NDJSON appends (`Flush(flushToDisk: true)`), torn-tail recovery on reopen, byte-offset `GetByRef` indexing, lazy `StreamAll()`, crash-recoverable journaled `PurgeExpired`, and culture-independent escaped `RawRecordRef`.
   - Tamper-evident hash chaining (`ArchiveChain`) supporting both backward-compatible SHA-256 and keyed **HMAC-SHA256** (`HmacSha256ArchiveChainSigner`) with external key providers (`InMemoryArchiveChainKeyProvider`, `EnvironmentVariableArchiveChainKeyProvider`), key rotation, constant-time verification, and downgrade protection.

2. **Full Sensor Adapter Suite (8 Adapters)**
   - `EarlyFlowSnapshotAdapter` (custom early-flow checkpoints)
   - `ZeekConnAdapter` (`conn.log` — supports both `_log_type: "conn"` and untagged `conn.log` field detection)
   - `SuricataEveFlowAdapter` (Suricata EVE `flow` records with `WireBytes` accounting)
   - `SuricataEveAlertAdapter` (Suricata EVE `alert`)
   - `DnsTransactionAdapter` (Zeek `dns.log` & Suricata EVE `dns` including `answers[]` and query/answer direction)
   - `TlsObservationAdapter` (Zeek `ssl.log`/`tls.log` & Suricata EVE `tls` with normalized TLS versions, array ALPN, and ECH detection)
   - `SensorHealthAdapter` (Suricata `stats.capture.kernel_drops` & Zeek `pkts_dropped`)
   - `EndpointTelemetryAdapter` (process/socket telemetry)
   - *Note:* For non-`conn` Zeek JSON logs (`dns`, `ssl`/`tls`, `stats`), tag records with `_log_type` (e.g. `"_log_type": "dns"`). String timestamps must include an explicit UTC (`Z`) or timezone offset; numeric Unix epoch timestamps are parsed with `decimal` precision.

3. **Resilient Normalization Pipeline & Validation**
   - `CanonicalNormalizationPipeline` verifies archive chain & record integrity before replay, parses JSON once per entry, rejects ambiguous multi-adapter matches, and quarantines non-fatal failures into a bounded `Quarantine` queue (with optional external sink).
   - `ContractValidator` enforces SemVer major version (`1.x`), `CultureInfo.InvariantCulture` parsing, retry-safe `EventId` reconstruction, port ranges (`0..65535`), `Stage`/`IsFinal` consistency, non-null `Payload`, and `ObservedTime >= EventTime`.
   - `IdempotentEventStore` deduplicates retries by `EventId` + `RawRecordHash`, raises `EventConflictException` on hash conflicts, and enforces bounded memory capacity.

4. **Streaming, Correlation & Stateful Processing**
   - `CommunityIdCalculator` (full Community ID v1 spec: TCP/UDP, portless protocols such as GRE, ICMP/ICMPv6 pairs, `ipv6-icmp`/`icmp6`) and `EventCorrelator`.
   - `BoundedLatenessRouter` (thread-safe event-time watermarks, bounded late-event buffer, `DateTimeOffset.MinValue` guard).
   - `StatefulFeatureEngine` with explicit `FeatureEntityGrain` (`Host`, `Flow`, `HostPair`), cross-sensor flow byte deduplication via temporal complete-linkage, time-decayed EWMA baselines, future-clock-skew sweep protection, and separate `SupervisedFeatureView` / `UnsupervisedFeatureView` outputs.

5. **Schema Interoperability (Exporters)**
   - `OcsfMapper` (OCSF v1.3.0: `4001` Network Activity, `4003` DNS Activity, `2004` Detection Finding with `evidences`, `severity_id`, and DNS/TLS/Health payload mappings)
   - `EcsMapper` (ECS v8.11.0: `rule.*`, `dns.*`, `tls.*`, `host.*`, `process.*`, `intrusion_detection` category for alerts, strict L3 `network.bytes`)
   - `OpenTelemetryMapper` (OTel Logs Data Model v1.0.0: `SchemaVersion`, `SeverityNumber`, `network.transport`, `network.protocol.name`, 100ns tick precision, snake_case polymorphic `Body`)

## Build, Run, and Test

```bash
dotnet build AnidsCanonicalEvents.sln
dotnet run --project src/Anids.CanonicalEvents.Demo
dotnet test AnidsCanonicalEvents.sln
```
