# A-NIDS Canonical Event Representation & Schema Normalization (C# / .NET 8)

Complete reference implementation of the two-layer A-NIDS Canonical Event Contract (`anids.canonical_event` v1.0.0) in C# (.NET 8).

## Features Implemented

1. **Two-Layer Event Contract & Persistent Layer 1 Storage**
   - `INativeArchive` with `InMemoryNativeArchive` and `AppendOnlyFileNativeArchive` (NDJSON on disk).
   - SHA-256 tamper-evident hashing, retention policy enforcement (`RetentionPolicy`), role-based access control (`IArchiveAccessPolicy`), and full historical replay.
2. **Full Sensor Adapter Suite**
   - `EarlyFlowSnapshotAdapter` (custom early-flow checkpoints)
   - `ZeekConnAdapter` (`conn.log`)
   - `SuricataEveAlertAdapter` (EVE `alert`)
   - `DnsTransactionAdapter` (Zeek `dns.log` & Suricata EVE `dns`)
   - `TlsObservationAdapter` (Zeek `ssl.log`/`tls.log` & Suricata EVE `tls`)
   - `SensorHealthAdapter` (Zeek/Suricata stats & shipper metrics)
   - `EndpointTelemetryAdapter` (process/socket telemetry)
3. **Streaming & Stateful Processing**
   - `BoundedLatenessRouter` with event-time watermarks, allowed lateness window, and late-event sink routing.
   - `StatefulFeatureEngine` maintaining time-window state, rolling baselines, and separate `SupervisedFeatureView` and `UnsupervisedFeatureView` outputs with validity masks.
4. **Schema Interoperability**
   - `OcsfMapper` (OCSF v1.10.0: `4001` Network Activity, `2004` Detection Finding)
   - `EcsMapper` (Elastic Common Schema: `@timestamp`, `event.created`, `event.ingested`)
   - `OpenTelemetryMapper` (OTel Logs Data Model: `Timestamp`, `ObservedTimestamp`, `Resource`, `InstrumentationScope`, `Attributes`)
5. **Validation, Deduplication & Tests**
   - `ContractValidator`, `IdempotentEventStore`, `CommunityIdCalculator`, `EventCorrelator`, and comprehensive xUnit test suite.

## Build, Run, and Test

```bash
dotnet build AnidsCanonicalEvents.sln
dotnet run --project src/Anids.CanonicalEvents.Demo
dotnet test AnidsCanonicalEvents.sln
```
