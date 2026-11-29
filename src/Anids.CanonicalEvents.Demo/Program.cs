//using System.Text.Json;
//using Anids.CanonicalEvents.Adapters;
//using Anids.CanonicalEvents.Correlation;
//using Anids.CanonicalEvents.Features;
//using Anids.CanonicalEvents.Interchange;
//using Anids.CanonicalEvents.Layer1;
//using Anids.CanonicalEvents.Streaming;
//using Anids.CanonicalEvents.Validation;

//var archivePath = Path.Combine(Path.GetTempPath(), "anids-layer1-demo.ndjson");
//if (File.Exists(archivePath)) File.Delete(archivePath);

//var archive = new AppendOnlyFileNativeArchive(archivePath, new RetentionPolicy(TimeSpan.FromDays(7)));
//var store = new IdempotentEventStore();
//var pipeline = new CanonicalNormalizationPipeline(
//    archive: archive,
//    store: store,
//    adapters:
//    [
//        new EarlyFlowSnapshotAdapter(),
//        new ZeekConnAdapter(),
//        new SuricataEveAlertAdapter(),
//        new DnsTransactionAdapter(),
//        new TlsObservationAdapter(),
//        new SensorHealthAdapter(),
//        new EndpointTelemetryAdapter(),
//        new SuricataEveFlowAdapter()
//    ],
//    producerId: "sensor-01",
//    producerEpoch: "boot-7f2a",
//    communityIdSeed: 0
//);

//var ingestTime = DateTimeOffset.Parse("2026-11-24T00:42:10.280Z");

//// 1. Early flow snapshot + retry
//var earlyEntry = archive.Append(
//    rawJson: """
//    {
//      "native_flow_id": "flow-abc",
//      "event_time": "2026-11-24T00:42:10.250Z",
//      "observed_time": "2026-11-24T00:42:10.255Z",
//      "src_ip": "192.0.2.10",
//      "src_port": 51432,
//      "dst_ip": "198.51.100.20",
//      "dst_port": 443,
//      "ip_protocol": "tcp",
//      "direction": "initiator_to_responder",
//      "initiator_known": true,
//      "packets_seen": 10,
//      "l3_bytes_seen": 1240,
//      "l4_payload_bytes_seen": 810,
//      "stage": "early_10_packets",
//      "snapshot_sequence": 1,
//      "flow_start_time": "2026-11-24T00:42:10.100Z",
//      "last_seen_time": "2026-11-24T00:42:10.250Z",
//      "is_final": false,
//      "app_protocol": "tls"
//    }
//    """,
//    sensorId: "sensor-01", sensorEpoch: "boot-7f2a", sensorProduct: "anids-flow-sensor",
//    sensorVersion: "0.1.0", sensorConfigHash: "sha256:cfg001", observationPoint: "span-uplink-a"
//);

//var (firstInsert, earlyEvent) = pipeline.ProcessArchiveEntry(earlyEntry, ingestTime);
//var (retryInsert, _) = pipeline.ProcessArchiveEntry(earlyEntry, ingestTime.AddSeconds(2));

//// 2. Zeek DNS + TLS + Conn
//var zeekDns = archive.Append(
//    rawJson: """
//    {
//      "_log_type": "dns",
//      "ts": "2026-11-24T00:42:09.900Z",
//      "uid": "C8x9k2Dns01",
//      "id.orig_h": "192.0.2.10",
//      "id.orig_p": 54000,
//      "id.resp_h": "198.51.100.53",
//      "id.resp_p": 53,
//      "proto": "udp",
//      "trans_id": 4211,
//      "query": "example.org",
//      "qtype_name": "A",
//      "rcode_name": "NOERROR",
//      "answers": ["198.51.100.20"]
//    }
//    """,
//    sensorId: "zeek-01", sensorEpoch: "zeek-boot-1", sensorProduct: "zeek",
//    sensorVersion: "6.0.0", sensorConfigHash: "sha256:zeekcfg", observationPoint: "span-uplink-a"
//);
//pipeline.ProcessArchiveEntry(zeekDns, ingestTime);

//var suricataTls = archive.Append(
//    rawJson: """
//    {
//      "event_type": "tls",
//      "timestamp": "2026-11-24T00:42:10.400Z",
//      "flow_id": 9876543210,
//      "src_ip": "192.0.2.10",
//      "src_port": 51432,
//      "dest_ip": "198.51.100.20",
//      "dest_port": 443,
//      "proto": "TCP",
//      "tls": { "version": "TLS 1.3", "sni": "example.org", "alpn": "h2", "ja4": "t13d1516h2_8daaf6152771_e5627efa2ab1" }
//    }
//    """,
//    sensorId: "suricata-01", sensorEpoch: "suri-boot-1", sensorProduct: "suricata",
//    sensorVersion: "8.0.0", sensorConfigHash: "sha256:suricfg", observationPoint: "span-uplink-a"
//);
//pipeline.ProcessArchiveEntry(suricataTls, ingestTime);

//var endpointEv = archive.Append(
//    rawJson: """
//    {
//      "timestamp": "2026-11-24T00:42:10.120Z",
//      "host_id": "workstation-42",
//      "pid": 4812,
//      "process_name": "curl.exe",
//      "src_ip": "192.0.2.10",
//      "src_port": 51432,
//      "dst_ip": "198.51.100.20",
//      "dst_port": 443,
//      "ip_protocol": "tcp",
//      "socket_action": "connect"
//    }
//    """,
//    sensorId: "edr-42", sensorEpoch: "host-boot-9", sensorProduct: "endpoint-agent",
//    sensorVersion: "2.3.0", sensorConfigHash: "sha256:edrcfg", observationPoint: "span-uplink-a"
//);
//pipeline.ProcessArchiveEntry(endpointEv, ingestTime);

//Console.WriteLine($"First insert: {firstInsert} | Retry insert: {retryInsert} | Duplicates dropped: {store.DuplicateRetriesDropped}");
//Console.WriteLine($"Persistent NDJSON archive count: {archive.ReplayAll().Count} ({archivePath})");

//Console.WriteLine("\n--- Safe Cross-Sensor Correlation ---");
//foreach (var (key, group) in EventCorrelator.GroupBySafeCorrelationKey(store.GetAll(), TimeSpan.FromSeconds(60)))
//{
//    Console.WriteLine($"{key} => [{string.Join(", ", group.Select(e => $"{e.EventType}({e.Source.SensorId})"))}]");
//}

//Console.WriteLine("\n--- Streaming Watermark & Stateful Feature Engine ---");
//var router = new BoundedLatenessRouter(TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(10));
//var featureEngine = new StatefulFeatureEngine(TimeSpan.FromMinutes(5));
//foreach (var ev in store.GetAll())
//{
//    var decision = router.Evaluate(ev);
//    var (sup, unsup) = featureEngine.UpdateAndExtract(ev);
//    Console.WriteLine($"{ev.EventType,-16} | {decision.Disposition,-13} | sup=[{string.Join(",", sup.ImputedValues)}] | baselineBytes={featureEngine.CurrentBaselineMeanBytes:F1}");
//}

//Console.WriteLine("\n--- ECS & OpenTelemetry Export (First Event) ---");
//var pretty = new JsonSerializerOptions { WriteIndented = true };
//Console.WriteLine(JsonSerializer.Serialize(EcsMapper.ToEcsDocument(earlyEvent), pretty));
//Console.WriteLine(JsonSerializer.Serialize(OpenTelemetryMapper.ToOtelLogRecord(earlyEvent), pretty));

//using System.Text.Json;
//using Anids.CanonicalEvents.Adapters;
//using Anids.CanonicalEvents.Correlation;
//using Anids.CanonicalEvents.Features;
//using Anids.CanonicalEvents.Interchange;
//using Anids.CanonicalEvents.Layer1;
//using Anids.CanonicalEvents.Streaming;
//using Anids.CanonicalEvents.Validation;

//var baseDir = AppContext.BaseDirectory;
//var archivePath = Path.Combine(Path.GetTempPath(), "anids-layer1-demo.ndjson");
//foreach (var p in new[] { archivePath, archivePath + ".anchor", archivePath + ".tmp", archivePath + ".anchor.tmp" })
//{
//    if (File.Exists(p)) File.Delete(p);
//}

//// 1. Determine input sensor files from CLI args, or create realistic sample sensor files to test with
//var inputFiles = args.Length > 0
//    ? args.Select(p => new SensorFileInput(
//        FilePath: p,
//        SensorId: InferSensorId(p),
//        SensorEpoch: "epoch-live-1",
//        SensorProduct: InferSensorProduct(p),
//        SensorVersion: "1.0.0",
//        SensorConfigHash: "sha256:live-cfg",
//        ObservationPoint: "span-uplink-a"
//      )).ToList()
//    : CreateSampleSensorFiles(Path.Combine(baseDir, "sample-sensor-logs"));

//var archive = new AppendOnlyFileNativeArchive(archivePath, new RetentionPolicy(TimeSpan.FromDays(7)));
//var store = new IdempotentEventStore();
//var pipeline = new CanonicalNormalizationPipeline(
//    archive: archive,
//    store: store,
//    adapters:
//    [
//        new EarlyFlowSnapshotAdapter(),
//        new ZeekConnAdapter(),
//        new SuricataEveAlertAdapter(),
//        new DnsTransactionAdapter(),
//        new TlsObservationAdapter(),
//        new SensorHealthAdapter(),
//        new EndpointTelemetryAdapter(),
//        new SuricataEveFlowAdapter()
//    ],
//    producerId: "anids-normalizer-01",
//    producerEpoch: "epoch-1",
//    communityIdSeed: 0
//);

//var ingestTime = DateTimeOffset.UtcNow;
//var totalLinesRead = 0;
//var skippedBlankLines = 0;
//var appendErrors = 0;

//foreach (var fileInput in inputFiles)
//{
//    if (!File.Exists(fileInput.FilePath))
//    {
//        Console.WriteLine($"[WARN] File not found: {fileInput.FilePath}");
//        continue;
//    }

//    Console.WriteLine($"Reading sensor file: {fileInput.FilePath} (product={fileInput.SensorProduct})");

//    foreach (var rawLine in File.ReadLines(fileInput.FilePath))
//    {
//        if (string.IsNullOrWhiteSpace(rawLine))
//        {
//            skippedBlankLines++;
//            continue;
//        }

//        totalLinesRead++;
//        try
//        {
//            var entry = archive.Append(
//                rawJson: rawLine.Trim(),
//                sensorId: fileInput.SensorId,
//                sensorEpoch: fileInput.SensorEpoch,
//                sensorProduct: fileInput.SensorProduct,
//                sensorVersion: fileInput.SensorVersion,
//                sensorConfigHash: fileInput.SensorConfigHash,
//                observationPoint: fileInput.ObservationPoint
//            );

//            if (!pipeline.TryProcessArchiveEntry(entry, out var outcome, ingestTime))
//            {
//                var latestQuarantine = pipeline.Quarantine[^1];
//                Console.WriteLine($"[QUARANTINE] Line {totalLinesRead} ({latestQuarantine.RawRecordRef}) => {latestQuarantine.ErrorType}: {latestQuarantine.Reason}");
//            }
//            else if (!outcome.Inserted)
//            {
//                Console.WriteLine($"[DEDUP] Duplicate event skipped: {outcome.Event.EventId}");
//            }
//        }
//        catch (Exception ex)
//        {
//            appendErrors++;
//            Console.WriteLine($"[ERROR] Line {totalLinesRead} in '{Path.GetFileName(fileInput.FilePath)}' failed during archive append: {ex.Message}");
//        }
//    }
//}

//var chainResult = archive.VerifyChain();
//Console.WriteLine($"\nSummary => Lines read: {totalLinesRead} | Blank skipped: {skippedBlankLines} | Unique events: {store.GetAll().Count} | Duplicates dropped: {store.DuplicateRetriesDropped} | Quarantined: {pipeline.Quarantine.Count} | Append errors: {appendErrors}");
//Console.WriteLine($"Layer 1 NDJSON archive count: {archive.ReplayAll().Count} ({archivePath}) | Chain valid: {chainResult.IsValid} (chained={chainResult.ChainedEntries})");

//if (pipeline.Quarantine.Count > 0)
//{
//    Console.WriteLine("\n--- Quarantined Records ---");
//    foreach (var q in pipeline.Quarantine)
//    {
//        Console.WriteLine($"{q.RawRecordRef} | {q.SensorProduct} | {q.ErrorType} | {q.Reason}");
//    }
//}

//Console.WriteLine("\n--- Safe Cross-Sensor Correlation ---");
//foreach (var (key, group) in EventCorrelator.GroupBySafeCorrelationKey(store.GetAll(), TimeSpan.FromSeconds(60)))
//{
//    Console.WriteLine($"{key} => [{string.Join(", ", group.Select(e => $"{e.EventType}({e.Source.SensorId})"))}]");
//}

//Console.WriteLine("\n--- Streaming Watermark & Stateful Feature Engine ---");
//var router = new BoundedLatenessRouter(TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(10));
//var featureEngine = new StatefulFeatureEngine(TimeSpan.FromMinutes(5));
//foreach (var ev in store.GetAll())
//{
//    var decision = router.Evaluate(ev);
//    var (sup, unsup) = featureEngine.UpdateAndExtract(ev);
//    Console.WriteLine($"{ev.EventType,-16} | {decision.Disposition,-13} | sup=[{string.Join(",", sup.ImputedValues)}] | unsupDelta={unsup.RawOrBaselineDeltaValues[0]?.ToString("F1") ?? "null"}({unsup.ValidityReasons[0]})");
//}

////var allEvents = store.GetAll();
////if (allEvents.Count > 0)
////{
////    var sampleEvent = allEvents[0];
////    var pretty = new JsonSerializerOptions { WriteIndented = true };
////    Console.WriteLine("\n--- ECS Export (First Normalized Event) ---");
////    Console.WriteLine(JsonSerializer.Serialize(EcsMapper.ToEcsDocument(sampleEvent), pretty));
////    Console.WriteLine("\n--- OpenTelemetry Export (First Normalized Event) ---");
////    Console.WriteLine(JsonSerializer.Serialize(OpenTelemetryMapper.ToOtelLogRecord(sampleEvent), pretty));
////}

//var allEvents = store.GetAll();
//if (allEvents.Count > 0)
//{
//    var sampleEvent = allEvents[0];
//    var pretty = new JsonSerializerOptions { WriteIndented = true };

//    var flowSnapshotEvent = allEvents.FirstOrDefault(e => e.EventType == Anids.CanonicalEvents.Contracts.EventType.flow_snapshot) ?? sampleEvent;

//    Console.WriteLine("\n--- Canonical Event Export (Raw Canonical Contract) ---");
//    Console.WriteLine(flowSnapshotEvent.ToJson());

//    Console.WriteLine("\n--- ECS Export (First Normalized Event) ---");
//    Console.WriteLine(JsonSerializer.Serialize(EcsMapper.ToEcsDocument(sampleEvent), pretty));
//    Console.WriteLine("\n--- OpenTelemetry Export (First Normalized Event) ---");
//    Console.WriteLine(JsonSerializer.Serialize(OpenTelemetryMapper.ToOtelLogRecord(sampleEvent), pretty));
//}
//static string InferSensorProduct(string filePath)
//{
//    var name = Path.GetFileName(filePath).ToLowerInvariant();
//    if (name.Contains("zeek")) return "zeek";
//    if (name.Contains("suricata") || name.Contains("eve")) return "suricata";
//    if (name.Contains("endpoint") || name.Contains("edr")) return "endpoint-agent";
//    if (name.Contains("flow")) return "anids-flow-sensor";
//    return "suricata";
//}

//static string InferSensorId(string filePath) =>
//    Path.GetFileNameWithoutExtension(filePath).ToLowerInvariant();

//static List<SensorFileInput> CreateSampleSensorFiles(string dir)
//{
//    Directory.CreateDirectory(dir);

//    var evePath = Path.Combine(dir, "suricata-eve.ndjson");
//    File.WriteAllLines(evePath,
//    [
//        """{"timestamp":"2026-11-24T00:42:10.400Z","flow_id":9876543210,"event_type":"tls","src_ip":"192.0.2.10","src_port":51432,"dest_ip":"198.51.100.20","dest_port":443,"proto":"TCP","tls":{"version":"TLS 1.3","sni":"example.org","alpn":"h2","ja4":"t13d1516h2_8daaf6152771_e5627efa2ab1"}}""",
//        """{"timestamp":"2026-11-24T00:42:11.100Z","flow_id":9876543210,"event_type":"alert","src_ip":"192.0.2.10","src_port":51432,"dest_ip":"198.51.100.20","dest_port":443,"proto":"TCP","app_proto":"tls","alert":{"signature_id":2028000,"signature":"ET POLICY Suspicious TLS Handshake","category":"Potentially Bad Traffic","severity":2,"rev":1}}""",
//        """{"timestamp":"2026-11-24T00:42:12.000Z","flow_id":9876543210,"event_type":"flow","src_ip":"192.0.2.10","src_port":51432,"dest_ip":"198.51.100.20","dest_port":443,"proto":"TCP","app_proto":"tls","flow":{"pkts_toserver":14,"pkts_toclient":12,"bytes_toserver":1850,"bytes_toclient":4920,"age":1.8,"state":"established"}}"""
//    ]);

//    var zeekPath = Path.Combine(dir, "zeek-dns.ndjson");
//    File.WriteAllLines(zeekPath,
//    [
//        """{"_log_type":"dns","ts":"2026-11-24T00:42:09.900Z","uid":"C8x9k2Dns01","id.orig_h":"192.0.2.10","id.orig_p":54000,"id.resp_h":"198.51.100.53","id.resp_p":53,"proto":"udp","trans_id":4211,"query":"example.org","qtype_name":"A","rcode_name":"NOERROR","answers":["198.51.100.20"]}"""
//    ]);

//    var flowPath = Path.Combine(dir, "anids-flow-sensor.ndjson");
//    File.WriteAllLines(flowPath,
//    [
//        """{"native_flow_id":"flow-abc","event_time":"2026-11-24T00:42:10.250Z","observed_time":"2026-11-24T00:42:10.255Z","src_ip":"192.0.2.10","src_port":51432,"dst_ip":"198.51.100.20","dst_port":443,"ip_protocol":"tcp","direction":"initiator_to_responder","initiator_known":true,"packets_seen":10,"l3_bytes_seen":1240,"l4_payload_bytes_seen":810,"stage":"early_10_packets","snapshot_sequence":1,"flow_start_time":"2026-11-24T00:42:10.100Z","last_seen_time":"2026-11-24T00:42:10.250Z","is_final":false,"app_protocol":"tls"}"""
//    ]);

//    var endpointPath = Path.Combine(dir, "endpoint-agent.ndjson");
//    File.WriteAllLines(endpointPath,
//    [
//        """{"timestamp":"2026-11-24T00:42:10.120Z","host_id":"workstation-42","pid":4812,"process_name":"curl.exe","src_ip":"192.0.2.10","src_port":51432,"dst_ip":"198.51.100.20","dst_port":443,"ip_protocol":"tcp","socket_action":"connect"}"""
//    ]);

//    return
//    [
//        new SensorFileInput(evePath, "suricata-01", "suri-boot-1", "suricata", "8.0.0", "sha256:suricfg", "span-uplink-a"),
//        new SensorFileInput(zeekPath, "zeek-01", "zeek-boot-1", "zeek", "6.0.0", "sha256:zeekcfg", "span-uplink-a"),
//        new SensorFileInput(flowPath, "sensor-01", "boot-7f2a", "anids-flow-sensor", "0.1.0", "sha256:cfg001", "span-uplink-a"),
//        new SensorFileInput(endpointPath, "edr-42", "host-boot-9", "endpoint-agent", "2.3.0", "sha256:edrcfg", "span-uplink-a")
//    ];
//}

//internal sealed record SensorFileInput(
//    string FilePath,
//    string SensorId,
//    string SensorEpoch,
//    string SensorProduct,
//    string SensorVersion,
//    string SensorConfigHash,
//    string ObservationPoint
//);

//using System.Text.Json;
//using Anids.CanonicalEvents.Adapters;
//using Anids.CanonicalEvents.Contracts;
//using Anids.CanonicalEvents.Correlation;
//using Anids.CanonicalEvents.Features;
//using Anids.CanonicalEvents.Interchange;
//using Anids.CanonicalEvents.Layer1;
//using Anids.CanonicalEvents.Streaming;
//using Anids.CanonicalEvents.Validation;

//var baseDir = AppContext.BaseDirectory;
//var archivePath = Path.Combine(Path.GetTempPath(), "anids-layer1-demo.ndjson");
//foreach (var p in new[] { archivePath, archivePath + ".anchor", archivePath + ".tmp", archivePath + ".anchor.tmp" })
//{
//    if (File.Exists(p)) File.Delete(p);
//}

//// 1. Determine input sensor files from CLI args, or create realistic sample sensor files covering all 7 EventTypes
//var inputFiles = args.Length > 0
//    ? args.Select(p => new SensorFileInput(
//        FilePath: p,
//        SensorId: InferSensorId(p),
//        SensorEpoch: "epoch-live-1",
//        SensorProduct: InferSensorProduct(p),
//        SensorVersion: "1.0.0",
//        SensorConfigHash: "sha256:live-cfg",
//        ObservationPoint: "span-uplink-a"
//      )).ToList()
//    : CreateSampleSensorFiles(Path.Combine(baseDir, "sample-sensor-logs"));

//var archive = new AppendOnlyFileNativeArchive(archivePath, new RetentionPolicy(TimeSpan.FromDays(7)));
//var store = new IdempotentEventStore();
//var pipeline = new CanonicalNormalizationPipeline(
//    archive: archive,
//    store: store,
//    adapters:
//    [
//        new EarlyFlowSnapshotAdapter(),
//        new ZeekConnAdapter(),
//        new SuricataEveAlertAdapter(),
//        new DnsTransactionAdapter(),
//        new TlsObservationAdapter(),
//        new SensorHealthAdapter(),
//        new EndpointTelemetryAdapter(),
//        new SuricataEveFlowAdapter()
//    ],
//    producerId: "anids-normalizer-01",
//    producerEpoch: "epoch-1",
//    communityIdSeed: 0
//);

//var ingestTime = DateTimeOffset.UtcNow;
//var totalLinesRead = 0;
//var skippedBlankLines = 0;
//var appendErrors = 0;

//foreach (var fileInput in inputFiles)
//{
//    if (!File.Exists(fileInput.FilePath))
//    {
//        Console.WriteLine($"[WARN] File not found: {fileInput.FilePath}");
//        continue;
//    }

//    Console.WriteLine($"Reading sensor file: {fileInput.FilePath} (product={fileInput.SensorProduct})");

//    foreach (var rawLine in File.ReadLines(fileInput.FilePath))
//    {
//        if (string.IsNullOrWhiteSpace(rawLine))
//        {
//            skippedBlankLines++;
//            continue;
//        }

//        totalLinesRead++;
//        try
//        {
//            var entry = archive.Append(
//                rawJson: rawLine.Trim(),
//                sensorId: fileInput.SensorId,
//                sensorEpoch: fileInput.SensorEpoch,
//                sensorProduct: fileInput.SensorProduct,
//                sensorVersion: fileInput.SensorVersion,
//                sensorConfigHash: fileInput.SensorConfigHash,
//                observationPoint: fileInput.ObservationPoint
//            );

//            if (!pipeline.TryProcessArchiveEntry(entry, out var outcome, ingestTime))
//            {
//                var latestQuarantine = pipeline.Quarantine[^1];
//                Console.WriteLine($"[QUARANTINE] Line {totalLinesRead} ({latestQuarantine.RawRecordRef}) => {latestQuarantine.ErrorType}: {latestQuarantine.Reason}");
//            }
//            else if (!outcome.Inserted)
//            {
//                Console.WriteLine($"[DEDUP] Duplicate event skipped: {outcome.Event.EventId}");
//            }
//        }
//        catch (Exception ex)
//        {
//            appendErrors++;
//            Console.WriteLine($"[ERROR] Line {totalLinesRead} in '{Path.GetFileName(fileInput.FilePath)}' failed during archive append: {ex.Message}");
//        }
//    }
//}

//var chainResult = archive.VerifyChain();
//var allEvents = store.GetAll();
//var coveredEventTypes = allEvents.Select(e => e.EventType).Distinct().ToList();
//var totalDefinedEventTypes = Enum.GetValues<EventType>().Length;

//Console.WriteLine($"\nSummary => Lines read: {totalLinesRead} | Blank skipped: {skippedBlankLines} | Unique events: {allEvents.Count} | Duplicates dropped: {store.DuplicateRetriesDropped} | Quarantined: {pipeline.Quarantine.Count} | Append errors: {appendErrors}");
//Console.WriteLine($"EventType Coverage => {coveredEventTypes.Count}/{totalDefinedEventTypes} types ({string.Join(", ", coveredEventTypes)})");
//Console.WriteLine($"Layer 1 NDJSON archive count: {archive.ReplayAll().Count} ({archivePath}) | Chain valid: {chainResult.IsValid} (chained={chainResult.ChainedEntries})");

//if (pipeline.Quarantine.Count > 0)
//{
//    Console.WriteLine("\n--- Quarantined Records ---");
//    foreach (var q in pipeline.Quarantine)
//    {
//        Console.WriteLine($"{q.RawRecordRef} | {q.SensorProduct} | {q.ErrorType} | {q.Reason}");
//    }
//}

//Console.WriteLine("\n--- Safe Cross-Sensor Correlation ---");
//foreach (var (key, group) in EventCorrelator.GroupBySafeCorrelationKey(allEvents, TimeSpan.FromSeconds(60)))
//{
//    Console.WriteLine($"{key} => [{string.Join(", ", group.Select(e => $"{e.EventType}({e.Source.SensorId})"))}]");
//}

//Console.WriteLine("\n--- Streaming Watermark & Stateful Feature Engine ---");
//var router = new BoundedLatenessRouter(TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(10));
//var featureEngine = new StatefulFeatureEngine(TimeSpan.FromMinutes(5));
//foreach (var ev in allEvents)
//{
//    var decision = router.Evaluate(ev);
//    var (sup, unsup) = featureEngine.UpdateAndExtract(ev);
//    Console.WriteLine($"{ev.EventType,-16} | {decision.Disposition,-13} | sup=[{string.Join(",", sup.ImputedValues)}] | unsupDelta={unsup.RawOrBaselineDeltaValues[0]?.ToString("F1") ?? "null"}({unsup.ValidityReasons[0]})");
//}

//if (allEvents.Count > 0)
//{
//    Console.WriteLine("\n=================================================================");
//    Console.WriteLine("--- All Normalized Canonical Events (Full Contract Output) ---");
//    Console.WriteLine("=================================================================");

//    for (int i = 0; i < allEvents.Count; i++)
//    {
//        var ev = allEvents[i];
//        Console.WriteLine($"\n[{i + 1}/{allEvents.Count}] EventType: {ev.EventType} | Sensor: {ev.Source.SensorProduct} ({ev.Source.SensorId})");
//        Console.WriteLine(ev.ToJson());
//    }

//    var sampleEvent = allEvents[0];
//    var pretty = new JsonSerializerOptions { WriteIndented = true };
//    Console.WriteLine("\n--- ECS Export (First Normalized Event) ---");
//    Console.WriteLine(JsonSerializer.Serialize(EcsMapper.ToEcsDocument(sampleEvent), pretty));
//    Console.WriteLine("\n--- OpenTelemetry Export (First Normalized Event) ---");
//    Console.WriteLine(JsonSerializer.Serialize(OpenTelemetryMapper.ToOtelLogRecord(sampleEvent), pretty));
//}

//static string InferSensorProduct(string filePath)
//{
//    var name = Path.GetFileName(filePath).ToLowerInvariant();
//    if (name.Contains("zeek")) return "zeek";
//    if (name.Contains("suricata") || name.Contains("eve")) return "suricata";
//    if (name.Contains("endpoint") || name.Contains("edr")) return "endpoint-agent";
//    if (name.Contains("flow")) return "anids-flow-sensor";
//    return "suricata";
//}

//static string InferSensorId(string filePath) =>
//    Path.GetFileNameWithoutExtension(filePath).ToLowerInvariant();

//static List<SensorFileInput> CreateSampleSensorFiles(string dir)
//{
//    Directory.CreateDirectory(dir);

//    var evePath = Path.Combine(dir, "suricata-eve.ndjson");
//    File.WriteAllLines(evePath,
//    [
//        """{"timestamp":"2026-11-24T00:42:10.400Z","flow_id":9876543210,"event_type":"tls","src_ip":"192.0.2.10","src_port":51432,"dest_ip":"198.51.100.20","dest_port":443,"proto":"TCP","tls":{"version":"TLS 1.3","sni":"example.org","alpn":"h2","ja4":"t13d1516h2_8daaf6152771_e5627efa2ab1"}}""",
//        """{"timestamp":"2026-11-24T00:42:11.100Z","flow_id":9876543210,"event_type":"alert","src_ip":"192.0.2.10","src_port":51432,"dest_ip":"198.51.100.20","dest_port":443,"proto":"TCP","app_proto":"tls","alert":{"signature_id":2028000,"signature":"ET POLICY Suspicious TLS Handshake","category":"Potentially Bad Traffic","severity":2,"rev":1}}""",
//        """{"timestamp":"2026-11-24T00:42:12.000Z","flow_id":9876543210,"event_type":"flow","src_ip":"192.0.2.10","src_port":51432,"dest_ip":"198.51.100.20","dest_port":443,"proto":"TCP","app_proto":"tls","flow":{"pkts_toserver":14,"pkts_toclient":12,"bytes_toserver":1850,"bytes_toclient":4920,"age":1.8,"state":"established"}}""",
//        """{"timestamp":"2026-11-24T00:42:12.500Z","event_type":"stats","stats":{"uptime":120,"capture":{"kernel_packets":15420,"kernel_drops":0}}}"""
//    ]);

//    var zeekPath = Path.Combine(dir, "zeek-logs.ndjson");
//    File.WriteAllLines(zeekPath,
//    [
//        """{"_log_type":"dns","ts":"2026-11-24T00:42:09.900Z","uid":"C8x9k2Dns01","id.orig_h":"192.0.2.10","id.orig_p":54000,"id.resp_h":"198.51.100.53","id.resp_p":53,"proto":"udp","trans_id":4211,"query":"example.org","qtype_name":"A","rcode_name":"NOERROR","answers":["198.51.100.20"]}""",
//        """{"_log_type":"conn","ts":"2026-11-24T00:42:12.050Z","uid":"C9m1p4Conn01","id.orig_h":"192.0.2.10","id.orig_p":51432,"id.resp_h":"198.51.100.20","id.resp_p":443,"proto":"tcp","service":"ssl","duration":1.85,"orig_bytes":1850,"resp_bytes":4920,"orig_ip_bytes":2100,"resp_ip_bytes":5240,"orig_pkts":14,"resp_pkts":12,"conn_state":"SF","history":"ShADadFf"}"""
//    ]);

//    var flowPath = Path.Combine(dir, "anids-flow-sensor.ndjson");
//    File.WriteAllLines(flowPath,
//    [
//        """{"native_flow_id":"flow-abc","event_time":"2026-11-24T00:42:10.250Z","observed_time":"2026-11-24T00:42:10.255Z","src_ip":"192.0.2.10","src_port":51432,"dst_ip":"198.51.100.20","dst_port":443,"ip_protocol":"tcp","direction":"initiator_to_responder","initiator_known":true,"packets_seen":10,"l3_bytes_seen":1240,"l4_payload_bytes_seen":810,"stage":"early_10_packets","snapshot_sequence":1,"flow_start_time":"2026-11-24T00:42:10.100Z","last_seen_time":"2026-11-24T00:42:10.250Z","is_final":false,"app_protocol":"tls"}"""
//    ]);

//    var endpointPath = Path.Combine(dir, "endpoint-agent.ndjson");
//    File.WriteAllLines(endpointPath,
//    [
//        """{"timestamp":"2026-11-24T00:42:10.120Z","host_id":"workstation-42","pid":4812,"process_name":"curl.exe","src_ip":"192.0.2.10","src_port":51432,"dst_ip":"198.51.100.20","dst_port":443,"ip_protocol":"tcp","socket_action":"connect"}"""
//    ]);

//    return
//    [
//        new SensorFileInput(evePath, "suricata-01", "suri-boot-1", "suricata", "8.0.0", "sha256:suricfg", "span-uplink-a"),
//        new SensorFileInput(zeekPath, "zeek-01", "zeek-boot-1", "zeek", "6.0.0", "sha256:zeekcfg", "span-uplink-a"),
//        new SensorFileInput(flowPath, "sensor-01", "boot-7f2a", "anids-flow-sensor", "0.1.0", "sha256:cfg001", "span-uplink-a"),
//        new SensorFileInput(endpointPath, "edr-42", "host-boot-9", "endpoint-agent", "2.3.0", "sha256:edrcfg", "span-uplink-a")
//    ];
//}

//internal sealed record SensorFileInput(
//    string FilePath,
//    string SensorId,
//    string SensorEpoch,
//    string SensorProduct,
//    string SensorVersion,
//    string SensorConfigHash,
//    string ObservationPoint
//);

using System.Text.Json;
using Anids.CanonicalEvents.Adapters;
using Anids.CanonicalEvents.Contracts;
using Anids.CanonicalEvents.Correlation;
using Anids.CanonicalEvents.Features;
using Anids.CanonicalEvents.Interchange;
using Anids.CanonicalEvents.Layer1;
using Anids.CanonicalEvents.Streaming;
using Anids.CanonicalEvents.Validation;

var baseDir = AppContext.BaseDirectory;
var archivePath = Path.Combine(Path.GetTempPath(), "anids-layer1-demo.ndjson");
foreach (var p in new[] { archivePath, archivePath + ".anchor", archivePath + ".tmp", archivePath + ".anchor.tmp" })
{
    if (File.Exists(p)) File.Delete(p);
}

// 1. Determine input sensor files from CLI args, or create realistic sample sensor files covering all 7 EventTypes
var inputFiles = args.Length > 0
    ? args.Select(p => new SensorFileInput(
        FilePath: p,
        SensorId: InferSensorId(p),
        SensorEpoch: "epoch-live-1",
        SensorProduct: InferSensorProduct(p),
        SensorVersion: "1.0.0",
        SensorConfigHash: "sha256:live-cfg",
        ObservationPoint: "span-uplink-a"
      )).ToList()
    : CreateSampleSensorFiles(Path.Combine(baseDir, "sample-sensor-logs"));

using var tokenIssuer = EcdsaArchiveTokenIssuer.CreateEphemeral();
using var archiveAuthenticator = new EcdsaArchiveAuthenticator(tokenIssuer.ExportPublicKeySpki());

var archiveStore = new AppendOnlyFileNativeArchive(archivePath, archiveAuthenticator, new RetentionPolicy(TimeSpan.FromDays(7)));
var ingestorSession = archiveStore.OpenSession(tokenIssuer.Issue("demo-ingestor", ArchiveRole.Ingestor, TimeSpan.FromHours(1)));
var analystSession = archiveStore.OpenSession(tokenIssuer.Issue("demo-analyst", ArchiveRole.Analyst, TimeSpan.FromHours(1)));

var store = new IdempotentEventStore();
var pipeline = new CanonicalNormalizationPipeline(
    archive: analystSession,
    store: store,
    adapters:
    //[
    //    new EarlyFlowSnapshotAdapter(),
    //    new ZeekConnAdapter(),
    //    new SuricataEveAlertAdapter(),
    //    new DnsTransactionAdapter(),
    //    new TlsObservationAdapter(),
    //    new SensorHealthAdapter(),
    //    new EndpointTelemetryAdapter(),
    //    new SuricataEveFlowAdapter()
    //],
  
[
    new EarlyFlowSnapshotAdapter(),
    new DnsTransactionAdapter(),
    new TlsObservationAdapter(),
    new ZeekConnAdapter(),
    new SuricataEveAlertAdapter(),
    new SensorHealthAdapter(),
    new EndpointTelemetryAdapter(),
    new SuricataEveFlowAdapter()
],
    producerId: "anids-normalizer-01",
    producerEpoch: "epoch-1",
    communityIdSeed: 0
);

var ingestTime = DateTimeOffset.UtcNow;
var totalLinesRead = 0;
var skippedBlankLines = 0;
var appendErrors = 0;

foreach (var fileInput in inputFiles)
{
    if (!File.Exists(fileInput.FilePath))
    {
        Console.WriteLine($"[WARN] File not found: {fileInput.FilePath}");
        continue;
    }

    Console.WriteLine($"Reading sensor file: {fileInput.FilePath} (product={fileInput.SensorProduct})");

    foreach (var rawLine in File.ReadLines(fileInput.FilePath))
    {
        if (string.IsNullOrWhiteSpace(rawLine))
        {
            skippedBlankLines++;
            continue;
        }

        totalLinesRead++;
        try
        {
            var entry = ingestorSession.Append(
                rawJson: rawLine.Trim(),
                sensorId: fileInput.SensorId,
                sensorEpoch: fileInput.SensorEpoch,
                sensorProduct: fileInput.SensorProduct,
                sensorVersion: fileInput.SensorVersion,
                sensorConfigHash: fileInput.SensorConfigHash,
                observationPoint: fileInput.ObservationPoint
            );

            if (!pipeline.TryProcessArchiveEntry(entry, out var outcome, ingestTime))
            {
                var latestQuarantine = pipeline.Quarantine[^1];
                Console.WriteLine($"[QUARANTINE] Line {totalLinesRead} ({latestQuarantine.RawRecordRef}) => {latestQuarantine.ErrorType}: {latestQuarantine.Reason}");
            }
            else if (!outcome.Inserted)
            {
                Console.WriteLine($"[DEDUP] Duplicate event skipped: {outcome.Event.EventId}");
            }
        }
        catch (Exception ex)
        {
            appendErrors++;
            Console.WriteLine($"[ERROR] Line {totalLinesRead} in '{Path.GetFileName(fileInput.FilePath)}' failed during archive append: {ex.Message}");
        }
    }
}

var chainResult = analystSession.VerifyChain();
var allEvents = store.GetAll();
var coveredEventTypes = allEvents.Select(e => e.EventType).Distinct().ToList();
var totalDefinedEventTypes = Enum.GetValues<EventType>().Length;

Console.WriteLine($"\nSummary => Lines read: {totalLinesRead} | Blank skipped: {skippedBlankLines} | Unique events: {allEvents.Count} | Duplicates dropped: {store.DuplicateRetriesDropped} | Quarantined: {pipeline.Quarantine.Count} | Append errors: {appendErrors}");
Console.WriteLine($"EventType Coverage => {coveredEventTypes.Count}/{totalDefinedEventTypes} types ({string.Join(", ", coveredEventTypes)})");
Console.WriteLine($"Layer 1 NDJSON archive count: {analystSession.ReplayAll().Count} ({archivePath}) | Chain valid: {chainResult.IsValid} (chained={chainResult.ChainedEntries})");

if (pipeline.Quarantine.Count > 0)
{
    Console.WriteLine("\n--- Quarantined Records ---");
    foreach (var q in pipeline.Quarantine)
    {
        Console.WriteLine($"{q.RawRecordRef} | {q.SensorProduct} | {q.ErrorType} | {q.Reason}");
    }
}

Console.WriteLine("\n--- Safe Cross-Sensor Correlation ---");
foreach (var (key, group) in EventCorrelator.GroupBySafeCorrelationKey(allEvents, TimeSpan.FromSeconds(60)))
{
    Console.WriteLine($"{key} => [{string.Join(", ", group.Select(e => $"{e.EventType}({e.Source.SensorId})"))}]");
}

Console.WriteLine("\n--- Streaming Watermark & Stateful Feature Engine ---");
var router = new BoundedLatenessRouter(TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(10));
var featureEngine = new StatefulFeatureEngine(TimeSpan.FromMinutes(5));
foreach (var ev in allEvents)
{
    var decision = router.Evaluate(ev);
    var (sup, unsup) = featureEngine.UpdateAndExtract(ev);
    Console.WriteLine($"{ev.EventType,-16} | {decision.Disposition,-13} | sup=[{string.Join(",", sup.ImputedValues)}] | unsupDelta={unsup.RawOrBaselineDeltaValues[0]?.ToString("F1") ?? "null"}({unsup.ValidityReasons[0]})");
}

if (allEvents.Count > 0)
{
    Console.WriteLine("\n=================================================================");
    Console.WriteLine("--- All Normalized Canonical Events (Full Contract Output) ---");
    Console.WriteLine("=================================================================");

    for (int i = 0; i < allEvents.Count; i++)
    {
        var ev = allEvents[i];
        Console.WriteLine($"\n[{i + 1}/{allEvents.Count}] EventType: {ev.EventType} | Sensor: {ev.Source.SensorProduct} ({ev.Source.SensorId})");
        Console.WriteLine(ev.ToJson());
    }

    var sampleEvent = allEvents[0];
    var pretty = new JsonSerializerOptions { WriteIndented = true };
    Console.WriteLine("\n--- ECS Export (First Normalized Event) ---");
    Console.WriteLine(JsonSerializer.Serialize(EcsMapper.ToEcsDocument(sampleEvent), pretty));
    Console.WriteLine("\n--- OpenTelemetry Export (First Normalized Event) ---");
    Console.WriteLine(JsonSerializer.Serialize(OpenTelemetryMapper.ToOtelLogRecord(sampleEvent), pretty));

    // Export all normalized events to structured files
    var outputDir = Path.Combine(AppContext.BaseDirectory, "anids-exports");
    Directory.CreateDirectory(outputDir);

    var compactJson = new JsonSerializerOptions
    {
        WriteIndented = false,
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower
    };

    // 1. Canonical Events as NDJSON (one event per line)
    var ndjsonLines = allEvents.Select(e => JsonSerializer.Serialize(e, compactJson));
    File.WriteAllLines(Path.Combine(outputDir, "canonical-events.ndjson"), ndjsonLines);

    // 2. Canonical Events as formatted JSON array
    var canonicalArrayJson = "[\n" + string.Join(",\n", allEvents.Select(e => e.ToJson())) + "\n]";
    File.WriteAllText(Path.Combine(outputDir, "canonical-events-pretty.json"), canonicalArrayJson);

    // 3. ECS & OpenTelemetry exports for all events as NDJSON
    var ecsLines = allEvents.Select(e => JsonSerializer.Serialize(EcsMapper.ToEcsDocument(e)));
    File.WriteAllLines(Path.Combine(outputDir, "ecs-events.ndjson"), ecsLines);

    var otelLines = allEvents.Select(e => JsonSerializer.Serialize(OpenTelemetryMapper.ToOtelLogRecord(e)));
    File.WriteAllLines(Path.Combine(outputDir, "otel-events.ndjson"), otelLines);

    Console.WriteLine($"\n[EXPORTED] Saved {allEvents.Count} normalized events to: {outputDir}");
}

static string InferSensorProduct(string filePath)
{
    var name = Path.GetFileName(filePath).ToLowerInvariant();
    if (name.Contains("zeek")) return "zeek";
    if (name.Contains("suricata") || name.Contains("eve")) return "suricata";
    if (name.Contains("endpoint") || name.Contains("edr")) return "endpoint-agent";
    if (name.Contains("flow")) return "anids-flow-sensor";
    return "suricata";
}

static string InferSensorId(string filePath) =>
    Path.GetFileNameWithoutExtension(filePath).ToLowerInvariant();

static List<SensorFileInput> CreateSampleSensorFiles(string dir)
{
    Directory.CreateDirectory(dir);

    var evePath = Path.Combine(dir, "suricata-eve.ndjson");
    File.WriteAllLines(evePath,
    [
        """{"timestamp":"2026-11-24T00:42:10.400Z","flow_id":9876543210,"event_type":"tls","src_ip":"192.0.2.10","src_port":51432,"dest_ip":"198.51.100.20","dest_port":443,"proto":"TCP","tls":{"version":"TLS 1.3","sni":"example.org","alpn":"h2","ja4":"t13d1516h2_8daaf6152771_e5627efa2ab1"}}""",
        """{"timestamp":"2026-11-24T00:42:11.100Z","flow_id":9876543210,"event_type":"alert","src_ip":"192.0.2.10","src_port":51432,"dest_ip":"198.51.100.20","dest_port":443,"proto":"TCP","app_proto":"tls","alert":{"signature_id":2028000,"signature":"ET POLICY Suspicious TLS Handshake","category":"Potentially Bad Traffic","severity":2,"rev":1}}""",
        """{"timestamp":"2026-11-24T00:42:12.000Z","flow_id":9876543210,"event_type":"flow","src_ip":"192.0.2.10","src_port":51432,"dest_ip":"198.51.100.20","dest_port":443,"proto":"TCP","app_proto":"tls","flow":{"pkts_toserver":14,"pkts_toclient":12,"bytes_toserver":1850,"bytes_toclient":4920,"age":1.8,"state":"established"}}""",
        """{"timestamp":"2026-11-24T00:42:12.500Z","event_type":"stats","stats":{"uptime":120,"capture":{"kernel_packets":15420,"kernel_drops":0}}}"""
    ]);

    var zeekPath = Path.Combine(dir, "zeek-logs.ndjson");
    File.WriteAllLines(zeekPath,
    [
        """{"_log_type":"dns","ts":"2026-11-24T00:42:09.900Z","uid":"C8x9k2Dns01","id.orig_h":"192.0.2.10","id.orig_p":54000,"id.resp_h":"198.51.100.53","id.resp_p":53,"proto":"udp","trans_id":4211,"query":"example.org","qtype_name":"A","rcode_name":"NOERROR","answers":["198.51.100.20"]}""",
        """{"_log_type":"conn","ts":"2026-11-24T00:42:12.050Z","uid":"C9m1p4Conn01","id.orig_h":"192.0.2.10","id.orig_p":51432,"id.resp_h":"198.51.100.20","id.resp_p":443,"proto":"tcp","service":"ssl","duration":1.85,"orig_bytes":1850,"resp_bytes":4920,"orig_ip_bytes":2100,"resp_ip_bytes":5240,"orig_pkts":14,"resp_pkts":12,"conn_state":"SF","history":"ShADadFf"}"""
    ]);

    var flowPath = Path.Combine(dir, "anids-flow-sensor.ndjson");
    File.WriteAllLines(flowPath,
    [
        """{"native_flow_id":"flow-abc","event_time":"2026-11-24T00:42:10.250Z","observed_time":"2026-11-24T00:42:10.255Z","src_ip":"192.0.2.10","src_port":51432,"dst_ip":"198.51.100.20","dst_port":443,"ip_protocol":"tcp","direction":"initiator_to_responder","initiator_known":true,"packets_seen":10,"l3_bytes_seen":1240,"l4_payload_bytes_seen":810,"stage":"early_10_packets","snapshot_sequence":1,"flow_start_time":"2026-11-24T00:42:10.100Z","last_seen_time":"2026-11-24T00:42:10.250Z","is_final":false,"app_protocol":"tls"}"""
    ]);

    var endpointPath = Path.Combine(dir, "endpoint-agent.ndjson");
    File.WriteAllLines(endpointPath,
    [
        """{"timestamp":"2026-11-24T00:42:10.120Z","host_id":"workstation-42","pid":4812,"process_name":"curl.exe","src_ip":"192.0.2.10","src_port":51432,"dst_ip":"198.51.100.20","dst_port":443,"ip_protocol":"tcp","socket_action":"connect"}"""
    ]);

    return
    [
        new SensorFileInput(evePath, "suricata-01", "suri-boot-1", "suricata", "8.0.0", "sha256:suricfg", "span-uplink-a"),
        new SensorFileInput(zeekPath, "zeek-01", "zeek-boot-1", "zeek", "6.0.0", "sha256:zeekcfg", "span-uplink-a"),
        new SensorFileInput(flowPath, "sensor-01", "boot-7f2a", "anids-flow-sensor", "0.1.0", "sha256:cfg001", "span-uplink-a"),
        new SensorFileInput(endpointPath, "edr-42", "host-boot-9", "endpoint-agent", "2.3.0", "sha256:edrcfg", "span-uplink-a")
    ];
}

internal sealed record SensorFileInput(
    string FilePath,
    string SensorId,
    string SensorEpoch,
    string SensorProduct,
    string SensorVersion,
    string SensorConfigHash,
    string ObservationPoint
);