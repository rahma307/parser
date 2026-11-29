//using Anids.CanonicalEvents.Contracts;

//namespace Anids.CanonicalEvents.Interchange;

//public static class OcsfMapper
//{
//    public static Dictionary<string, object?> ToOcsfRecord(CanonicalEvent ev)
//    {
//        var isAlert = ev.EventType == EventType.signature_alert;
//        var classUid = isAlert ? 2004 : 4001;
//        var className = isAlert ? "Detection Finding" : "Network Activity";

//        var record = new Dictionary<string, object?>
//        {
//            ["metadata"] = new Dictionary<string, object?>
//            {
//                ["version"] = ContractVersions.OcsfVersion,
//                ["product"] = new Dictionary<string, object?>
//                {
//                    ["name"] = ev.Source.SensorProduct,
//                    ["version"] = ev.Source.SensorVersion
//                },
//                ["uid"] = ev.EventId,
//                ["original_time"] = ev.Time.EventTime.ToString("O")
//            },
//            ["class_uid"] = classUid,
//            ["class_name"] = className,
//            ["time"] = ev.Time.EventTime.ToUnixTimeMilliseconds(),
//            ["src_endpoint"] = new Dictionary<string, object?> { ["ip"] = ev.Network.SrcIp, ["port"] = ev.Network.SrcPort },
//            ["dst_endpoint"] = new Dictionary<string, object?> { ["ip"] = ev.Network.DstIp, ["port"] = ev.Network.DstPort },
//            ["connection_info"] = new Dictionary<string, object?>
//            {
//                ["protocol_name"] = ev.Network.IpProtocol,
//                ["uid"] = ev.Correlation.CommunityId,
//                ["direction"] = ev.Network.Direction.ToString()
//            },
//            ["anids_extension"] = new Dictionary<string, object?>
//            {
//                ["canonical_schema_version"] = ev.SchemaVersion,
//                ["event_type"] = ev.EventType.ToString(),
//                ["capture_degraded"] = ev.Quality.CaptureDegraded,
//                ["missing_reasons"] = ev.Quality.MissingReasons,
//                ["raw_record_ref"] = ev.RawRecordRef,
//                ["raw_record_hash"] = ev.RawRecordHash
//            }
//        };

//        if (ev.Payload is SignatureAlertPayload alert)
//        {
//            record["finding_info"] = new Dictionary<string, object?>
//            {
//                ["uid"] = alert.SignatureId?.ToString(),
//                ["title"] = alert.Signature,
//                ["types"] = new[] { alert.Category }
//            };
//            record["severity_id"] = alert.Severity;
//        }
//        if (ev.Payload is FlowSnapshotPayload snap)
//        {
//            var ext = (Dictionary<string, object?>)record["anids_extension"]!;
//            ext["flow_stage"] = snap.Stage.ToString();
//            ext["checkpoint_name"] = snap.CheckpointName;
//            ext["snapshot_sequence"] = snap.SnapshotSequence;
//            ext["is_final"] = snap.IsFinal;
//        }

//        return record;
//    }
//}

using Anids.CanonicalEvents.Contracts;

namespace Anids.CanonicalEvents.Interchange;

/// <summary>
/// Maps CanonicalEvent to OCSF (ContractVersions.OcsfVersion). Only standard OCSF semantics go into
/// standard fields; A-NIDS-specific facts (initiator direction, lifecycle, quality, raw reference)
/// stay in the explicit "anids_extension" object.
/// </summary>
public static class OcsfMapper
{
    public static Dictionary<string, object?> ToOcsfRecord(CanonicalEvent ev)
    {
        var isAlert = ev.EventType == EventType.signature_alert;
        var classUid = isAlert ? 2004 : 4001;
        var categoryUid = isAlert ? 2 : 4;            // Findings : Network Activity
        var activityId = isAlert ? 1 : ActivityForNetwork(ev.EventType); // Create : Traffic/Unknown
        var className = isAlert ? "Detection Finding" : "Network Activity";

        var record = new Dictionary<string, object?>
        {
            ["metadata"] = new Dictionary<string, object?>
            {
                ["version"] = ContractVersions.OcsfVersion,
                ["product"] = new Dictionary<string, object?>
                {
                    ["name"] = ev.Source.SensorProduct,
                    ["version"] = ev.Source.SensorVersion
                },
                ["uid"] = ev.EventId,
                ["original_time"] = ev.Time.EventTime.ToString("O")
            },
            ["category_uid"] = categoryUid,
            ["class_uid"] = classUid,
            ["class_name"] = className,
            ["activity_id"] = activityId,
            ["type_uid"] = classUid * 100 + activityId,
            ["time"] = ev.Time.EventTime.ToUnixTimeMilliseconds(),
            ["src_endpoint"] = new Dictionary<string, object?> { ["ip"] = ev.Network.SrcIp, ["port"] = ev.Network.SrcPort },
            ["dst_endpoint"] = new Dictionary<string, object?> { ["ip"] = ev.Network.DstIp, ["port"] = ev.Network.DstPort },
            ["connection_info"] = new Dictionary<string, object?>
            {
                ["protocol_name"] = ev.Network.IpProtocol,
                ["community_uid"] = ev.Correlation.CommunityId   // not "uid": community id is a correlation aid, not a connection identity
            },
            ["anids_extension"] = new Dictionary<string, object?>
            {
                ["canonical_schema_version"] = ev.SchemaVersion,
                ["event_type"] = ev.EventType.ToString(),
                ["direction"] = ev.Network.Direction.ToString(),   // initiator/responder is not OCSF inbound/outbound
                ["initiator_known"] = ev.Network.InitiatorKnown,
                ["capture_degraded"] = ev.Quality.CaptureDegraded,
                ["missing_reasons"] = ev.Quality.MissingReasons,
                ["raw_record_ref"] = ev.RawRecordRef,
                ["raw_record_hash"] = ev.RawRecordHash
            }
        };

        if (ev.Payload is SignatureAlertPayload alert)
        {
            record["finding_info"] = new Dictionary<string, object?>
            {
                ["uid"] = alert.SignatureId?.ToString(),
                ["title"] = alert.Signature,
                ["types"] = alert.Category is null ? Array.Empty<string>() : new[] { alert.Category }
            };
            // Suricata severity: 1 = highest. OCSF severity_id: 1 = Informational ... 4 = High, 5 = Critical.
            record["severity_id"] = MapSuricataSeverity(alert.Severity);
            ((Dictionary<string, object?>)record["anids_extension"]!)["native_severity"] = alert.Severity;
        }
        if (ev.Payload is FlowSnapshotPayload snap)
        {
            var ext = (Dictionary<string, object?>)record["anids_extension"]!;
            ext["flow_stage"] = snap.Stage.ToString();
            ext["checkpoint_name"] = snap.CheckpointName;
            ext["snapshot_sequence"] = snap.SnapshotSequence;
            ext["is_final"] = snap.IsFinal;
        }

        return record;
    }

    private static int ActivityForNetwork(EventType type) =>
        type is EventType.flow_snapshot or EventType.flow_summary ? 6 /* Traffic */ : 0 /* Unknown */;

    private static int MapSuricataSeverity(int? severity) => severity switch
    {
        1 => 4, // High
        2 => 3, // Medium
        3 => 2, // Low
        _ => 0  // Unknown
    };
}