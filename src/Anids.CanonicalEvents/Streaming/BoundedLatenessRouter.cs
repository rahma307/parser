using Anids.CanonicalEvents.Contracts;

namespace Anids.CanonicalEvents.Streaming;

public enum LatenessDisposition
{
    OnTime,
    AllowedLate,
    TooLateRouted
}

public sealed record WatermarkDecision(
    CanonicalEvent Event,
    LatenessDisposition Disposition,
    DateTimeOffset CurrentWatermarkUtc
);

/// <summary>
/// Tracks event-time watermarks with bounded lateness. Events older than
/// (watermark - allowedLateness) are routed to a dedicated late-event stream with accounting.
/// </summary>
public sealed class BoundedLatenessRouter
{
    private readonly TimeSpan _watermarkLag;
    private readonly TimeSpan _allowedLateness;
    private readonly List<CanonicalEvent> _lateEventStream = new();
    private DateTimeOffset _maxEventTimeSeen = DateTimeOffset.MinValue;
    private long _onTimeCount;
    private long _allowedLateCount;
    private long _tooLateCount;

    public BoundedLatenessRouter(TimeSpan watermarkLag, TimeSpan allowedLateness)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(watermarkLag, TimeSpan.Zero);
        ArgumentOutOfRangeException.ThrowIfLessThan(allowedLateness, TimeSpan.Zero);

        _watermarkLag = watermarkLag;
        _allowedLateness = allowedLateness;
    }

    public DateTimeOffset CurrentWatermarkUtc =>
        _maxEventTimeSeen == DateTimeOffset.MinValue
            ? DateTimeOffset.MinValue
            : _maxEventTimeSeen - _watermarkLag;

    public IReadOnlyList<CanonicalEvent> LateEventStream => _lateEventStream;

    public long OnTimeCount => _onTimeCount;
    public long AllowedLateCount => _allowedLateCount;
    public long TooLateCount => _tooLateCount;

    public WatermarkDecision Evaluate(CanonicalEvent ev)
    {
        var eventTime = ev.Time.EventTime.ToUniversalTime();

        if (_maxEventTimeSeen == DateTimeOffset.MinValue || eventTime > _maxEventTimeSeen)
        {
            _maxEventTimeSeen = eventTime;
            _onTimeCount++;
            return new WatermarkDecision(ev, LatenessDisposition.OnTime, CurrentWatermarkUtc);
        }

        var watermark = CurrentWatermarkUtc;
        if (eventTime >= watermark)
        {
            _onTimeCount++;
            return new WatermarkDecision(ev, LatenessDisposition.OnTime, watermark);
        }

        if (eventTime >= watermark - _allowedLateness)
        {
            _allowedLateCount++;
            return new WatermarkDecision(ev, LatenessDisposition.AllowedLate, watermark);
        }

        _tooLateCount++;
        _lateEventStream.Add(ev);
        return new WatermarkDecision(ev, LatenessDisposition.TooLateRouted, watermark);
    }
}