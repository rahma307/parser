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
    public const int DefaultMaxLateEvents = 10_000;

    private readonly object _lock = new();
    private readonly TimeSpan _watermarkLag;
    private readonly TimeSpan _allowedLateness;
    private readonly int _maxLateEvents;
    private readonly Queue<CanonicalEvent> _lateEventStream = new();
    private DateTimeOffset _maxEventTimeSeen = DateTimeOffset.MinValue;
    private long _onTimeCount;
    private long _allowedLateCount;
    private long _tooLateCount;
    private long _droppedLateCount;

    public BoundedLatenessRouter(
        TimeSpan watermarkLag,
        TimeSpan allowedLateness,
        int maxLateEvents = DefaultMaxLateEvents)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(watermarkLag, TimeSpan.Zero);
        ArgumentOutOfRangeException.ThrowIfLessThan(allowedLateness, TimeSpan.Zero);
        ArgumentOutOfRangeException.ThrowIfNegative(maxLateEvents);

        _watermarkLag = watermarkLag;
        _allowedLateness = allowedLateness;
        _maxLateEvents = maxLateEvents;
    }

    public int MaxLateEvents => _maxLateEvents;

    public DateTimeOffset CurrentWatermarkUtc
    {
        get
        {
            lock (_lock)
            {
                return ComputeWatermarkUnlocked();
            }
        }
    }

    public IReadOnlyList<CanonicalEvent> LateEventStream
    {
        get
        {
            lock (_lock)
            {
                return _lateEventStream.ToArray();
            }
        }
    }

    public long OnTimeCount
    {
        get { lock (_lock) return _onTimeCount; }
    }

    public long AllowedLateCount
    {
        get { lock (_lock) return _allowedLateCount; }
    }

    public long TooLateCount
    {
        get { lock (_lock) return _tooLateCount; }
    }

    public long DroppedLateCount
    {
        get { lock (_lock) return _droppedLateCount; }
    }

    public WatermarkDecision Evaluate(CanonicalEvent ev)
    {
        ArgumentNullException.ThrowIfNull(ev);
        var eventTime = ev.Time.EventTime.ToUniversalTime();

        lock (_lock)
        {
            if (_maxEventTimeSeen == DateTimeOffset.MinValue || eventTime > _maxEventTimeSeen)
            {
                _maxEventTimeSeen = eventTime;
                _onTimeCount++;
                return new WatermarkDecision(ev, LatenessDisposition.OnTime, ComputeWatermarkUnlocked());
            }

            var watermark = ComputeWatermarkUnlocked();
            if (eventTime >= watermark)
            {
                _onTimeCount++;
                return new WatermarkDecision(ev, LatenessDisposition.OnTime, watermark);
            }

            if (eventTime >= SafeSubtract(watermark, _allowedLateness))
            {
                _allowedLateCount++;
                return new WatermarkDecision(ev, LatenessDisposition.AllowedLate, watermark);
            }

            _tooLateCount++;
            if (_maxLateEvents == 0)
            {
                _droppedLateCount++;
            }
            else
            {
                if (_lateEventStream.Count >= _maxLateEvents)
                {
                    _lateEventStream.Dequeue();
                    _droppedLateCount++;
                }
                _lateEventStream.Enqueue(ev);
            }

            return new WatermarkDecision(ev, LatenessDisposition.TooLateRouted, watermark);
        }
    }

    private DateTimeOffset ComputeWatermarkUnlocked() =>
        _maxEventTimeSeen == DateTimeOffset.MinValue
            ? DateTimeOffset.MinValue
            : SafeSubtract(_maxEventTimeSeen, _watermarkLag);

    private static DateTimeOffset SafeSubtract(DateTimeOffset timestamp, TimeSpan delta)
    {
        var ticks = timestamp.UtcTicks - delta.Ticks;
        return ticks <= DateTimeOffset.MinValue.UtcTicks
            ? DateTimeOffset.MinValue
            : new DateTimeOffset(ticks, TimeSpan.Zero);
    }
}