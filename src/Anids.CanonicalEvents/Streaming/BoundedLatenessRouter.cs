using Anids.CanonicalEvents.Contracts;

namespace Anids.CanonicalEvents.Streaming;

public enum LatenessDisposition
{
    OnTime,
    AllowedLate,
    TooLateRouted,
    FutureSkewed
}

public sealed record WatermarkDecision(
    CanonicalEvent Event,
    LatenessDisposition Disposition,
    DateTimeOffset CurrentWatermarkUtc
);

/// <summary>
/// Tracks event-time watermarks with bounded lateness and future-clock-skew protection.
/// Events older than (watermark - allowedLateness) are routed to a dedicated late-event stream with accounting;
/// events further in the future than (referenceClock + maxFutureClockSkew) are marked <see cref="LatenessDisposition.FutureSkewed"/>
/// and prevented from advancing the watermark.
/// </summary>
public sealed class BoundedLatenessRouter
{
    public const int DefaultMaxLateEvents = 10_000;
    public static readonly TimeSpan DefaultMaxFutureClockSkew = TimeSpan.FromMinutes(5);

    private readonly object _lock = new();
    private readonly TimeSpan _watermarkLag;
    private readonly TimeSpan _allowedLateness;
    private readonly int _maxLateEvents;
    private readonly TimeSpan _maxFutureClockSkew;
    private readonly TimeProvider? _timeProvider;
    private readonly Queue<CanonicalEvent> _lateEventStream = new();
    private DateTimeOffset _maxEventTimeSeen = DateTimeOffset.MinValue;
    private long _onTimeCount;
    private long _allowedLateCount;
    private long _tooLateCount;
    private long _droppedLateCount;
    private long _futureSkewedCount;

    public BoundedLatenessRouter(
        TimeSpan watermarkLag,
        TimeSpan allowedLateness,
        int maxLateEvents = DefaultMaxLateEvents,
        TimeSpan? maxFutureClockSkew = null,
        TimeProvider? timeProvider = null)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(watermarkLag, TimeSpan.Zero);
        ArgumentOutOfRangeException.ThrowIfLessThan(allowedLateness, TimeSpan.Zero);
        ArgumentOutOfRangeException.ThrowIfNegative(maxLateEvents);
        var effectiveMaxFutureSkew = maxFutureClockSkew ?? DefaultMaxFutureClockSkew;
        ArgumentOutOfRangeException.ThrowIfLessThan(effectiveMaxFutureSkew, TimeSpan.Zero, nameof(maxFutureClockSkew));

        _watermarkLag = watermarkLag;
        _allowedLateness = allowedLateness;
        _maxLateEvents = maxLateEvents;
        _maxFutureClockSkew = effectiveMaxFutureSkew;
        _timeProvider = timeProvider;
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

    public long FutureSkewedCount
    {
        get { lock (_lock) return _futureSkewedCount; }
    }

    public WatermarkDecision Evaluate(CanonicalEvent ev)
    {
        ArgumentNullException.ThrowIfNull(ev);
        var eventTime = ev.Time.EventTime.ToUniversalTime();
        var referenceUtc = (_timeProvider?.GetUtcNow() ?? ev.Time.IngestTime).ToUniversalTime();
        var maxAllowedEventTimeUtc = SafeAdd(referenceUtc, _maxFutureClockSkew);

        lock (_lock)
        {
            if (eventTime > maxAllowedEventTimeUtc)
            {
                _futureSkewedCount++;
                return new WatermarkDecision(ev, LatenessDisposition.FutureSkewed, ComputeWatermarkUnlocked());
            }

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

    private static DateTimeOffset SafeAdd(DateTimeOffset timestamp, TimeSpan delta)
    {
        var ticks = timestamp.UtcTicks + delta.Ticks;
        return ticks >= DateTimeOffset.MaxValue.UtcTicks
            ? DateTimeOffset.MaxValue
            : new DateTimeOffset(ticks, TimeSpan.Zero);
    }
}