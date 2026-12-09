using AppLocker.Core.Authentication;

namespace AppLocker.Core.Files;

public sealed record UnlockedFileTrackerOptions
{
    /// <summary>How long you can be away from a saved file before it locks.</summary>
    public TimeSpan AwayDelay { get; init; } = TimeSpan.FromMinutes(5);

    /// <summary>How long after you close a file window before it locks.</summary>
    public TimeSpan ClosedDelay { get; init; } = TimeSpan.FromSeconds(15);

    /// <summary>Grace for a file that was never seen open in any window.</summary>
    public TimeSpan NeverOpenedDelay { get; init; } = TimeSpan.FromMinutes(2);

    /// <summary>Wait before trying again after a failed lock.</summary>
    public TimeSpan RetryDelay { get; init; } = TimeSpan.FromSeconds(30);
}

public enum LockStatus
{
    Locked,
    FileInUse,
    SessionLocked,
    Failed,
    FileMissing,
}

public sealed record LockOutcome(string PlainPath, LockStatus Status, string? Message);

/// <param name="LocksAtUtc">When the file will lock. Null means the countdown is paused.</param>
/// <param name="LooksUnsaved">The file looks unsaved, so it will not be locked.</param>
/// <param name="LastProblem">Why the last lock attempt failed, if it did.</param>
public sealed record TrackedFileStatus(
    string PlainPath,
    DateTimeOffset? LocksAtUtc,
    bool LooksUnsaved,
    string? LastProblem);

/// <summary>
/// Remembers which files are unlocked and locks them again when you are away.
/// Call Tick every few seconds. Call LockAll for Win+L, app exit and shutdown.
/// Thread safe, but a lock attempt holds the gate, so call it from a background task.
/// </summary>
public sealed class UnlockedFileTracker(
    IProtectedFileService files,
    IFileActivityMonitor monitor,
    TimeProvider time,
    UnlockedFileTrackerOptions options)
{
    private readonly object _sync = new();
    private readonly Dictionary<string, Entry> _entries = new(StringComparer.OrdinalIgnoreCase);
    private readonly IProtectedFileService _files = files ?? throw new ArgumentNullException(nameof(files));
    private readonly IFileActivityMonitor _monitor = monitor ?? throw new ArgumentNullException(nameof(monitor));
    private readonly TimeProvider _time = time ?? throw new ArgumentNullException(nameof(time));
    private readonly UnlockedFileTrackerOptions _options = options ?? throw new ArgumentNullException(nameof(options));

    public bool HasTrackedFiles
    {
        get
        {
            lock (_sync)
            {
                return _entries.Count > 0;
            }
        }
    }

    /// <summary>Start watching a file that was just unlocked. Tracking it again restarts its clock.</summary>
    public void Track(string plainPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(plainPath);
        var fullPath = Path.GetFullPath(plainPath);

        lock (_sync)
        {
            var now = _time.GetUtcNow();
            _entries[fullPath] = new Entry(fullPath, now)
            {
                LocksAtUtc = now + _options.NeverOpenedDelay,
            };
        }
    }

    public bool Untrack(string plainPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(plainPath);

        lock (_sync)
        {
            return _entries.Remove(Path.GetFullPath(plainPath));
        }
    }

    public IReadOnlyList<TrackedFileStatus> GetStatus()
    {
        lock (_sync)
        {
            return _entries.Values
                .OrderBy(e => e.PlainPath, StringComparer.OrdinalIgnoreCase)
                .Select(e => new TrackedFileStatus(e.PlainPath, e.LocksAtUtc, e.LooksUnsaved, e.LastProblem))
                .ToList();
        }
    }

    /// <summary>Checks every file and locks the ones whose countdown has ended.</summary>
    public IReadOnlyList<LockOutcome> Tick(VaultSession session)
    {
        ArgumentNullException.ThrowIfNull(session);
        var outcomes = new List<LockOutcome>();

        lock (_sync)
        {
            if (_entries.Count == 0)
            {
                return outcomes;
            }

            var now = _time.GetUtcNow();

            // Keep the key alive while readable files exist, so we can still re-encrypt them.
            session.KeepAlive();

            foreach (var entry in _entries.Values.ToList())
            {
                if (!File.Exists(entry.PlainPath))
                {
                    _entries.Remove(entry.PlainPath);
                    outcomes.Add(new LockOutcome(entry.PlainPath, LockStatus.FileMissing, "The readable file is gone."));
                    continue;
                }

                Evaluate(entry, now);

                var due = entry.LocksAtUtc is { } at && now >= at;
                var waiting = entry.NextTryUtc is { } next && now < next;

                if (due && !waiting)
                {
                    Attempt(entry, session, now, outcomes);
                }
            }
        }

        return outcomes;
    }

    /// <summary>Locks every tracked file now, ignoring countdowns and unsaved markers.</summary>
    public IReadOnlyList<LockOutcome> LockAll(VaultSession session)
    {
        ArgumentNullException.ThrowIfNull(session);
        var outcomes = new List<LockOutcome>();

        lock (_sync)
        {
            var now = _time.GetUtcNow();

            foreach (var entry in _entries.Values.ToList())
            {
                if (!File.Exists(entry.PlainPath))
                {
                    _entries.Remove(entry.PlainPath);
                    outcomes.Add(new LockOutcome(entry.PlainPath, LockStatus.FileMissing, "The readable file is gone."));
                    continue;
                }

                Attempt(entry, session, now, outcomes);
            }
        }

        return outcomes;
    }

    private void Evaluate(Entry entry, DateTimeOffset now)
    {
        var activity = _monitor.GetActivity(entry.PlainPath);

        if (activity.IsOpenInWindow)
        {
            entry.SeenOpen = true;
            entry.ClosedSince = null;

            if (activity.LooksUnsaved)
            {
                // You are still working. Pause the countdown completely.
                entry.LooksUnsaved = true;
                entry.AwaySince = null;
                entry.LocksAtUtc = null;
                return;
            }

            entry.LooksUnsaved = false;

            if (activity.IsInForeground)
            {
                // Using the file: every key or mouse move restarts the countdown.
                entry.AwaySince = null;
                var start = activity.LastInputUtc > entry.TrackedAt ? activity.LastInputUtc : entry.TrackedAt;
                entry.LocksAtUtc = start + _options.AwayDelay;
            }
            else
            {
                // Saved, and you moved on to other work: the countdown runs from the moment you left.
                var awayStart = entry.AwaySince ?? now;
                entry.AwaySince = awayStart;
                entry.LocksAtUtc = awayStart + _options.AwayDelay;
            }

            return;
        }

        entry.LooksUnsaved = false;
        entry.AwaySince = null;

        if (entry.SeenOpen)
        {
            var closedStart = entry.ClosedSince ?? now;
            entry.ClosedSince = closedStart;
            entry.LocksAtUtc = closedStart + _options.ClosedDelay;
        }
        else
        {
            entry.LocksAtUtc = entry.TrackedAt + _options.NeverOpenedDelay;
        }
    }

    private void Attempt(Entry entry, VaultSession session, DateTimeOffset now, List<LockOutcome> outcomes)
    {
        try
        {
            _files.Lock(entry.PlainPath, session);
            _entries.Remove(entry.PlainPath);
            outcomes.Add(new LockOutcome(entry.PlainPath, LockStatus.Locked, null));
        }
        catch (InvalidOperationException ex)
        {
            Fail(entry, now, LockStatus.SessionLocked, ex.Message, outcomes);
        }
        catch (IOException ex)
        {
            Fail(entry, now, LockStatus.FileInUse, ex.Message, outcomes);
        }
        catch (UnauthorizedAccessException ex)
        {
            Fail(entry, now, LockStatus.FileInUse, ex.Message, outcomes);
        }
        catch (InvalidDataException ex)
        {
            Fail(entry, now, LockStatus.Failed, ex.Message, outcomes);
        }
        catch (ArgumentException ex)
        {
            Fail(entry, now, LockStatus.Failed, ex.Message, outcomes);
        }
    }

    private void Fail(Entry entry, DateTimeOffset now, LockStatus status, string message, List<LockOutcome> outcomes)
    {
        entry.LastProblem = message;
        entry.NextTryUtc = now + _options.RetryDelay;
        outcomes.Add(new LockOutcome(entry.PlainPath, status, message));
    }

    private sealed class Entry(string plainPath, DateTimeOffset trackedAt)
    {
        public string PlainPath { get; } = plainPath;
        public DateTimeOffset TrackedAt { get; } = trackedAt;
        public bool SeenOpen { get; set; }
        public DateTimeOffset? AwaySince { get; set; }
        public DateTimeOffset? ClosedSince { get; set; }
        public DateTimeOffset? LocksAtUtc { get; set; }
        public DateTimeOffset? NextTryUtc { get; set; }
        public bool LooksUnsaved { get; set; }
        public string? LastProblem { get; set; }
    }
}