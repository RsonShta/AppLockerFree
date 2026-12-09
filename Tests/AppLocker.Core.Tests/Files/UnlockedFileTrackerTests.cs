using System.Security.Cryptography;
using AppLocker.Core.Authentication;
using AppLocker.Core.Files;
using Xunit;

namespace AppLocker.Core.Tests.Files;

// A clock we move by hand, so a 5 minute countdown takes no real time.
internal sealed class StepClock : TimeProvider
{
    private DateTimeOffset _now = new(2026, 1, 1, 9, 0, 0, TimeSpan.Zero);

    public override DateTimeOffset GetUtcNow() => _now;

    public void Advance(TimeSpan by) => _now += by;
}

internal sealed class FakeFileService : IProtectedFileService
{
    public List<string> LockCalls { get; } = [];

    public Exception? LockFailure { get; set; }

    public string Protect(string plainPath, VaultSession session, CancellationToken cancellationToken = default) =>
        throw new NotSupportedException();

    public void VerifyEncrypted(string encryptedPath, VaultSession session, CancellationToken cancellationToken = default) =>
        throw new NotSupportedException();

    public string Unlock(string encryptedPath, VaultSession session, CancellationToken cancellationToken = default) =>
        throw new NotSupportedException();

    public void Lock(string plainPath, VaultSession session, CancellationToken cancellationToken = default)
    {
        LockCalls.Add(plainPath);

        if (LockFailure is not null)
        {
            throw LockFailure;
        }
    }
}

internal sealed class FakeMonitor(StepClock clock) : IFileActivityMonitor
{
    public bool IsOpen { get; set; } = true;

    public bool InForeground { get; set; }

    public bool Unsaved { get; set; }

    public DateTimeOffset LastInput { get; set; } = clock.GetUtcNow();

    public FileActivity GetActivity(string plainPath) => new(IsOpen, InForeground, Unsaved, LastInput);
}

public sealed class UnlockedFileTrackerTests : IDisposable
{
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "AppLockerTrackerTests-" + Guid.NewGuid().ToString("N"));
    private readonly StepClock _clock = new();
    private readonly FakeFileService _files = new();
    private readonly FakeMonitor _monitor;
    private readonly UnlockedFileTracker _tracker;
    private readonly VaultSession _session;
    private readonly string _file;

    public UnlockedFileTrackerTests()
    {
        Directory.CreateDirectory(_folder);
        _monitor = new FakeMonitor(_clock);
        _tracker = new UnlockedFileTracker(_files, _monitor, _clock, new UnlockedFileTrackerOptions());
        _session = new VaultSession(RandomNumberGenerator.GetBytes(32), _clock, TimeSpan.FromMinutes(30));
        _file = Path.Combine(_folder, "notes.txt");
        File.WriteAllText(_file, "x");
    }

    public void Dispose()
    {
        _session.Dispose();

        try
        {
            Directory.Delete(_folder, recursive: true);
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }

    // Moves the clock forward, then runs one check.
    private IReadOnlyList<LockOutcome> After(TimeSpan by)
    {
        _clock.Advance(by);
        return _tracker.Tick(_session);
    }

    [Fact]
    public void UnsavedWindow_IsNeverLocked()
    {
        _monitor.Unsaved = true;
        _tracker.Track(_file);

        for (var i = 0; i < 12; i++)
        {
            Assert.Empty(After(TimeSpan.FromMinutes(10)));
        }

        Assert.Empty(_files.LockCalls);
        var status = Assert.Single(_tracker.GetStatus());
        Assert.True(status.LooksUnsaved);
        Assert.Null(status.LocksAtUtc);
    }

    [Fact]
    public void ForegroundAndSaved_LocksAfterNoInput_AndInputRestartsTheCountdown()
    {
        _monitor.InForeground = true;
        _tracker.Track(_file); // minute 0

        Assert.Empty(After(TimeSpan.FromMinutes(4)));
        _monitor.LastInput = _clock.GetUtcNow(); // you moved the mouse at minute 4

        Assert.Empty(After(TimeSpan.FromMinutes(4))); // minute 8, only 4 minutes since input

        var done = Assert.Single(After(TimeSpan.FromMinutes(2))); // minute 10, 6 minutes since input
        Assert.Equal(LockStatus.Locked, done.Status);
        Assert.Equal(Path.GetFullPath(_file), done.PlainPath);
    }

    [Fact]
    public void Background_CountdownStartsWhenYouLeave_AndComingBackStopsIt()
    {
        _tracker.Track(_file);

        Assert.Empty(After(TimeSpan.Zero)); // first look: you are away from minute 0
        Assert.Empty(After(TimeSpan.FromMinutes(4)));

        // You come back and press keys at minute 4.
        _monitor.InForeground = true;
        _monitor.LastInput = _clock.GetUtcNow();
        Assert.Empty(After(TimeSpan.FromMinutes(4))); // minute 8

        // You leave again just after minute 8, so a fresh 5 minutes starts there.
        _monitor.InForeground = false;
        Assert.Empty(After(TimeSpan.FromSeconds(1)));
        Assert.Empty(After(TimeSpan.FromMinutes(4))); // 4 minutes away

        var done = Assert.Single(After(TimeSpan.FromMinutes(2))); // 6 minutes away
        Assert.Equal(LockStatus.Locked, done.Status);
    }

    [Fact]
    public void ClosedWindow_LocksAfterAShortDelay()
    {
        _tracker.Track(_file);

        Assert.Empty(After(TimeSpan.FromSeconds(1))); // seen open
        _monitor.IsOpen = false;
        Assert.Empty(After(TimeSpan.FromSeconds(1))); // closed from here
        Assert.Empty(After(TimeSpan.FromSeconds(10)));

        var done = Assert.Single(After(TimeSpan.FromSeconds(6)));
        Assert.Equal(LockStatus.Locked, done.Status);
    }

    [Fact]
    public void FileNeverSeenOpen_GetsALongerGrace()
    {
        _monitor.IsOpen = false;
        _tracker.Track(_file);

        Assert.Empty(After(TimeSpan.FromMinutes(1)));
        Assert.Empty(After(TimeSpan.FromSeconds(59)));

        var done = Assert.Single(After(TimeSpan.FromSeconds(2)));
        Assert.Equal(LockStatus.Locked, done.Status);
    }

    [Fact]
    public void UnsavedThenSaved_StartsAFreshCountdown()
    {
        _monitor.Unsaved = true;
        _tracker.Track(_file);
        Assert.Empty(After(TimeSpan.FromMinutes(10)));

        _monitor.Unsaved = false; // you pressed Save and moved on
        Assert.Empty(After(TimeSpan.Zero));
        Assert.Empty(After(TimeSpan.FromMinutes(4)));

        var done = Assert.Single(After(TimeSpan.FromMinutes(2)));
        Assert.Equal(LockStatus.Locked, done.Status);
    }

    [Fact]
    public void BusyFile_IsReported_StaysTracked_AndRetriedLater()
    {
        _files.LockFailure = new IOException("in use");
        _monitor.IsOpen = false;
        _tracker.Track(_file);

        var first = Assert.Single(After(TimeSpan.FromMinutes(3)));
        Assert.Equal(LockStatus.FileInUse, first.Status);
        Assert.Single(_tracker.GetStatus());

        Assert.Empty(After(TimeSpan.FromSeconds(10))); // too soon to retry
        Assert.Single(_files.LockCalls);

        _files.LockFailure = null;
        var again = Assert.Single(After(TimeSpan.FromSeconds(25)));
        Assert.Equal(LockStatus.Locked, again.Status);
        Assert.Empty(_tracker.GetStatus());
    }

    [Fact]
    public void LockedSession_IsReported_AndTheFileStaysTracked()
    {
        _files.LockFailure = new InvalidOperationException("The vault is locked.");
        _monitor.IsOpen = false;
        _tracker.Track(_file);

        var outcome = Assert.Single(After(TimeSpan.FromMinutes(3)));

        Assert.Equal(LockStatus.SessionLocked, outcome.Status);
        Assert.Single(_tracker.GetStatus());
    }

    [Fact]
    public void MissingFile_IsReportedAndDropped()
    {
        _tracker.Track(_file);
        File.Delete(_file);

        var outcome = Assert.Single(After(TimeSpan.FromSeconds(1)));

        Assert.Equal(LockStatus.FileMissing, outcome.Status);
        Assert.Empty(_tracker.GetStatus());
        Assert.Empty(_files.LockCalls);
    }

    [Fact]
    public void LockAll_IgnoresTimersAndUnsavedMarkers()
    {
        var second = Path.Combine(_folder, "other.txt");
        File.WriteAllText(second, "y");
        _monitor.Unsaved = true;
        _tracker.Track(_file);
        _tracker.Track(second);

        var outcomes = _tracker.LockAll(_session);

        Assert.Equal(2, outcomes.Count);
        Assert.All(outcomes, o => Assert.Equal(LockStatus.Locked, o.Status));
        Assert.Empty(_tracker.GetStatus());
    }

    [Fact]
    public void Tick_KeepsTheSessionAlive_WhileFilesAreUnlocked()
    {
        _monitor.Unsaved = true; // never locks, so the file stays tracked
        _tracker.Track(_file);

        for (var i = 0; i < 8; i++)
        {
            After(TimeSpan.FromMinutes(10)); // 80 minutes, the session idle limit is 30
        }

        Assert.True(_session.IsUnlocked);
    }

    [Fact]
    public void TrackingTheSamePathTwice_IsOneEntry()
    {
        _tracker.Track(_file);
        _tracker.Track(_file.ToUpperInvariant());

        Assert.Single(_tracker.GetStatus());
    }

    [Fact]
    public void Untrack_StopsWatching()
    {
        _tracker.Track(_file);

        Assert.True(_tracker.Untrack(_file));
        Assert.False(_tracker.Untrack(_file));
        Assert.Empty(_tracker.GetStatus());
    }
}

public sealed class VaultSessionKeepAliveTests
{
    [Fact]
    public void KeepAlive_PreventsTheIdleLock()
    {
        var clock = new StepClock();
        using var session = new VaultSession(RandomNumberGenerator.GetBytes(32), clock, TimeSpan.FromMinutes(30));

        for (var i = 0; i < 6; i++)
        {
            clock.Advance(TimeSpan.FromMinutes(20));
            session.KeepAlive();
        }

        Assert.True(session.IsUnlocked);
    }

    [Fact]
    public void KeepAlive_DoesNotReviveALockedSession()
    {
        var clock = new StepClock();
        using var session = new VaultSession(RandomNumberGenerator.GetBytes(32), clock, TimeSpan.FromMinutes(30));

        clock.Advance(TimeSpan.FromMinutes(31));
        session.KeepAlive();

        Assert.False(session.IsUnlocked);
    }
}