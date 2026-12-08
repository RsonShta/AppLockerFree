using AppLocker.Core.Authentication;
using Xunit;

namespace AppLocker.Core.Tests.Authentication;

public class ThrottlePolicyAndSessionTests
{
    [Theory]
    [InlineData(0, 0)]
    [InlineData(4, 0)]
    [InlineData(5, 30)]
    [InlineData(6, 60)]
    [InlineData(7, 300)]
    [InlineData(8, 900)]
    [InlineData(9, 3600)]
    [InlineData(50, 3600)]
    public void LockoutDuration_FollowsTheTable(int attempts, int expectedSeconds)
    {
        Assert.Equal(TimeSpan.FromSeconds(expectedSeconds), ThrottlePolicy.GetLockoutDuration(attempts));
    }

    [Fact]
    public void Session_Lock_ZeroesTheKey_AndBlocksAccess()
    {
        var key = new byte[] { 1, 2, 3, 4 };
        var session = new VaultSession(key, new ManualTimeProvider(), TimeSpan.FromMinutes(5));

        Assert.True(session.IsUnlocked);
        Assert.Equal(4, session.Key.Length);

        session.Lock();

        Assert.False(session.IsUnlocked);
        Assert.All(key, b => Assert.Equal(0, b));
        Assert.Throws<InvalidOperationException>(() => { _ = session.Key.Length; });
    }

    [Fact]
    public void Session_LocksItself_WhenIdleTooLong()
    {
        var clock = new ManualTimeProvider();
        var key = new byte[] { 9, 9, 9, 9 };
        var session = new VaultSession(key, clock, TimeSpan.FromMinutes(5));

        clock.Advance(TimeSpan.FromMinutes(6));

        Assert.False(session.IsUnlocked);
        Assert.All(key, b => Assert.Equal(0, b));
    }

    [Fact]
    public void Session_StaysOpen_WhileTheKeyIsBeingUsed()
    {
        var clock = new ManualTimeProvider();
        var session = new VaultSession(new byte[] { 7, 7, 7, 7 }, clock, TimeSpan.FromMinutes(5));

        clock.Advance(TimeSpan.FromMinutes(4));
        Assert.Equal(4, session.Key.Length); // activity resets the idle timer
        clock.Advance(TimeSpan.FromMinutes(4));

        Assert.True(session.IsUnlocked);
    }
}