namespace AppLocker.Core.Authentication;

public static class ThrottlePolicy
{
    public static readonly TimeSpan MaxLockout = TimeSpan.FromHours(1);

    /// <summary>How long to lock after the given number of failed attempts in a row.</summary>
    public static TimeSpan GetLockoutDuration(int failedAttempts) => failedAttempts switch
    {
        < 5 => TimeSpan.Zero,
        5 => TimeSpan.FromSeconds(30),
        6 => TimeSpan.FromMinutes(1),
        7 => TimeSpan.FromMinutes(5),
        8 => TimeSpan.FromMinutes(15),
        _ => MaxLockout
    };
}