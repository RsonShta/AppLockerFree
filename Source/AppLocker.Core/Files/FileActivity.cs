namespace AppLocker.Core.Files;

/// <summary>What Windows says about one unlocked file right now.</summary>
/// <param name="IsOpenInWindow">A window title mentions this file.</param>
/// <param name="IsInForeground">That window is the one you are using.</param>
/// <param name="LooksUnsaved">The window title shows an unsaved marker such as a star.</param>
/// <param name="LastInputUtc">Last keyboard or mouse input anywhere in Windows.</param>
public sealed record FileActivity(
    bool IsOpenInWindow,
    bool IsInForeground,
    bool LooksUnsaved,
    DateTimeOffset LastInputUtc);

/// <summary>Looks at the real desktop. The Windows version lives in the Dashboard.</summary>
public interface IFileActivityMonitor
{
    FileActivity GetActivity(string plainPath);
}