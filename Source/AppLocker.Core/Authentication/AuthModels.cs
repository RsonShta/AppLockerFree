namespace AppLocker.Core.Authentication;

public enum AuthStatus
{
    Success,
    WrongCredential,
    LockedOut,
    NotSetUp,
    InvalidNewPassword
}

/// <summary>
/// Session is only filled for a successful unlock. RetryAfter is set when locked out
/// or when this failed attempt started a lockout.
/// </summary>
public sealed record AuthResult(
    AuthStatus Status,
    VaultSession? Session = null,
    TimeSpan? RetryAfter = null,
    string? Message = null,
    int FailedAttempts = 0);