namespace AppLocker.Core.Authentication;

public interface IPasswordService
{
    /// <summary>Returns an error message, or null if the password is acceptable.</summary>
    string? ValidatePolicy(string password);

    /// <summary>First-time setup. Creates the vault and a one-time recovery key.</summary>
    VaultCreationResult CreateVault(string password);

    /// <summary>Returns the vault key if the password is right, otherwise null. Caller must zero the key after use.</summary>
    byte[]? TryUnlock(VaultRecord vault, string password);

    /// <summary>Same as TryUnlock, but with the recovery key text.</summary>
    byte[]? TryUnlockWithRecoveryKey(VaultRecord vault, string recoveryKey);

    /// <summary>Throws UnauthorizedAccessException if the current password is wrong.</summary>
    VaultRecord ChangePassword(VaultRecord vault, string currentPassword, string newPassword);

    /// <summary>Sets a new password using the recovery key. Throws UnauthorizedAccessException if the key is wrong.</summary>
    VaultRecord ResetPasswordWithRecoveryKey(VaultRecord vault, string recoveryKey, string newPassword);
}