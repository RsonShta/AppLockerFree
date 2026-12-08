namespace AppLocker.Core.Authentication;

public interface IAuthenticationService
{
    Task<bool> IsSetUpAsync(CancellationToken cancellationToken = default);

    /// <summary>Creates the vault. Returns the recovery key, which is shown once. Throws if a vault already exists.</summary>
    Task<string> SetUpAsync(string password, CancellationToken cancellationToken = default);
    
    /// <summary>Puts a backed-up vault into an empty install. Throws if a vault already exists.</summary>
    Task RestoreAsync(VaultRecord vault, CancellationToken cancellationToken = default);

    Task<AuthResult> UnlockAsync(string password, CancellationToken cancellationToken = default);

    Task<AuthResult> UnlockWithRecoveryKeyAsync(string recoveryKey, CancellationToken cancellationToken = default);

    Task<AuthResult> ChangePasswordAsync(string currentPassword, string newPassword, CancellationToken cancellationToken = default);

    Task<AuthResult> ResetPasswordWithRecoveryKeyAsync(string recoveryKey, string newPassword, CancellationToken cancellationToken = default);
}