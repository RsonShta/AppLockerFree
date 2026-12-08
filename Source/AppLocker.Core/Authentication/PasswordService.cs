using System.Security.Cryptography;
using System.Text;
using AppLocker.Core.Cryptography;
using Konscious.Security.Cryptography;

namespace AppLocker.Core.Authentication;

public sealed class PasswordService : IPasswordService
{
    private const int CurrentVersion = 1;
    private const int KeySize = 32;
    private const int SaltSize = 16;
    private const int MinPasswordLength = 12;
    private const int MaxPasswordLength = 256;

    // Argon2id settings for new passwords. Stored in the vault, so we can raise them later.
    private const int DefaultMemoryKiB = 65536; // 64 MB
    private const int DefaultIterations = 3;
    private const int DefaultParallelism = 4;

    private static readonly byte[] PasswordAad = Encoding.ASCII.GetBytes("AppLocker.Vault.PasswordWrap.v1");
    private static readonly byte[] RecoveryAad = Encoding.ASCII.GetBytes("AppLocker.Vault.RecoveryWrap.v1");

    public string? ValidatePolicy(string password)
    {
        if (string.IsNullOrEmpty(password))
        {
            return "Password cannot be empty.";
        }

        if (password.Length < MinPasswordLength)
        {
            return $"Use at least {MinPasswordLength} characters. A passphrase of 4 or more random words works well.";
        }

        if (password.Length > MaxPasswordLength)
        {
            return $"Password is too long (maximum {MaxPasswordLength} characters).";
        }

        if (password.Distinct().Count() < 5)
        {
            return "Password is too repetitive.";
        }

        return null;
    }

    public VaultCreationResult CreateVault(string password)
    {
        ThrowIfInvalid(password);

        var vaultKey = RandomNumberGenerator.GetBytes(KeySize);
        var recoveryKey = RandomNumberGenerator.GetBytes(KeySize);

        try
        {
            var salt = RandomNumberGenerator.GetBytes(SaltSize);
            var kek = DeriveKey(password, salt, DefaultMemoryKiB, DefaultIterations, DefaultParallelism);

            try
            {
                var vault = new VaultRecord(
                    CurrentVersion,
                    salt,
                    DefaultMemoryKiB,
                    DefaultIterations,
                    DefaultParallelism,
                    AesGcmKeyWrapper.Wrap(kek, vaultKey, PasswordAad),
                    AesGcmKeyWrapper.Wrap(recoveryKey, vaultKey, RecoveryAad));

                return new VaultCreationResult(vault, FormatRecoveryKey(recoveryKey));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(kek);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(vaultKey);
            CryptographicOperations.ZeroMemory(recoveryKey);
        }
    }

    public byte[]? TryUnlock(VaultRecord vault, string password)
    {
        ArgumentNullException.ThrowIfNull(vault);

        if (string.IsNullOrEmpty(password) || password.Length > MaxPasswordLength)
        {
            return null;
        }

        var kek = DeriveKey(password, vault.PasswordSalt, vault.Argon2MemoryKiB, vault.Argon2Iterations, vault.Argon2Parallelism);

        try
        {
            return AesGcmKeyWrapper.Unwrap(kek, vault.PasswordWrappedKey, PasswordAad);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
        }
    }

    public byte[]? TryUnlockWithRecoveryKey(VaultRecord vault, string recoveryKey)
    {
        ArgumentNullException.ThrowIfNull(vault);

        var keyBytes = ParseRecoveryKey(recoveryKey);
        if (keyBytes is null)
        {
            return null;
        }

        try
        {
            return AesGcmKeyWrapper.Unwrap(keyBytes, vault.RecoveryWrappedKey, RecoveryAad);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyBytes);
        }
    }

    public VaultRecord ChangePassword(VaultRecord vault, string currentPassword, string newPassword)
    {
        ThrowIfInvalid(newPassword);

        var vaultKey = TryUnlock(vault, currentPassword)
            ?? throw new UnauthorizedAccessException("Current password is incorrect.");

        try
        {
            return Rewrap(vault, vaultKey, newPassword);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(vaultKey);
        }
    }

    public VaultRecord ResetPasswordWithRecoveryKey(VaultRecord vault, string recoveryKey, string newPassword)
    {
        ThrowIfInvalid(newPassword);

        var vaultKey = TryUnlockWithRecoveryKey(vault, recoveryKey)
            ?? throw new UnauthorizedAccessException("Recovery key is incorrect.");

        try
        {
            return Rewrap(vault, vaultKey, newPassword);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(vaultKey);
        }
    }

    // Wraps the same vault key again with a new password. Files do not need to be re-encrypted.
    private static VaultRecord Rewrap(VaultRecord vault, byte[] vaultKey, string newPassword)
    {
        var salt = RandomNumberGenerator.GetBytes(SaltSize);
        var kek = DeriveKey(newPassword, salt, DefaultMemoryKiB, DefaultIterations, DefaultParallelism);

        try
        {
            return vault with
            {
                Version = CurrentVersion,
                PasswordSalt = salt,
                Argon2MemoryKiB = DefaultMemoryKiB,
                Argon2Iterations = DefaultIterations,
                Argon2Parallelism = DefaultParallelism,
                PasswordWrappedKey = AesGcmKeyWrapper.Wrap(kek, vaultKey, PasswordAad)
            };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
        }
    }

    private static byte[] DeriveKey(string password, byte[] salt, int memoryKiB, int iterations, int parallelism)
    {
        // Settings come from the database. Reject crazy values so a changed database cannot freeze the app.
        if (salt.Length < SaltSize
            || memoryKiB is < 8192 or > 1_048_576
            || iterations is < 1 or > 20
            || parallelism is < 1 or > 16)
        {
            throw new InvalidDataException("Vault settings are invalid or corrupted.");
        }

        var passwordBytes = Encoding.UTF8.GetBytes(password.Normalize(NormalizationForm.FormKC));

        try
        {
            using var argon2 = new Argon2id(passwordBytes)
            {
                Salt = salt,
                DegreeOfParallelism = parallelism,
                Iterations = iterations,
                MemorySize = memoryKiB
            };

            return argon2.GetBytes(KeySize);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
        }
    }

    private void ThrowIfInvalid(string password)
    {
        var error = ValidatePolicy(password);
        if (error is not null)
        {
            throw new ArgumentException(error, nameof(password));
        }
    }

    // 64 hex characters in 8 groups, easy to write down: XXXXXXXX-XXXXXXXX-...
    private static string FormatRecoveryKey(byte[] key)
    {
        var hex = Convert.ToHexString(key);
        return string.Join("-", Enumerable.Range(0, hex.Length / 8).Select(i => hex.Substring(i * 8, 8)));
    }

    private static byte[]? ParseRecoveryKey(string text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        var cleaned = text.Replace("-", "").Replace(" ", "").Trim();
        if (cleaned.Length != KeySize * 2)
        {
            return null;
        }

        try
        {
            return Convert.FromHexString(cleaned);
        }
        catch (FormatException)
        {
            return null;
        }
    }
}