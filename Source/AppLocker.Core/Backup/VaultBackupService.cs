using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AppLocker.Core.Authentication;
using AppLocker.Core.Cryptography;

namespace AppLocker.Core.Backup;

public sealed class VaultBackupService(TimeProvider time) : IVaultBackupService
{
    private const string FormatName = "AppLocker.VaultBackup";
    private const int CurrentFormatVersion = 1;
    private const int MaxBackupFileBytes = 1_000_000;
    private const int WrappedKeyLength = AesGcmKeyWrapper.NonceSize + AesGcmKeyWrapper.TagSize + 32;

    private static readonly JsonSerializerOptions PrettyOptions = new() { WriteIndented = true };
    private static readonly JsonSerializerOptions CompactOptions = new() { WriteIndented = false };

    public string ToJson(VaultRecord vault)
    {
        ArgumentNullException.ThrowIfNull(vault);
        ValidateVault(vault);

        var dto = VaultDto.From(vault);
        var backup = new BackupDto
        {
            Format = FormatName,
            FormatVersion = CurrentFormatVersion,
            CreatedUtc = time.GetUtcNow(),
            Vault = dto,
            Checksum = ComputeChecksum(dto)
        };

        return JsonSerializer.Serialize(backup, PrettyOptions);
    }

    public VaultRecord FromJson(string json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            throw new InvalidDataException("The backup is empty.");
        }

        BackupDto? backup;
        try
        {
            backup = JsonSerializer.Deserialize<BackupDto>(json, PrettyOptions);
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException("The backup file is not valid.", ex);
        }

        if (backup is null || backup.Format != FormatName)
        {
            throw new InvalidDataException("This is not an AppLocker vault backup.");
        }

        if (backup.FormatVersion != CurrentFormatVersion)
        {
            throw new InvalidDataException($"Backup version {backup.FormatVersion} is not supported.");
        }

        // The checksum catches accidental damage early. Tampering is caught later by AES-GCM.
        if (!string.Equals(ComputeChecksum(backup.Vault), backup.Checksum, StringComparison.Ordinal))
        {
            throw new InvalidDataException("The backup is damaged (checksum does not match).");
        }

        var vault = backup.Vault.ToRecord();
        ValidateVault(vault);
        return vault;
    }

    public async Task ExportToFileAsync(VaultRecord vault, string path, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        var json = ToJson(vault);

        if (File.Exists(path))
        {
            throw new IOException($"A file already exists at '{path}'. A backup never overwrites a file.");
        }

        var directory = Path.GetDirectoryName(Path.GetFullPath(path));
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        var temp = path + ".tmp";
        try
        {
            await File.WriteAllTextAsync(temp, json, Encoding.UTF8, cancellationToken);

            // Read it back to prove the file on disk is good before it gets its real name.
            FromJson(await File.ReadAllTextAsync(temp, cancellationToken));

            File.Move(temp, path); // throws if the file appeared meanwhile, never overwrites
        }
        finally
        {
            if (File.Exists(temp))
            {
                File.Delete(temp);
            }
        }
    }

    public async Task<VaultRecord> ImportFromFileAsync(string path, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);

        if (new FileInfo(path).Length > MaxBackupFileBytes)
        {
            throw new InvalidDataException("The file is too large to be a vault backup.");
        }

        return FromJson(await File.ReadAllTextAsync(path, cancellationToken));
    }

    private static void ValidateVault(VaultRecord vault)
    {
        if (vault.PasswordSalt is null
            || vault.PasswordWrappedKey is null
            || vault.RecoveryWrappedKey is null
            || vault.PasswordSalt.Length < 16
            || vault.PasswordWrappedKey.Length != WrappedKeyLength
            || vault.RecoveryWrappedKey.Length != WrappedKeyLength
            || vault.Argon2MemoryKiB is < 8192 or > 1_048_576
            || vault.Argon2Iterations is < 1 or > 20
            || vault.Argon2Parallelism is < 1 or > 16)
        {
            throw new InvalidDataException("The vault data is invalid.");
        }
    }

    private static string ComputeChecksum(VaultDto vault)
    {
        var bytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(vault, CompactOptions));
        return Convert.ToHexString(SHA256.HashData(bytes));
    }

    private sealed class BackupDto
    {
        public string Format { get; set; } = "";
        public int FormatVersion { get; set; }
        public DateTimeOffset CreatedUtc { get; set; }
        public VaultDto Vault { get; set; } = new();
        public string Checksum { get; set; } = "";
    }

    private sealed class VaultDto
    {
        public int Version { get; set; }
        public byte[] PasswordSalt { get; set; } = [];
        public int Argon2MemoryKiB { get; set; }
        public int Argon2Iterations { get; set; }
        public int Argon2Parallelism { get; set; }
        public byte[] PasswordWrappedKey { get; set; } = [];
        public byte[] RecoveryWrappedKey { get; set; } = [];

        public static VaultDto From(VaultRecord v) => new()
        {
            Version = v.Version,
            PasswordSalt = v.PasswordSalt,
            Argon2MemoryKiB = v.Argon2MemoryKiB,
            Argon2Iterations = v.Argon2Iterations,
            Argon2Parallelism = v.Argon2Parallelism,
            PasswordWrappedKey = v.PasswordWrappedKey,
            RecoveryWrappedKey = v.RecoveryWrappedKey
        };

        public VaultRecord ToRecord() => new(
            Version,
            PasswordSalt,
            Argon2MemoryKiB,
            Argon2Iterations,
            Argon2Parallelism,
            PasswordWrappedKey,
            RecoveryWrappedKey);
    }
}