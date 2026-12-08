using AppLocker.Core.Authentication;

namespace AppLocker.Core.Backup;

public interface IVaultBackupService
{
    string ToJson(VaultRecord vault);

    /// <summary>Throws InvalidDataException if the text is not a valid, undamaged backup.</summary>
    VaultRecord FromJson(string json);

    /// <summary>Writes a backup file. Never overwrites an existing file.</summary>
    Task ExportToFileAsync(VaultRecord vault, string path, CancellationToken cancellationToken = default);

    Task<VaultRecord> ImportFromFileAsync(string path, CancellationToken cancellationToken = default);
}