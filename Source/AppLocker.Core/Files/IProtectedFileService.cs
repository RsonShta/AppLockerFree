using AppLocker.Core.Authentication;

namespace AppLocker.Core.Files;

/// <summary>
/// Safe file workflow. All methods throw on failure and leave your files as they were.
/// Typical exceptions: FileNotFoundException, IOException (target exists or file in use),
/// InvalidDataException (wrong key, damaged file, failed verification),
/// InvalidOperationException (session is locked).
/// </summary>
public interface IProtectedFileService
{
    /// <summary>Creates "name.ext.alk" next to the file. The original is kept. Returns the encrypted path.</summary>
    string Protect(string plainPath, VaultSession session, CancellationToken cancellationToken = default);

    /// <summary>Test-decrypts an encrypted file without writing anything. Throws if it cannot be read back.</summary>
    void VerifyEncrypted(string encryptedPath, VaultSession session, CancellationToken cancellationToken = default);

    /// <summary>Decrypts "name.ext.alk" into "name.ext". Refuses to overwrite. Returns the readable path.</summary>
    string Unlock(string encryptedPath, VaultSession session, CancellationToken cancellationToken = default);

    /// <summary>
    /// Encrypts the readable file into "name.ext.alk" (the old one becomes "name.ext.alk.bak"),
    /// checks it, and only then deletes the readable file.
    /// </summary>
    void Lock(string plainPath, VaultSession session, CancellationToken cancellationToken = default);
}