using System.Security.Cryptography;
using AppLocker.Core.Authentication;
using AppLocker.Core.Cryptography;

namespace AppLocker.Core.Files;

public sealed class ProtectedFileService(IFileEncryptionService crypto) : IProtectedFileService
{
    public const string EncryptedExtension = ".alk";
    public const string BackupExtension = ".bak";
    public const string TempExtension = ".alktmp";

    private readonly IFileEncryptionService _crypto = crypto ?? throw new ArgumentNullException(nameof(crypto));

    public string Protect(string plainPath, VaultSession session, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        ValidatePlainFile(plainPath);

        var encryptedPath = plainPath + EncryptedExtension;
        if (File.Exists(encryptedPath))
        {
            throw new IOException($"'{encryptedPath}' already exists. Nothing was changed.");
        }

        var tempPath = NewTempPath(encryptedPath);
        try
        {
            EncryptAndVerify(plainPath, tempPath, session, cancellationToken);
            File.Move(tempPath, encryptedPath); // never overwrites
            return encryptedPath;
        }
        catch
        {
            TryDelete(tempPath);
            throw;
        }
    }

    public void VerifyEncrypted(string encryptedPath, VaultSession session, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        ValidateEncryptedFile(encryptedPath);

        HashDecrypted(encryptedPath, session, cancellationToken);
    }

    public string Unlock(string encryptedPath, VaultSession session, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        ValidateEncryptedFile(encryptedPath);

        var plainPath = encryptedPath[..^EncryptedExtension.Length];
        if (Path.GetFileName(plainPath).Length == 0)
        {
            throw new ArgumentException("The file name is not valid.", nameof(encryptedPath));
        }

        if (File.Exists(plainPath))
        {
            throw new IOException($"'{plainPath}' already exists. Move it away or lock it first. Nothing was changed.");
        }

        var tempPath = NewTempPath(plainPath);
        try
        {
            using (var input = new FileStream(encryptedPath, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (var output = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                _crypto.Decrypt(input, output, session, cancellationToken);
            }

            File.Move(tempPath, plainPath); // never overwrites
            return plainPath;
        }
        catch
        {
            TryDelete(tempPath);
            throw;
        }
    }

    public void Lock(string plainPath, VaultSession session, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        ValidatePlainFile(plainPath);

        var encryptedPath = plainPath + EncryptedExtension;
        var tempPath = NewTempPath(encryptedPath);

        try
        {
            EncryptAndVerify(plainPath, tempPath, session, cancellationToken);

            if (File.Exists(encryptedPath))
            {
                // The previous encrypted version is kept as name.ext.alk.bak
                File.Replace(tempPath, encryptedPath, encryptedPath + BackupExtension);
            }
            else
            {
                File.Move(tempPath, encryptedPath);
            }
        }
        catch
        {
            TryDelete(tempPath);
            throw;
        }

        // Only now, with the new encrypted file safely in place, remove the readable one.
        File.Delete(plainPath);
    }

    // Encrypts into a new temp file, then proves it decrypts back to exactly the same bytes.
    private void EncryptAndVerify(string plainPath, string tempPath, VaultSession session, CancellationToken cancellationToken)
    {
        byte[] expectedHash;

        // Opened with FileShare.Read so nobody can change the file while we hash and encrypt it.
        using (var input = new FileStream(plainPath, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            expectedHash = SHA256.HashData(input);
            input.Position = 0;

            using var output = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            _crypto.Encrypt(input, output, session, cancellationToken: cancellationToken);
        }

        var actualHash = HashDecrypted(tempPath, session, cancellationToken);

        if (!CryptographicOperations.FixedTimeEquals(expectedHash, actualHash))
        {
            throw new InvalidDataException(
                "Verification failed: the encrypted copy does not match the original. Nothing was changed.");
        }
    }

    private byte[] HashDecrypted(string encryptedPath, VaultSession session, CancellationToken cancellationToken)
    {
        using var input = new FileStream(encryptedPath, FileMode.Open, FileAccess.Read, FileShare.Read);
        using var sink = new HashingSink();

        _crypto.Decrypt(input, sink, session, cancellationToken);
        return sink.GetHash();
    }

    // A random name, so we can never collide with (or delete) a file of the user's.
    private static string NewTempPath(string basePath) =>
        $"{basePath}.{Guid.NewGuid():N}{TempExtension}";

    private static void ValidatePlainFile(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);

        if (path.EndsWith(EncryptedExtension, StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("This already looks like an encrypted file.", nameof(path));
        }

        if (!File.Exists(path))
        {
            throw new FileNotFoundException("File not found.", path);
        }

        RejectLinks(path);
    }

    private static void ValidateEncryptedFile(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);

        if (!path.EndsWith(EncryptedExtension, StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException($"Encrypted files end with {EncryptedExtension}.", nameof(path));
        }

        if (!File.Exists(path))
        {
            throw new FileNotFoundException("File not found.", path);
        }

        RejectLinks(path);
    }

    private static void RejectLinks(string path)
    {
        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
        {
            throw new IOException("Shortcuts and links are not supported. Use the real file.");
        }
    }

    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (IOException)
        {
            // Best effort. A leftover *.alktmp file is harmless and can be deleted by hand.
        }
        catch (UnauthorizedAccessException)
        {
        }
    }
}