using AppLocker.Core.Authentication;

namespace AppLocker.Core.Cryptography;

public interface IFileEncryptionService
{
    public const int DefaultChunkSize = 1024 * 1024;

    /// <summary>
    /// Encrypts everything from input into output. Needs an unlocked session.
    /// Throws InvalidOperationException if the session is locked.
    /// </summary>
    void Encrypt(
        Stream input,
        Stream output,
        VaultSession session,
        int chunkSize = DefaultChunkSize,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Decrypts into output. Throws InvalidDataException if the file is not an AppLocker file,
    /// the key is wrong, or the file was changed, cut short or extended.
    /// If it throws, treat anything already written to output as invalid and discard it.
    /// </summary>
    void Decrypt(
        Stream input,
        Stream output,
        VaultSession session,
        CancellationToken cancellationToken = default);
}