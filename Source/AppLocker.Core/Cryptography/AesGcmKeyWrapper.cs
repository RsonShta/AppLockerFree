using System.Security.Cryptography;

namespace AppLocker.Core.Cryptography;

/// <summary>
/// Encrypts and decrypts small secrets (like the vault key) with AES-256-GCM.
/// Stored layout: nonce (12 bytes) + tag (16 bytes) + ciphertext.
/// </summary>
internal static class AesGcmKeyWrapper
{
    public const int NonceSize = 12;
    public const int TagSize = 16;

    public static byte[] Wrap(byte[] wrappingKey, byte[] plaintext, byte[] associatedData)
    {
        var nonce = RandomNumberGenerator.GetBytes(NonceSize);
        var cipher = new byte[plaintext.Length];
        var tag = new byte[TagSize];

        using var aes = new AesGcm(wrappingKey, TagSize);
        aes.Encrypt(nonce, plaintext, cipher, tag, associatedData);

        var result = new byte[NonceSize + TagSize + cipher.Length];
        Buffer.BlockCopy(nonce, 0, result, 0, NonceSize);
        Buffer.BlockCopy(tag, 0, result, NonceSize, TagSize);
        Buffer.BlockCopy(cipher, 0, result, NonceSize + TagSize, cipher.Length);
        return result;
    }

    /// <summary>Returns null if the key is wrong or the data was changed.</summary>
    public static byte[]? Unwrap(byte[] wrappingKey, byte[] wrapped, byte[] associatedData)
    {
        if (wrapped.Length <= NonceSize + TagSize)
        {
            return null;
        }

        var cipherLength = wrapped.Length - NonceSize - TagSize;
        var plaintext = new byte[cipherLength];

        try
        {
            using var aes = new AesGcm(wrappingKey, TagSize);
            aes.Decrypt(
                wrapped.AsSpan(0, NonceSize),
                wrapped.AsSpan(NonceSize + TagSize, cipherLength),
                wrapped.AsSpan(NonceSize, TagSize),
                plaintext,
                associatedData);
            return plaintext;
        }
        catch (CryptographicException)
        {
            CryptographicOperations.ZeroMemory(plaintext);
            return null;
        }
    }
}