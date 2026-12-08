using System.Buffers.Binary;
using System.Security.Cryptography;
using AppLocker.Core.Authentication;

namespace AppLocker.Core.Cryptography;

/// <summary>
/// File format (version 1):
///   header: "ALKF" (4) + version (1) + chunk size (4, little endian) + file salt (16) = 25 bytes
///   then chunks: ciphertext (same length as the plain data) + tag (16)
/// Every chunk except the last holds exactly chunk-size bytes. The last chunk is shorter, and
/// may be empty (an empty file, or a file whose size is an exact multiple of the chunk size).
/// </summary>
public sealed class FileEncryptionService : IFileEncryptionService
{
    private const int MinChunkSize = 16;
    private const int MaxChunkSize = 16 * 1024 * 1024;

    private const int MagicLength = 4;
    private const int SaltSize = 16;
    private const int KeySize = 32;
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private const byte FormatVersion = 1;
    private const int HeaderSize = MagicLength + 1 + 4 + SaltSize;

    private static readonly byte[] Magic = "ALKF"u8.ToArray();
    private static readonly byte[] KeyInfo = "AppLocker.File.v1"u8.ToArray();

    public void Encrypt(
        Stream input,
        Stream output,
        VaultSession session,
        int chunkSize = IFileEncryptionService.DefaultChunkSize,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(session);

        if (chunkSize is < MinChunkSize or > MaxChunkSize)
        {
            throw new ArgumentOutOfRangeException(nameof(chunkSize));
        }

        var salt = RandomNumberGenerator.GetBytes(SaltSize);
        var header = BuildHeader(chunkSize, salt);
        var fileKey = DeriveFileKey(session, salt); // throws if the session is locked

        var plain = new byte[chunkSize];
        var cipher = new byte[chunkSize];
        var tag = new byte[TagSize];
        var nonce = new byte[NonceSize];
        var aad = new byte[HeaderSize + 1];
        header.CopyTo(aad, 0);

        try
        {
            using var aes = new AesGcm(fileKey, TagSize);
            output.Write(header);

            ulong index = 0;
            bool isFinal;
            do
            {
                cancellationToken.ThrowIfCancellationRequested();

                var read = ReadFully(input, plain);
                isFinal = read < chunkSize;

                aad[HeaderSize] = isFinal ? (byte)1 : (byte)0;
                BinaryPrimitives.WriteUInt64BigEndian(nonce.AsSpan(NonceSize - 8), index);

                aes.Encrypt(nonce, plain.AsSpan(0, read), cipher.AsSpan(0, read), tag, aad);
                output.Write(cipher, 0, read);
                output.Write(tag, 0, TagSize);
                index++;
            }
            while (!isFinal);

            output.Flush();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(fileKey);
            CryptographicOperations.ZeroMemory(plain);
            CryptographicOperations.ZeroMemory(cipher);
        }
    }

    public void Decrypt(
        Stream input,
        Stream output,
        VaultSession session,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(session);

        var header = new byte[HeaderSize];
        if (ReadFully(input, header) != HeaderSize || !header.AsSpan(0, MagicLength).SequenceEqual(Magic))
        {
            throw new InvalidDataException("This is not an AppLocker encrypted file.");
        }

        if (header[MagicLength] != FormatVersion)
        {
            throw new InvalidDataException($"File format version {header[MagicLength]} is not supported.");
        }

        var chunkSize = BinaryPrimitives.ReadInt32LittleEndian(header.AsSpan(MagicLength + 1, 4));
        if (chunkSize is < MinChunkSize or > MaxChunkSize)
        {
            throw new InvalidDataException("The file header is damaged.");
        }

        var salt = header.AsSpan(MagicLength + 5, SaltSize).ToArray();
        var fileKey = DeriveFileKey(session, salt); // throws if the session is locked

        var block = new byte[chunkSize + TagSize];
        var plain = new byte[chunkSize];
        var nonce = new byte[NonceSize];
        var aad = new byte[HeaderSize + 1];
        header.CopyTo(aad, 0);

        try
        {
            using var aes = new AesGcm(fileKey, TagSize);

            ulong index = 0;
            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();

                var count = ReadFully(input, block);

                // A chunk needs at least its tag. Zero here means the final chunk is missing.
                if (count < TagSize)
                {
                    throw new InvalidDataException("The file is incomplete or damaged.");
                }

                var isFinal = count < block.Length; // only the last chunk is shorter than a full one
                var plainLength = count - TagSize;

                aad[HeaderSize] = isFinal ? (byte)1 : (byte)0;
                BinaryPrimitives.WriteUInt64BigEndian(nonce.AsSpan(NonceSize - 8), index);

                try
                {
                    aes.Decrypt(
                        nonce,
                        block.AsSpan(0, plainLength),
                        block.AsSpan(plainLength, TagSize),
                        plain.AsSpan(0, plainLength),
                        aad);
                }
                catch (CryptographicException)
                {
                    throw new InvalidDataException("Wrong key, or the file was changed or damaged.");
                }

                // Only data that passed its check is ever written.
                output.Write(plain, 0, plainLength);

                if (isFinal)
                {
                    break;
                }

                index++;
            }

            output.Flush();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(fileKey);
            CryptographicOperations.ZeroMemory(plain);
            CryptographicOperations.ZeroMemory(block);
        }
    }

    private static byte[] BuildHeader(int chunkSize, byte[] salt)
    {
        var header = new byte[HeaderSize];
        Magic.CopyTo(header, 0);
        header[MagicLength] = FormatVersion;
        BinaryPrimitives.WriteInt32LittleEndian(header.AsSpan(MagicLength + 1, 4), chunkSize);
        salt.CopyTo(header, MagicLength + 5);
        return header;
    }

    // Each file gets its own key, made from the vault key and the file's random salt.
    private static byte[] DeriveFileKey(VaultSession session, byte[] salt)
    {
        var fileKey = new byte[KeySize];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, session.Key, fileKey, salt, KeyInfo);
        return fileKey;
    }

    // Stream.Read may return fewer bytes than asked, so keep reading until full or end of stream.
    private static int ReadFully(Stream stream, byte[] buffer)
    {
        var total = 0;
        while (total < buffer.Length)
        {
            var n = stream.Read(buffer, total, buffer.Length - total);
            if (n == 0)
            {
                break;
            }

            total += n;
        }

        return total;
    }
}