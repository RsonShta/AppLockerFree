using System.Security.Cryptography;
using AppLocker.Core.Authentication;
using AppLocker.Core.Cryptography;
using Xunit;

namespace AppLocker.Core.Tests.Cryptography;

public sealed class FileEncryptionServiceTests : IDisposable
{
    private const int HeaderSize = 25;
    private const int SmallChunk = 64; // small chunks make the boundary cases easy to hit

    private readonly FileEncryptionService _service = new();
    private readonly VaultSession _session = NewSession();

    private static VaultSession NewSession() =>
        new(RandomNumberGenerator.GetBytes(32), TimeProvider.System, TimeSpan.FromMinutes(30));

    public void Dispose() => _session.Dispose();

    private byte[] Encrypt(byte[] data, int chunkSize = SmallChunk, VaultSession? session = null)
    {
        using var output = new MemoryStream();
        _service.Encrypt(new MemoryStream(data), output, session ?? _session, chunkSize);
        return output.ToArray();
    }

    private byte[] Decrypt(byte[] encrypted, VaultSession? session = null)
    {
        using var output = new MemoryStream();
        _service.Decrypt(new MemoryStream(encrypted), output, session ?? _session);
        return output.ToArray();
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(15)]
    [InlineData(63)]
    [InlineData(64)]
    [InlineData(65)]
    [InlineData(128)]
    [InlineData(129)]
    [InlineData(1000)]
    public void RoundTrip_AtChunkBoundaries(int length)
    {
        var original = RandomNumberGenerator.GetBytes(length);

        var encrypted = Encrypt(original);

        Assert.Equal(HeaderSize + length + 16 * (length / SmallChunk + 1), encrypted.Length);
        Assert.Equal(original, Decrypt(encrypted));
    }

    [Fact]
    public void RoundTrip_LargeFile_WithDefaultChunkSize()
    {
        var original = RandomNumberGenerator.GetBytes(3 * 1024 * 1024 + 123_456);

        var encrypted = Encrypt(original, IFileEncryptionService.DefaultChunkSize);

        Assert.True(original.AsSpan().SequenceEqual(Decrypt(encrypted)));
    }

    [Fact]
    public void SamePlaintext_GivesDifferentCiphertextEachTime()
    {
        var data = RandomNumberGenerator.GetBytes(100);

        Assert.NotEqual(Encrypt(data), Encrypt(data));
    }

    [Fact]
    public void Ciphertext_DoesNotContainThePlaintext()
    {
        var secret = "this is a very secret sentence"u8.ToArray();

        var encrypted = Encrypt(secret);

        Assert.True(encrypted.AsSpan().IndexOf(secret) < 0);
    }

    [Fact]
    public void WrongKey_IsRejected()
    {
        var encrypted = Encrypt(RandomNumberGenerator.GetBytes(200));
        using var other = NewSession();

        Assert.Throws<InvalidDataException>(() => Decrypt(encrypted, other));
    }

    [Fact]
    public void ChangingAnySingleByte_IsDetected()
    {
        var encrypted = Encrypt(RandomNumberGenerator.GetBytes(150));

        for (var i = 0; i < encrypted.Length; i++)
        {
            var broken = (byte[])encrypted.Clone();
            broken[i] ^= 0x01;

            Assert.Throws<InvalidDataException>(() => Decrypt(broken));
        }
    }

    [Fact]
    public void CuttingTheFileAtAnyPoint_IsDetected()
    {
        var encrypted = Encrypt(RandomNumberGenerator.GetBytes(150));

        for (var length = 0; length < encrypted.Length; length++)
        {
            var cut = encrypted.AsSpan(0, length).ToArray();

            Assert.Throws<InvalidDataException>(() => Decrypt(cut));
        }
    }

    [Fact]
    public void ExtraDataAtTheEnd_IsDetected()
    {
        var encrypted = Encrypt(RandomNumberGenerator.GetBytes(150));

        foreach (var extra in new[] { 1, 5, 16, 100 })
        {
            var longer = encrypted.Concat(RandomNumberGenerator.GetBytes(extra)).ToArray();

            Assert.Throws<InvalidDataException>(() => Decrypt(longer));
        }
    }

    [Theory]
    [InlineData(0)]
    [InlineData(10)]
    [InlineData(25)]
    [InlineData(500)]
    public void RandomData_IsNotAnAppLockerFile(int length)
    {
        var garbage = RandomNumberGenerator.GetBytes(length);

        Assert.Throws<InvalidDataException>(() => Decrypt(garbage));
    }

    [Fact]
    public void LockedSession_CannotEncryptOrDecrypt()
    {
        var encrypted = Encrypt(RandomNumberGenerator.GetBytes(50));
        var locked = NewSession();
        locked.Lock();

        Assert.Throws<InvalidOperationException>(() => Encrypt(new byte[10], session: locked));
        Assert.Throws<InvalidOperationException>(() => Decrypt(encrypted, locked));
    }

    [Fact]
    public void CancelledToken_StopsEncryption()
    {
        using var output = new MemoryStream();

        Assert.Throws<OperationCanceledException>(() =>
            _service.Encrypt(new MemoryStream(new byte[10]), output, _session, SmallChunk, new CancellationToken(true)));
    }
}