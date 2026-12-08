using System.Security.Cryptography;
using System.Text;
using AppLocker.Core.Authentication;
using AppLocker.Core.Cryptography;
using AppLocker.Core.Files;
using Xunit;

namespace AppLocker.Core.Tests.Files;

public sealed class ProtectedFileServiceTests : IDisposable
{
    // Every test works in its own temp folder. Your real files are never touched.
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "AppLockerFileTests-" + Guid.NewGuid().ToString("N"));
    private readonly FileEncryptionService _crypto = new();
    private readonly ProtectedFileService _files;
    private readonly VaultSession _session = NewSession();

    public ProtectedFileServiceTests()
    {
        Directory.CreateDirectory(_folder);
        _files = new ProtectedFileService(_crypto);
    }

    public void Dispose()
    {
        _session.Dispose();

        try
        {
            Directory.Delete(_folder, recursive: true);
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }

    private static VaultSession NewSession() =>
        new(RandomNumberGenerator.GetBytes(32), TimeProvider.System, TimeSpan.FromMinutes(30));

    private string Write(string name, string text)
    {
        var path = Path.Combine(_folder, name);
        File.WriteAllText(path, text);
        return path;
    }

    private static void FlipOneByte(string path)
    {
        var bytes = File.ReadAllBytes(path);
        bytes[bytes.Length / 2] ^= 0x01;
        File.WriteAllBytes(path, bytes);
    }

    private string DecryptToText(string encryptedPath)
    {
        using var input = File.OpenRead(encryptedPath);
        using var output = new MemoryStream();
        _crypto.Decrypt(input, output, _session);
        return Encoding.UTF8.GetString(output.ToArray());
    }

    private void AssertNoTempFiles() =>
        Assert.Empty(Directory.GetFiles(_folder, "*" + ProtectedFileService.TempExtension));

    [Fact]
    public void Protect_CreatesEncryptedCopy_AndKeepsTheOriginal()
    {
        var plain = Write("bank-notes.txt", "my secret text");

        var encrypted = _files.Protect(plain, _session);

        Assert.Equal(plain + ".alk", encrypted);
        Assert.Equal("my secret text", File.ReadAllText(plain));
        Assert.True(File.ReadAllBytes(encrypted).AsSpan().IndexOf("my secret text"u8) < 0);
        AssertNoTempFiles();
    }

    [Fact]
    public void Protect_RefusesToOverwriteAnExistingEncryptedFile()
    {
        var plain = Write("a.txt", "hello");
        File.WriteAllText(plain + ".alk", "existing");

        Assert.Throws<IOException>(() => _files.Protect(plain, _session));

        Assert.Equal("existing", File.ReadAllText(plain + ".alk"));
        AssertNoTempFiles();
    }

    [Fact]
    public void Protect_WithLockedSession_ChangesNothing()
    {
        var plain = Write("a.txt", "hello");
        var locked = NewSession();
        locked.Lock();

        Assert.Throws<InvalidOperationException>(() => _files.Protect(plain, locked));

        Assert.False(File.Exists(plain + ".alk"));
        Assert.Equal("hello", File.ReadAllText(plain));
        AssertNoTempFiles();
    }

    [Fact]
    public void Protect_MissingFile_Throws()
    {
        Assert.Throws<FileNotFoundException>(() => _files.Protect(Path.Combine(_folder, "missing.txt"), _session));
    }

    [Fact]
    public void Protect_RefusesAnEncryptedFileName()
    {
        Assert.Throws<ArgumentException>(() => _files.Protect(Path.Combine(_folder, "x.txt.alk"), _session));
    }

    [Fact]
    public void Unlock_RestoresTheFile_AndKeepsTheEncryptedOne()
    {
        var plain = Write("notes.txt", "private notes");
        var encrypted = _files.Protect(plain, _session);
        File.Delete(plain);

        var restored = _files.Unlock(encrypted, _session);

        Assert.Equal(plain, restored);
        Assert.Equal("private notes", File.ReadAllText(plain));
        Assert.True(File.Exists(encrypted));
        AssertNoTempFiles();
    }

    [Fact]
    public void Unlock_RefusesToOverwriteAnExistingFile()
    {
        var plain = Write("notes.txt", "original");
        var encrypted = _files.Protect(plain, _session);
        File.WriteAllText(plain, "changed after protect");

        Assert.Throws<IOException>(() => _files.Unlock(encrypted, _session));

        Assert.Equal("changed after protect", File.ReadAllText(plain));
        AssertNoTempFiles();
    }

    [Fact]
    public void Unlock_WithWrongKey_ChangesNothing()
    {
        var plain = Write("notes.txt", "private notes");
        var encrypted = _files.Protect(plain, _session);
        File.Delete(plain);
        using var other = NewSession();

        Assert.Throws<InvalidDataException>(() => _files.Unlock(encrypted, other));

        Assert.False(File.Exists(plain));
        AssertNoTempFiles();
    }

    [Fact]
    public void Unlock_TamperedFile_ChangesNothing()
    {
        var plain = Write("notes.txt", "some private notes");
        var encrypted = _files.Protect(plain, _session);
        File.Delete(plain);
        FlipOneByte(encrypted);

        Assert.Throws<InvalidDataException>(() => _files.Unlock(encrypted, _session));

        Assert.False(File.Exists(plain));
        AssertNoTempFiles();
    }

    [Fact]
    public void Lock_AfterEditing_UpdatesTheEncryptedFile_KeepsBackup_AndRemovesPlainFile()
    {
        var plain = Write("notes.txt", "version one");
        var encrypted = _files.Protect(plain, _session);
        File.Delete(plain);
        _files.Unlock(encrypted, _session);
        File.WriteAllText(plain, "version two");

        _files.Lock(plain, _session);

        Assert.False(File.Exists(plain));
        Assert.Equal("version two", DecryptToText(encrypted));
        Assert.Equal("version one", DecryptToText(encrypted + ".bak"));
        AssertNoTempFiles();
    }

    [Fact]
    public void Lock_WithoutAnEncryptedFile_CreatesIt()
    {
        var plain = Write("new.txt", "fresh");

        _files.Lock(plain, _session);

        Assert.False(File.Exists(plain));
        Assert.Equal("fresh", DecryptToText(plain + ".alk"));
        Assert.False(File.Exists(plain + ".alk.bak"));
        AssertNoTempFiles();
    }

    [Fact]
    public void Lock_WhenFileIsInUse_ChangesNothing()
    {
        var plain = Write("busy.txt", "in use");

        using (var held = new FileStream(plain, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            Assert.Throws<IOException>(() => _files.Lock(plain, _session));
        }

        Assert.True(File.Exists(plain));
        Assert.False(File.Exists(plain + ".alk"));
        AssertNoTempFiles();
    }

    [Fact]
    public void VerifyEncrypted_PassesForGoodFile_FailsForDamagedFile()
    {
        var plain = Write("notes.txt", "some private notes");
        var encrypted = _files.Protect(plain, _session);

        _files.VerifyEncrypted(encrypted, _session);

        FlipOneByte(encrypted);
        Assert.Throws<InvalidDataException>(() => _files.VerifyEncrypted(encrypted, _session));
    }

    [Fact]
    public void EmptyFile_RoundTrips()
    {
        var plain = Write("empty.txt", "");
        var encrypted = _files.Protect(plain, _session);
        File.Delete(plain);

        _files.Unlock(encrypted, _session);

        Assert.Equal(0, new FileInfo(plain).Length);
    }
}