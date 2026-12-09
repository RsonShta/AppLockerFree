using System.Security.Cryptography;
using AppLocker.Core.Authentication;
using AppLocker.Core.Cryptography;
using AppLocker.Core.Files;
using Xunit;

namespace AppLocker.Core.Tests.Files;

public sealed class ProtectedFolderServiceTests : IDisposable
{
    // Every test works in its own temp folder. Your real files are never touched.
    private readonly string _root = Path.Combine(Path.GetTempPath(), "AppLockerFolderTests-" + Guid.NewGuid().ToString("N"));
    private readonly ProtectedFolderService _folders;
    private readonly VaultSession _session = NewSession();

    public ProtectedFolderServiceTests()
    {
        Directory.CreateDirectory(_root);
        _folders = new ProtectedFolderService(
            new ProtectedFileService(new FileEncryptionService()),
            new FolderSafety([], []));
    }

    public void Dispose()
    {
        _session.Dispose();

        try
        {
            Directory.Delete(_root, recursive: true);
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

    private string Write(string relativePath, string text)
    {
        var path = Path.Combine(_root, relativePath);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, text);
        return path;
    }

    private string[] WriteThreeFiles() =>
    [
        Write("a.txt", "aaa"),
        Write(@"sub\b.txt", "bbb"),
        Write(@"sub\deep\c.txt", "ccc"),
    ];

    [Fact]
    public void ProtectFolder_EncryptsEveryFileInSubfolders_AndKeepsOriginals()
    {
        var files = WriteThreeFiles();

        var result = _folders.ProtectFolder(_root, _session);

        Assert.Equal(3, result.Done);
        Assert.True(result.Succeeded);
        Assert.Empty(result.Warnings);
        Assert.All(files, f =>
        {
            Assert.True(File.Exists(f));
            Assert.True(File.Exists(f + ".alk"));
        });
    }

    [Fact]
    public void ProtectFolder_SkipsFilesThatAreAlreadyProtected()
    {
        WriteThreeFiles();
        _folders.ProtectFolder(_root, _session);

        var second = _folders.ProtectFolder(_root, _session);

        Assert.Equal(0, second.Done);
        Assert.Equal(3, second.Skipped);
    }

    [Fact]
    public void ProtectFolder_NeverTouchesBackupOrTempFiles()
    {
        Write("keep.txt", "keep");
        Write("old.txt.alk.bak", "an old encrypted version");
        Write("stray.txt.0123456789abcdef.alktmp", "leftover");

        var result = _folders.ProtectFolder(_root, _session);

        Assert.Single(result.Files);
        Assert.Empty(Directory.GetFiles(_root, "*.alk.bak.alk"));
        Assert.Empty(Directory.GetFiles(_root, "*.alktmp.alk"));
    }

    [Fact]
    public void LockFolder_RemovesTheReadableFiles_AndKeepsEncryptedOnes()
    {
        var files = WriteThreeFiles();
        _folders.ProtectFolder(_root, _session);

        var result = _folders.LockFolder(_root, _session);

        Assert.Equal(3, result.Done);
        Assert.All(files, f =>
        {
            Assert.False(File.Exists(f));
            Assert.True(File.Exists(f + ".alk"));
            Assert.True(File.Exists(f + ".alk.bak"));
        });
    }

    [Fact]
    public void UnlockFolder_RestoresEveryFile_AndKeepsTheEncryptedOnes()
    {
        var files = WriteThreeFiles();
        _folders.ProtectFolder(_root, _session);
        _folders.LockFolder(_root, _session);

        var result = _folders.UnlockFolder(_root, _session);

        Assert.Equal(3, result.Done);
        Assert.Equal("aaa", File.ReadAllText(files[0]));
        Assert.Equal("bbb", File.ReadAllText(files[1]));
        Assert.Equal("ccc", File.ReadAllText(files[2]));
        Assert.All(files, f => Assert.True(File.Exists(f + ".alk")));
        Assert.All(result.Files, f => Assert.True(File.Exists(f.OutputPath!)));
    }

    [Fact]
    public void UnlockFolder_SkipsFilesThatAreAlreadyReadable()
    {
        WriteThreeFiles();
        _folders.ProtectFolder(_root, _session); // originals are still there

        var result = _folders.UnlockFolder(_root, _session);

        Assert.Equal(0, result.Done);
        Assert.Equal(3, result.Skipped);
    }

    [Fact]
    public void LockFolder_AlsoProtectsNewFiles()
    {
        WriteThreeFiles();
        _folders.ProtectFolder(_root, _session);
        _folders.LockFolder(_root, _session);
        _folders.UnlockFolder(_root, _session);
        var added = Write("new.txt", "brand new");

        var result = _folders.LockFolder(_root, _session);

        Assert.Equal(4, result.Done);
        Assert.False(File.Exists(added));
        Assert.True(File.Exists(added + ".alk"));
    }

    [Fact]
    public void OneBusyFile_DoesNotStopTheOthers()
    {
        Write("a.txt", "a");
        var busy = Write("b.txt", "b");
        Write("c.txt", "c");
        FolderOperationResult result;

        using (new FileStream(busy, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            result = _folders.ProtectFolder(_root, _session);
        }

        Assert.Equal(2, result.Done);
        Assert.Equal(1, result.Failed);
        Assert.False(result.Succeeded);
        Assert.False(File.Exists(busy + ".alk"));
        Assert.Empty(Directory.GetFiles(_root, "*.alktmp", SearchOption.AllDirectories));
    }

    [Fact]
    public void UnlockFolder_WithTheWrongKey_ChangesNothing()
    {
        var files = WriteThreeFiles();
        _folders.ProtectFolder(_root, _session);
        _folders.LockFolder(_root, _session);
        using var other = NewSession();

        var result = _folders.UnlockFolder(_root, other);

        Assert.Equal(3, result.Failed);
        Assert.All(files, f => Assert.False(File.Exists(f)));
        Assert.Empty(Directory.GetFiles(_root, "*.alktmp", SearchOption.AllDirectories));
    }

    [Fact]
    public void LockedVault_IsRefusedBeforeAnythingHappens()
    {
        var files = WriteThreeFiles();
        using var locked = NewSession();
        locked.Lock();

        Assert.Throws<InvalidOperationException>(() => _folders.ProtectFolder(_root, locked));

        Assert.All(files, f => Assert.False(File.Exists(f + ".alk")));
    }

    [Fact]
    public void Scan_CountsFilesAndBytes_AndIgnoresBackupAndTempFiles()
    {
        Write("a.txt", "aaaa");
        Write(@"sub\b.txt", "bb");
        Write("c.txt.alk", "encrypted");
        Write("old.txt.alk.bak", "backup");
        Write("stray.txt.0123abcd.alktmp", "temp");

        var scan = _folders.Scan(_root);

        Assert.Equal(2, scan.PlainFiles);
        Assert.Equal(1, scan.EncryptedFiles);
        Assert.Equal(2, scan.IgnoredFiles);
        Assert.Equal(6, scan.PlainBytes);
        Assert.Empty(scan.Warnings);
    }

    [Fact]
    public void Safety_RejectsAWholeDrive()
    {
        var safety = new FolderSafety([], []);

        Assert.Throws<ArgumentException>(() => safety.EnsureAllowed(Path.GetPathRoot(_root)!));
    }

    [Fact]
    public void Safety_RejectsAFolderThatIsOrContainsAProtectedPath()
    {
        var inner = Path.Combine(_root, "data");
        var deeper = Path.Combine(inner, "x");
        Directory.CreateDirectory(deeper);
        var safety = new FolderSafety([], [inner]);

        Assert.Throws<ArgumentException>(() => safety.EnsureAllowed(_root)); // contains it
        Assert.Throws<ArgumentException>(() => safety.EnsureAllowed(inner)); // is it
        Assert.Throws<ArgumentException>(() => safety.EnsureAllowed(deeper)); // inside it
    }

    [Fact]
    public void Safety_RejectsBlockedTrees()
    {
        var sub = Path.Combine(_root, "sub");
        Directory.CreateDirectory(sub);
        var safety = new FolderSafety([_root], []);

        Assert.Throws<ArgumentException>(() => safety.EnsureAllowed(_root));
        Assert.Throws<ArgumentException>(() => safety.EnsureAllowed(sub));
    }

    [Fact]
    public void Safety_RejectsAMissingFolder()
    {
        var safety = new FolderSafety([], []);

        Assert.Throws<DirectoryNotFoundException>(() => safety.EnsureAllowed(Path.Combine(_root, "nope")));
    }
}