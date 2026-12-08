using AppLocker.Core.Authentication;
using AppLocker.Core.Backup;
using Xunit;

namespace AppLocker.Core.Tests.Backup;

public sealed class VaultBackupServiceTests : IDisposable
{
    private const string Password = "correct horse battery staple";

    private readonly string _folder = Path.Combine(Path.GetTempPath(), "AppLockerBackupTests-" + Guid.NewGuid().ToString("N"));
    private readonly VaultBackupService _backup = new(TimeProvider.System);
    private readonly PasswordService _passwords = new();

    public void Dispose()
    {
        try
        {
            Directory.Delete(_folder, recursive: true);
        }
        catch (IOException)
        {
            // Folder missing or still in use. Not important for a temp folder.
        }
    }

    [Fact]
    public void ToJson_ThenFromJson_GivesAVaultThatStillUnlocks()
    {
        var created = _passwords.CreateVault(Password);

        var restored = _backup.FromJson(_backup.ToJson(created.Vault));

        var byPassword = _passwords.TryUnlock(restored, Password);
        var byRecovery = _passwords.TryUnlockWithRecoveryKey(restored, created.RecoveryKey);
        Assert.NotNull(byPassword);
        Assert.Equal(byPassword, byRecovery);
    }

    [Fact]
    public void Json_ContainsNoPasswordAndNoRecoveryKey()
    {
        var created = _passwords.CreateVault(Password);

        var json = _backup.ToJson(created.Vault);

        Assert.DoesNotContain(Password, json);
        Assert.DoesNotContain(created.RecoveryKey, json);
    }

    [Fact]
    public void ChangedValue_IsDetected()
    {
        var json = _backup.ToJson(_passwords.CreateVault(Password).Vault);
        Assert.Contains("\"Argon2Iterations\": 3", json);

        var tampered = json.Replace("\"Argon2Iterations\": 3", "\"Argon2Iterations\": 4");

        Assert.Throws<InvalidDataException>(() => _backup.FromJson(tampered));
    }

    [Theory]
    [InlineData("")]
    [InlineData("not json")]
    [InlineData("{}")]
    public void BadInput_IsRejected(string text)
    {
        Assert.Throws<InvalidDataException>(() => _backup.FromJson(text));
    }

    [Fact]
    public void BrokenVault_IsNotExported()
    {
        var vault = _passwords.CreateVault(Password).Vault with { PasswordWrappedKey = new byte[10] };

        Assert.Throws<InvalidDataException>(() => _backup.ToJson(vault));
    }

    [Fact]
    public async Task File_ExportThenImport_Works_AndLeavesNoTempFile()
    {
        var created = _passwords.CreateVault(Password);
        var path = Path.Combine(_folder, "vault.alkvault");

        await _backup.ExportToFileAsync(created.Vault, path);
        var imported = await _backup.ImportFromFileAsync(path);

        Assert.True(File.Exists(path));
        Assert.False(File.Exists(path + ".tmp"));
        Assert.NotNull(_passwords.TryUnlock(imported, Password));
    }

    [Fact]
    public async Task File_Export_NeverOverwritesAnExistingFile()
    {
        var vault = _passwords.CreateVault(Password).Vault;
        var path = Path.Combine(_folder, "vault.alkvault");

        await _backup.ExportToFileAsync(vault, path);
        var sizeBefore = new FileInfo(path).Length;

        await Assert.ThrowsAsync<IOException>(() => _backup.ExportToFileAsync(vault, path));
        Assert.Equal(sizeBefore, new FileInfo(path).Length);
    }
}