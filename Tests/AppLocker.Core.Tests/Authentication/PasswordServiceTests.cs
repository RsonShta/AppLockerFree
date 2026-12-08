using AppLocker.Core.Authentication;
using Xunit;

namespace AppLocker.Core.Tests.Authentication;

public class PasswordServiceTests
{
    private const string Password = "correct horse battery staple";
    private const string NewPassword = "another very long passphrase 42";

    private readonly PasswordService _service = new();

    [Fact]
    public void Unlock_WithCorrectPassword_ReturnsKey()
    {
        var created = _service.CreateVault(Password);

        var key = _service.TryUnlock(created.Vault, Password);

        Assert.NotNull(key);
        Assert.Equal(32, key!.Length);
    }

    [Fact]
    public void Unlock_WithWrongPassword_ReturnsNull()
    {
        var created = _service.CreateVault(Password);

        Assert.Null(_service.TryUnlock(created.Vault, "this is the wrong password"));
    }

    [Fact]
    public void ShortPassword_IsRejected()
    {
        Assert.Throws<ArgumentException>(() => _service.CreateVault("short"));
    }

    [Fact]
    public void TwoVaults_WithSamePassword_HaveDifferentSaltsAndKeys()
    {
        var a = _service.CreateVault(Password);
        var b = _service.CreateVault(Password);

        Assert.NotEqual(a.Vault.PasswordSalt, b.Vault.PasswordSalt);
        Assert.NotEqual(_service.TryUnlock(a.Vault, Password), _service.TryUnlock(b.Vault, Password));
    }

    [Fact]
    public void ChangePassword_OldFails_NewWorks_KeyStaysTheSame()
    {
        var created = _service.CreateVault(Password);
        var keyBefore = _service.TryUnlock(created.Vault, Password);

        var changed = _service.ChangePassword(created.Vault, Password, NewPassword);

        Assert.Null(_service.TryUnlock(changed, Password));
        var keyAfter = _service.TryUnlock(changed, NewPassword);
        Assert.NotNull(keyAfter);
        Assert.Equal(keyBefore, keyAfter); // same key means files never need re-encryption
    }

    [Fact]
    public void ChangePassword_WithWrongCurrentPassword_Throws()
    {
        var created = _service.CreateVault(Password);

        Assert.Throws<UnauthorizedAccessException>(
            () => _service.ChangePassword(created.Vault, "not my current password", NewPassword));
    }

    [Fact]
    public void RecoveryKey_UnlocksSameKeyAsPassword()
    {
        var created = _service.CreateVault(Password);

        var byPassword = _service.TryUnlock(created.Vault, Password);
        var byRecovery = _service.TryUnlockWithRecoveryKey(created.Vault, created.RecoveryKey);

        Assert.NotNull(byRecovery);
        Assert.Equal(byPassword, byRecovery);
    }

    [Fact]
    public void RecoveryKey_WrongOrMalformed_ReturnsNull()
    {
        var created = _service.CreateVault(Password);
        var other = _service.CreateVault(Password);

        Assert.Null(_service.TryUnlockWithRecoveryKey(created.Vault, other.RecoveryKey));
        Assert.Null(_service.TryUnlockWithRecoveryKey(created.Vault, "not a key"));
        Assert.Null(_service.TryUnlockWithRecoveryKey(created.Vault, ""));
    }

    [Fact]
    public void ResetWithRecoveryKey_SetsNewPassword_AndKeepsKey()
    {
        var created = _service.CreateVault(Password);
        var keyBefore = _service.TryUnlock(created.Vault, Password);

        var reset = _service.ResetPasswordWithRecoveryKey(created.Vault, created.RecoveryKey, NewPassword);

        Assert.Null(_service.TryUnlock(reset, Password));
        Assert.Equal(keyBefore, _service.TryUnlock(reset, NewPassword));
        Assert.NotNull(_service.TryUnlockWithRecoveryKey(reset, created.RecoveryKey)); // recovery key still valid
    }
}