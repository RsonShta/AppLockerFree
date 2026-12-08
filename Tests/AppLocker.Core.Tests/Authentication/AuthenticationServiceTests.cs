using AppLocker.Core.Authentication;
using Xunit;

namespace AppLocker.Core.Tests.Authentication;

public class AuthenticationServiceTests
{
    private const string Password = "correct horse battery staple";
    private const string WrongPassword = "this is the wrong password";
    private const string NewPassword = "another very long passphrase 42";

    private readonly InMemoryCredentialStore _store = new();
    private readonly ManualTimeProvider _clock = new();
    private readonly AuthenticationService _service;

    public AuthenticationServiceTests()
    {
        _service = new AuthenticationService(new PasswordService(), _store, _clock, TimeSpan.FromMinutes(5));
    }

    private async Task<string> SetUpAsync() => await _service.SetUpAsync(Password);

    [Fact]
    public async Task Unlock_BeforeSetup_ReturnsNotSetUp()
    {
        var result = await _service.UnlockAsync(Password);

        Assert.Equal(AuthStatus.NotSetUp, result.Status);
    }

    [Fact]
    public async Task SetUp_ThenUnlock_ReturnsOpenSession()
    {
        await SetUpAsync();

        var result = await _service.UnlockAsync(Password);

        Assert.Equal(AuthStatus.Success, result.Status);
        using var session = result.Session!;
        Assert.True(session.IsUnlocked);
        Assert.Equal(32, session.Key.Length);
    }

    [Fact]
    public async Task SetUp_Twice_Throws_AndKeepsTheFirstVault()
    {
        await SetUpAsync();
        var vaultBefore = _store.State!.Vault;

        await Assert.ThrowsAsync<InvalidOperationException>(() => _service.SetUpAsync(NewPassword));

        Assert.Same(vaultBefore, _store.State!.Vault);
    }

    [Fact]
    public async Task WrongPassword_IsCounted()
    {
        await SetUpAsync();

        var result = await _service.UnlockAsync(WrongPassword);

        Assert.Equal(AuthStatus.WrongCredential, result.Status);
        Assert.Equal(1, result.FailedAttempts);
        Assert.Null(result.Session);
        Assert.Equal(1, _store.State!.FailedAttempts);
    }

    [Fact]
    public async Task FifthFailure_StartsLockout_AndEvenCorrectPasswordIsRefused()
    {
        await SetUpAsync();

        AuthResult last = null!;
        for (var i = 0; i < 5; i++)
        {
            last = await _service.UnlockAsync(WrongPassword);
        }

        Assert.Equal(AuthStatus.WrongCredential, last.Status);
        Assert.Equal(TimeSpan.FromSeconds(30), last.RetryAfter!.Value);

        var duringLockout = await _service.UnlockAsync(Password);

        Assert.Equal(AuthStatus.LockedOut, duringLockout.Status);
        Assert.Null(duringLockout.Session);
    }

    [Fact]
    public async Task AfterLockoutEnds_CorrectPasswordWorks_AndCounterResets()
    {
        await SetUpAsync();
        for (var i = 0; i < 5; i++)
        {
            await _service.UnlockAsync(WrongPassword);
        }

        _clock.Advance(TimeSpan.FromSeconds(31));
        var result = await _service.UnlockAsync(Password);

        Assert.Equal(AuthStatus.Success, result.Status);
        result.Session!.Dispose();
        Assert.Equal(0, _store.State!.FailedAttempts);
        Assert.Null(_store.State.LockedUntil);
    }

    [Fact]
    public async Task LockoutTimeFarInTheFuture_IsIgnored_SoYouCannotBeLockedOutForDays()
    {
        await SetUpAsync();
        _store.State = _store.State! with
        {
            FailedAttempts = 9,
            LockedUntil = _clock.GetUtcNow().AddDays(10)
        };

        var result = await _service.UnlockAsync(Password);

        Assert.Equal(AuthStatus.Success, result.Status);
        result.Session!.Dispose();
    }

    [Fact]
    public async Task WrongRecoveryKey_UsesTheSameCounter()
    {
        await SetUpAsync();

        var result = await _service.UnlockWithRecoveryKeyAsync("0000-not-a-real-key");

        Assert.Equal(AuthStatus.WrongCredential, result.Status);
        Assert.Equal(1, _store.State!.FailedAttempts);
    }

    [Fact]
    public async Task RecoveryKey_Unlocks()
    {
        var recoveryKey = await SetUpAsync();

        var result = await _service.UnlockWithRecoveryKeyAsync(recoveryKey);

        Assert.Equal(AuthStatus.Success, result.Status);
        result.Session!.Dispose();
    }

    [Fact]
    public async Task ChangePassword_Works_AndOldPasswordStopsWorking()
    {
        await SetUpAsync();

        var change = await _service.ChangePasswordAsync(Password, NewPassword);
        Assert.Equal(AuthStatus.Success, change.Status);

        var oldTry = await _service.UnlockAsync(Password);
        Assert.Equal(AuthStatus.WrongCredential, oldTry.Status);

        var newTry = await _service.UnlockAsync(NewPassword);
        Assert.Equal(AuthStatus.Success, newTry.Status);
        newTry.Session!.Dispose();
    }

    [Fact]
    public async Task ChangePassword_WithWrongCurrentPassword_IsCountedAndChangesNothing()
    {
        await SetUpAsync();
        var vaultBefore = _store.State!.Vault;

        var change = await _service.ChangePasswordAsync(WrongPassword, NewPassword);

        Assert.Equal(AuthStatus.WrongCredential, change.Status);
        Assert.Equal(1, _store.State!.FailedAttempts);
        Assert.Same(vaultBefore, _store.State.Vault);
    }

    [Fact]
    public async Task ChangePassword_WithWeakNewPassword_IsRejected_AndChangesNothing()
    {
        await SetUpAsync();
        var vaultBefore = _store.State!.Vault;

        var change = await _service.ChangePasswordAsync(Password, "short");

        Assert.Equal(AuthStatus.InvalidNewPassword, change.Status);
        Assert.False(string.IsNullOrEmpty(change.Message));
        Assert.Same(vaultBefore, _store.State!.Vault);
        Assert.Equal(0, _store.State.FailedAttempts);
    }

    [Fact]
    public async Task ResetWithRecoveryKey_SetsNewPassword()
    {
        var recoveryKey = await SetUpAsync();

        var reset = await _service.ResetPasswordWithRecoveryKeyAsync(recoveryKey, NewPassword);
        Assert.Equal(AuthStatus.Success, reset.Status);

        var login = await _service.UnlockAsync(NewPassword);
        Assert.Equal(AuthStatus.Success, login.Status);
        login.Session!.Dispose();
    }
}