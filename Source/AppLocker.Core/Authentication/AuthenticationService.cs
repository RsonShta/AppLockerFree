namespace AppLocker.Core.Authentication;

public sealed class AuthenticationService : IAuthenticationService
{
    private readonly IPasswordService _passwords;
    private readonly ICredentialStore _store;
    private readonly TimeProvider _time;
    private readonly TimeSpan _idleTimeout;

    // One attempt at a time, so parallel guesses cannot race the failed-attempt counter.
    private readonly SemaphoreSlim _gate = new(1, 1);

    public AuthenticationService(IPasswordService passwords, ICredentialStore store, TimeProvider time, TimeSpan idleTimeout)
    {
        ArgumentNullException.ThrowIfNull(passwords);
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(time);

        if (idleTimeout <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(idleTimeout), "Idle timeout must be positive.");
        }

        _passwords = passwords;
        _store = store;
        _time = time;
        _idleTimeout = idleTimeout;
    }

    public async Task<bool> IsSetUpAsync(CancellationToken cancellationToken = default)
        => await _store.LoadAsync(cancellationToken) is not null;

    public async Task<string> SetUpAsync(string password, CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            // Never overwrite an existing vault. That could make all protected files unreadable.
            if (await _store.LoadAsync(cancellationToken) is not null)
            {
                throw new InvalidOperationException("A vault already exists. Setup will not overwrite it.");
            }

            var created = await Task.Run(() => _passwords.CreateVault(password), cancellationToken);
            await _store.SaveAsync(new CredentialState(created.Vault, 0, null), cancellationToken);
            return created.RecoveryKey;
        }
        finally
        {
            _gate.Release();
        }
    }
    public async Task RestoreAsync(VaultRecord vault, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(vault);

        await _gate.WaitAsync(cancellationToken);
        try
        {
            // Restoring over a working vault could lock you out of your files, so it is refused.
            if (await _store.LoadAsync(cancellationToken) is not null)
            {
                throw new InvalidOperationException("A vault already exists. Restore only works on a fresh install.");
            }

            await _store.SaveAsync(new CredentialState(vault, 0, null), cancellationToken);
        }
        finally
        {
            _gate.Release();
        }
    }
    public Task<AuthResult> UnlockAsync(string password, CancellationToken cancellationToken = default)
        => GuardedAsync(vault =>
        {
            var key = _passwords.TryUnlock(vault, password);
            return key is null
                ? Attempt.Fail
                : new Attempt(true, null, new VaultSession(key, _time, _idleTimeout));
        }, cancellationToken);

    public Task<AuthResult> UnlockWithRecoveryKeyAsync(string recoveryKey, CancellationToken cancellationToken = default)
        => GuardedAsync(vault =>
        {
            var key = _passwords.TryUnlockWithRecoveryKey(vault, recoveryKey);
            return key is null
                ? Attempt.Fail
                : new Attempt(true, null, new VaultSession(key, _time, _idleTimeout));
        }, cancellationToken);

    public async Task<AuthResult> ChangePasswordAsync(string currentPassword, string newPassword, CancellationToken cancellationToken = default)
    {
        var policyError = _passwords.ValidatePolicy(newPassword);
        if (policyError is not null)
        {
            return new AuthResult(AuthStatus.InvalidNewPassword, Message: policyError);
        }

        return await GuardedAsync(vault =>
        {
            try
            {
                return new Attempt(true, _passwords.ChangePassword(vault, currentPassword, newPassword));
            }
            catch (UnauthorizedAccessException)
            {
                return Attempt.Fail;
            }
        }, cancellationToken);
    }

    public async Task<AuthResult> ResetPasswordWithRecoveryKeyAsync(string recoveryKey, string newPassword, CancellationToken cancellationToken = default)
    {
        var policyError = _passwords.ValidatePolicy(newPassword);
        if (policyError is not null)
        {
            return new AuthResult(AuthStatus.InvalidNewPassword, Message: policyError);
        }

        return await GuardedAsync(vault =>
        {
            try
            {
                return new Attempt(true, _passwords.ResetPasswordWithRecoveryKey(vault, recoveryKey, newPassword));
            }
            catch (UnauthorizedAccessException)
            {
                return Attempt.Fail;
            }
        }, cancellationToken);
    }

    // Shared flow: load, check lockout, run the attempt, then record success or failure.
    private async Task<AuthResult> GuardedAsync(Func<VaultRecord, Attempt> attempt, CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            var state = await _store.LoadAsync(cancellationToken);
            if (state is null)
            {
                return new AuthResult(AuthStatus.NotSetUp);
            }

            if (state.LockedUntil is { } until)
            {
                var remaining = until - _time.GetUtcNow();

                // A value above the maximum means the clock moved or the data is odd. Ignore it,
                // so a bad timestamp can never lock you out for days.
                if (remaining > TimeSpan.Zero && remaining <= ThrottlePolicy.MaxLockout)
                {
                    return new AuthResult(AuthStatus.LockedOut, RetryAfter: remaining, FailedAttempts: state.FailedAttempts);
                }
            }

            // Argon2 is slow on purpose, so run it off the calling thread.
            var result = await Task.Run(() => attempt(state.Vault), cancellationToken);

            if (!result.Succeeded)
            {
                var attempts = state.FailedAttempts + 1;
                var delay = ThrottlePolicy.GetLockoutDuration(attempts);
                DateTimeOffset? lockedUntil = delay > TimeSpan.Zero ? _time.GetUtcNow() + delay : null;

                await _store.SaveAsync(state with { FailedAttempts = attempts, LockedUntil = lockedUntil }, cancellationToken);

                return new AuthResult(
                    AuthStatus.WrongCredential,
                    RetryAfter: delay > TimeSpan.Zero ? delay : null,
                    FailedAttempts: attempts);
            }

            try
            {
                await _store.SaveAsync(new CredentialState(result.UpdatedVault ?? state.Vault, 0, null), cancellationToken);
            }
            catch
            {
                result.Session?.Dispose(); // do not leave a key in memory if saving failed
                throw;
            }

            return new AuthResult(AuthStatus.Success, result.Session);
        }
        finally
        {
            _gate.Release();
        }
    }

    private sealed record Attempt(bool Succeeded, VaultRecord? UpdatedVault = null, VaultSession? Session = null)
    {
        public static readonly Attempt Fail = new(false);
    }
}