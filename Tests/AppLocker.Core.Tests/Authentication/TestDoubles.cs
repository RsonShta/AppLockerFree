using AppLocker.Core.Authentication;

namespace AppLocker.Core.Tests.Authentication;

internal sealed class InMemoryCredentialStore : ICredentialStore
{
    public CredentialState? State { get; set; }

    public Task<CredentialState?> LoadAsync(CancellationToken cancellationToken = default)
        => Task.FromResult(State);

    public Task SaveAsync(CredentialState state, CancellationToken cancellationToken = default)
    {
        State = state;
        return Task.CompletedTask;
    }
}

/// <summary>A clock that only moves when the test says so.</summary>
internal sealed class ManualTimeProvider : TimeProvider
{
    private DateTimeOffset _now = new(2026, 1, 1, 12, 0, 0, TimeSpan.Zero);

    public override DateTimeOffset GetUtcNow() => _now;

    public void Advance(TimeSpan by) => _now += by;
}