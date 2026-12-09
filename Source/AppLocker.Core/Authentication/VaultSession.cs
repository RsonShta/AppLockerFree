using System.Security.Cryptography;

namespace AppLocker.Core.Authentication;

/// <summary>
/// Holds the unlocked vault key in memory. The session takes ownership of the key array
/// and zeroes it on Lock or Dispose. It locks itself after being idle too long.
/// </summary>
public sealed class VaultSession : IDisposable
{
    private readonly object _sync = new();
    private readonly TimeProvider _time;
    private readonly TimeSpan _idleTimeout;
    private byte[]? _key;
    private DateTimeOffset _lastActivity;

    public VaultSession(byte[] key, TimeProvider time, TimeSpan idleTimeout)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(time);

        _key = key;
        _time = time;
        _idleTimeout = idleTimeout;
        _lastActivity = time.GetUtcNow();
    }

    public bool IsUnlocked
    {
        get
        {
            lock (_sync)
            {
                LockIfIdle();
                return _key is not null;
            }
        }
    }

    /// <summary>The vault key. Reading it counts as activity. Throws if the session is locked.</summary>
    public ReadOnlySpan<byte> Key
    {
        get
        {
            lock (_sync)
            {
                LockIfIdle();

                if (_key is null)
                {
                    throw new InvalidOperationException("The vault is locked.");
                }

                _lastActivity = _time.GetUtcNow();
                return _key;
            }
        }
    }

    
    /// <summary>
    /// Counts as activity without reading the key, so the session does not idle out
    /// while files are still unlocked. Does nothing if the session is already locked.
    /// </summary>
    public void KeepAlive()
    {
        lock (_sync)
        {
            LockIfIdle();

            if (_key is not null)
            {
                _lastActivity = _time.GetUtcNow();
            }
        }
    }


    public void Lock()
    {
        lock (_sync)
        {
            if (_key is not null)
            {
                CryptographicOperations.ZeroMemory(_key);
                _key = null;
            }
        }
    }

    public void Dispose() => Lock();

    private void LockIfIdle()
    {
        if (_key is not null && _time.GetUtcNow() - _lastActivity > _idleTimeout)
        {
            Lock();
        }
    }
}