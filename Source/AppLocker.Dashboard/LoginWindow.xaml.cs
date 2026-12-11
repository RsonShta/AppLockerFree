using System.Windows;
using System.Windows.Threading;
using AppLocker.Core.Authentication;

namespace AppLocker.Dashboard;

public partial class LoginWindow : Window
{
    private readonly AppServices _services;
    private readonly DispatcherTimer _lockoutTimer = new() { Interval = TimeSpan.FromSeconds(1) };
    private DateTimeOffset? _lockedUntil;
    private bool _busy;

    public LoginWindow(AppServices services)
    {
        _services = services;
        InitializeComponent();

        _lockoutTimer.Tick += (_, _) => UpdateLockoutText();
        Loaded += (_, _) => PasswordInput.Focus();
    }

    /// <summary>The unlocked session after a successful sign in.</summary>
    public VaultSession? Session { get; private set; }

    private async void OnUnlockClick(object sender, RoutedEventArgs e)
    {
        var password = PasswordInput.Password;
        if (password.Length == 0)
        {
            return;
        }

        SetBusy(true);
        try
        {
            var result = await _services.Authentication.UnlockAsync(password);
            PasswordInput.Clear();
            HandleResult(result);
        }
        catch (Exception ex)
        {
            // An async void handler must never throw, so the reason is shown on screen.
            MessageText.Text = ex.Message;
        }
        finally
        {
            SetBusy(false);
        }
    }

    private async void OnResetClick(object sender, RoutedEventArgs e)
    {
        var recoveryKey = RecoveryKeyInput.Text.Trim();
        var newPassword = NewPassword1.Password;

        if (recoveryKey.Length == 0)
        {
            MessageText.Text = "Enter your recovery key.";
            return;
        }

        var problem = _services.Passwords.ValidatePolicy(newPassword);
        if (problem is not null)
        {
            MessageText.Text = problem;
            return;
        }

        if (newPassword != NewPassword2.Password)
        {
            MessageText.Text = "The two passwords are not the same.";
            return;
        }

        SetBusy(true);
        try
        {
            var result = await _services.Authentication.ResetPasswordWithRecoveryKeyAsync(recoveryKey, newPassword);

            switch (result.Status)
            {
                case AuthStatus.Success:
                {
                    result.Session?.Dispose(); // in case a session came back, we sign in fresh below
                    var unlock = await _services.Authentication.UnlockAsync(newPassword);
                    RecoveryKeyInput.Clear();
                    NewPassword1.Clear();
                    NewPassword2.Clear();
                    HandleResult(unlock);
                    break;
                }

                case AuthStatus.WrongCredential:
                    MessageText.Text = $"That recovery key is not correct. Failed attempts so far: {result.FailedAttempts}.";
                    if (result.RetryAfter is { } wait)
                    {
                        StartLockout(wait);
                    }

                    break;

                case AuthStatus.LockedOut:
                    StartLockout(result.RetryAfter ?? TimeSpan.FromMinutes(1));
                    break;

                default:
                    MessageText.Text = result.Message ?? "The password could not be reset.";
                    break;
            }
        }
        catch (Exception ex)
        {
            MessageText.Text = ex.Message;
        }
        finally
        {
            SetBusy(false);
        }
    }

    private void HandleResult(AuthResult result)
    {
        switch (result.Status)
        {
            case AuthStatus.Success when result.Session is not null:
                Session = result.Session;
                DialogResult = true;
                return;

            case AuthStatus.WrongCredential:
                MessageText.Text = $"Wrong password. Failed attempts so far: {result.FailedAttempts}.";
                if (result.RetryAfter is { } wait)
                {
                    StartLockout(wait);
                }

                return;

            case AuthStatus.LockedOut:
                StartLockout(result.RetryAfter ?? TimeSpan.FromMinutes(1));
                return;

            case AuthStatus.NotSetUp:
                MessageText.Text = "No vault was found. Close AppLocker and start it again to set one up.";
                return;

            default:
                MessageText.Text = result.Message ?? "Could not sign in.";
                return;
        }
    }

    private void StartLockout(TimeSpan wait)
    {
        _lockedUntil = DateTimeOffset.UtcNow + wait;
        _lockoutTimer.Start();
        UpdateButtons();
        UpdateLockoutText();
    }

    private void UpdateLockoutText()
    {
        if (_lockedUntil is not { } until)
        {
            return;
        }

        var left = until - DateTimeOffset.UtcNow;
        if (left <= TimeSpan.Zero)
        {
            _lockoutTimer.Stop();
            _lockedUntil = null;
            UpdateButtons();
            MessageText.Text = "You can try again now.";
            return;
        }

        var clock = left.TotalHours >= 1
            ? $"{(int)left.TotalHours}:{left.Minutes:00}:{left.Seconds:00}"
            : $"{(int)left.TotalMinutes:00}:{left.Seconds:00}";

        MessageText.Text = $"Too many wrong attempts. Try again in {clock}.";
    }

    private void OnForgotClick(object sender, RoutedEventArgs e) => ShowResetMode(true);

    private void OnBackClick(object sender, RoutedEventArgs e) => ShowResetMode(false);

    private void ShowResetMode(bool reset)
    {
        LoginPanel.Visibility = reset ? Visibility.Collapsed : Visibility.Visible;
        ResetPanel.Visibility = reset ? Visibility.Visible : Visibility.Collapsed;
        UnlockButton.IsDefault = !reset;
        ResetButton.IsDefault = reset;
        MessageText.Text = "";

        if (reset)
        {
            RecoveryKeyInput.Focus();
        }
        else
        {
            PasswordInput.Focus();
        }
    }

    private void SetBusy(bool busy)
    {
        _busy = busy;
        UpdateButtons();
    }

    private void UpdateButtons()
    {
        var enabled = !_busy && _lockedUntil is null;
        UnlockButton.IsEnabled = enabled;
        ResetButton.IsEnabled = enabled;
    }
}