using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Media;
using AppLocker.Core.Authentication;
using Microsoft.Win32;

namespace AppLocker.Dashboard;

public partial class SetupWindow : Window
{
    private readonly AppServices _services;
    private bool _vaultCreated;
    private bool _backupSaved;
    private bool _finished;

    public SetupWindow(AppServices services)
    {
        _services = services;
        InitializeComponent();
        Closing += OnClosing;
    }

    /// <summary>The unlocked session after a new setup. Null if a backup was restored instead.</summary>
    public VaultSession? Session { get; private set; }

    private void OnPasswordChanged(object sender, RoutedEventArgs e) => UpdateCreateButton();

    private void UpdateCreateButton()
    {
        var password = PasswordBox1.Password;
        var problem = password.Length == 0 ? null : _services.Passwords.ValidatePolicy(password);

        if (problem is null && password.Length > 0 && PasswordBox2.Password.Length > 0 && password != PasswordBox2.Password)
        {
            problem = "The two passwords are not the same.";
        }

        PolicyText.Text = problem ?? "";
        CreateButton.IsEnabled = password.Length > 0 && problem is null && PasswordBox2.Password == password;
    }

    private async void OnCreateClick(object sender, RoutedEventArgs e)
    {
        var password = PasswordBox1.Password;
        SetBusy(true, "Creating your vault. This takes a few seconds...");

        string recoveryKey;
        try
        {
            recoveryKey = await _services.Authentication.SetUpAsync(password);
        }
        catch (Exception ex)
        {
            // An async void handler must never throw, so the reason is shown on screen.
            PolicyText.Text = ex.Message;
            SetBusy(false, "");
            return;
        }

        // From here the vault exists. Show the key at once so it can never be lost unseen.
        _vaultCreated = true;
        RecoveryKeyBox.Text = recoveryKey;
        PasswordPanel.Visibility = Visibility.Collapsed;
        RecoveryPanel.Visibility = Visibility.Visible;
        SetBusy(false, "");

        try
        {
            // Signing in right away also proves that the new vault really opens.
            var unlock = await _services.Authentication.UnlockAsync(password);

            if (unlock.Status == AuthStatus.Success && unlock.Session is not null)
            {
                Session = unlock.Session;
            }
            else
            {
                ReportFirstSignInProblem(unlock.Message ?? unlock.Status.ToString());
            }
        }
        catch (Exception ex)
        {
            ReportFirstSignInProblem(ex.Message);
        }
        finally
        {
            PasswordBox1.Clear();
            PasswordBox2.Clear();
        }

        UpdateContinueButton();
    }

    private void ReportFirstSignInProblem(string reason)
    {
        ProblemText.Text =
            $"The vault was created, but the first sign in failed: {reason} Close this window and start AppLocker again to sign in.";
        _finished = true; // the key was shown, so closing is allowed
    }

    private async void OnRestoreClick(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog
        {
            Title = "Choose your vault backup",
            Filter = "AppLocker vault backup (*.alkvault)|*.alkvault",
        };

        if (dialog.ShowDialog(this) != true)
        {
            return;
        }

        SetBusy(true, "Checking the backup...");
        try
        {
            var vault = await _services.Backup.ImportFromFileAsync(dialog.FileName);
            await _services.Authentication.RestoreAsync(vault);

            MessageBox.Show(
                this,
                "The vault was restored. Now sign in with your old master password.",
                "AppLocker",
                MessageBoxButton.OK,
                MessageBoxImage.Information);

            DialogResult = true; // Session stays null, so the login screen comes next
        }
        catch (InvalidDataException ex)
        {
            PolicyText.Text = $"This is not a valid backup: {ex.Message}";
        }
        catch (Exception ex)
        {
            PolicyText.Text = ex.Message;
        }
        finally
        {
            SetBusy(false, "");
        }
    }

    private void OnCopyClick(object sender, RoutedEventArgs e)
    {
        try
        {
            Clipboard.SetText(RecoveryKeyBox.Text);
        }
        catch (ExternalException)
        {
            ProblemText.Text = "Could not use the clipboard. Write the key down instead.";
        }
    }

    private async void OnSaveBackupClick(object sender, RoutedEventArgs e)
    {
        var dialog = new SaveFileDialog
        {
            Title = "Save vault backup",
            Filter = "AppLocker vault backup (*.alkvault)|*.alkvault",
            FileName = $"AppLocker-vault-{DateTime.Now:yyyyMMdd}.alkvault",
            DefaultExt = ".alkvault",
            AddExtension = true,
            OverwritePrompt = false, // the backup service never overwrites, it reports instead
        };

        if (dialog.ShowDialog(this) != true)
        {
            return;
        }

        try
        {
            var state = await _services.CredentialStore.LoadAsync();
            if (state is null)
            {
                BackupStatusText.Foreground = Brushes.Firebrick;
                BackupStatusText.Text = "No vault was found to back up.";
                return;
            }

            await _services.Backup.ExportToFileAsync(state.Vault, dialog.FileName);

            _backupSaved = true;
            BackupStatusText.Foreground = Brushes.SeaGreen;
            BackupStatusText.Text = $"Saved: {dialog.FileName}";
            UpdateContinueButton();
        }
        catch (Exception ex)
        {
            BackupStatusText.Foreground = Brushes.Firebrick;
            BackupStatusText.Text = $"Could not save the backup: {ex.Message}";
        }
    }

    private void OnConfirmChanged(object sender, RoutedEventArgs e) => UpdateContinueButton();

    private void UpdateContinueButton() =>
        ContinueButton.IsEnabled = Session is not null && _backupSaved && WroteDownCheck.IsChecked == true;

    private void OnContinueClick(object sender, RoutedEventArgs e)
    {
        _finished = true;
        DialogResult = true;
    }

    private void OnClosing(object? sender, CancelEventArgs e)
    {
        if (_vaultCreated && !_finished)
        {
            MessageBox.Show(
                this,
                "Please save your recovery key and a vault backup first. The key is shown only once.",
                "AppLocker",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            e.Cancel = true;
        }
    }

    private void SetBusy(bool busy, string text)
    {
        PasswordPanel.IsEnabled = !busy;
        BusyText.Text = text;
    }
}