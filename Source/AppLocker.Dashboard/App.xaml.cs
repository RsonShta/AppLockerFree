using System.Windows;
using AppLocker.Core.Authentication;

namespace AppLocker.Dashboard;

public partial class App : Application
{
    // "Local\" means one copy per Windows sign in session.
    private const string SingleInstanceName = @"Local\AppLocker.Dashboard.SingleInstance";

    private Mutex? _singleInstance;

    public AppServices Services { get; private set; } = null!;

    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        // The setup and login windows must not end the app when they close.
        ShutdownMode = ShutdownMode.OnExplicitShutdown;

        _singleInstance = new Mutex(initiallyOwned: true, SingleInstanceName, out var isFirstCopy);
        if (!isFirstCopy)
        {
            MessageBox.Show("AppLocker is already running.", "AppLocker", MessageBoxButton.OK, MessageBoxImage.Information);
            _singleInstance.Dispose();
            _singleInstance = null;
            Shutdown();
            return;
        }

        try
        {
            Services = AppServices.Create();

            var session = await SignInAsync();
            if (session is null)
            {
                Shutdown();
                return;
            }

            var main = new MainWindow(session);
            MainWindow = main;
            ShutdownMode = ShutdownMode.OnMainWindowClose;
            main.Show();
        }
        catch (Exception ex)
        {
            // Top of the app: show the reason instead of closing silently.
            MessageBox.Show(
                $"AppLocker could not start.\n\n{ex.Message}",
                "AppLocker",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
            Shutdown(1);
        }
    }

    protected override void OnExit(ExitEventArgs e)
    {
        if (_singleInstance is not null)
        {
            _singleInstance.ReleaseMutex();
            _singleInstance.Dispose();
        }

        base.OnExit(e);
    }

    // Returns the unlocked session, or null if the user closed the window without signing in.
    private async Task<VaultSession?> SignInAsync()
    {
        if (!await Services.Authentication.IsSetUpAsync())
        {
            var setup = new SetupWindow(Services);
            if (setup.ShowDialog() != true)
            {
                setup.Session?.Dispose();
                return null;
            }

            if (setup.Session is not null)
            {
                return setup.Session;
            }

            // A backup was restored. The login screen comes next.
        }

        var login = new LoginWindow(Services);
        return login.ShowDialog() == true ? login.Session : null;
    }
}