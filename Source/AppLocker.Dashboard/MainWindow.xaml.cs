using System.Windows;
using AppLocker.Core.Authentication;

namespace AppLocker.Dashboard;

public partial class MainWindow : Window
{
    private readonly VaultSession _session;

    public MainWindow(VaultSession session)
    {
        _session = session;
        InitializeComponent();

        StatusText.Text = "Signed in. The vault is unlocked. The file lists come next.";
        PathText.Text = $"Database: {((App)Application.Current).Services.DatabasePath}";

        // Closing the window erases the vault key from memory.
        Closed += (_, _) => _session.Dispose();
    }
}