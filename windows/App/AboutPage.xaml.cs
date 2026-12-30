using System.ComponentModel;
using System.Diagnostics;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace Rootvault.App;

internal sealed partial class AboutPage : UserControl
{
    internal AboutPage()
    {
        InitializeComponent();
        var (number, commit) = Installation.Version;
        Version.Text = commit == null ? $"Version {number}" : $"Version {number} ({commit[..7]})";
    }

    /// <summary>Open the text in the program the user has for text files.</summary>
    private void OnLicense(object sender, RoutedEventArgs e)
    {
        var file = Path.Combine(AppContext.BaseDirectory, "licenses", (string)((FrameworkElement)sender).Tag);
        try
        {
            Process.Start(new ProcessStartInfo(file) { UseShellExecute = true })?.Dispose();
            Message.IsOpen = false;
        }
        catch (Win32Exception x)
        {
            Message.Say(InfoBarSeverity.Error, $"{file} could not be opened: {x.Message}");
        }
    }
}
