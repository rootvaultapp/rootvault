using System.ComponentModel;
using System.Diagnostics;
using System.Reflection;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace Rootvault.App;

internal sealed partial class AboutPage : UserControl
{
    internal AboutPage()
    {
        InitializeComponent();
        // "0.1.0+<commit>"; the build adds the commit.
        var version = typeof(AboutPage).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()!.InformationalVersion.Split('+');
        Version.Text = version is [var number, { Length: >= 7 } commit] ? $"Version {number} ({commit[..7]})" : $"Version {version[0]}";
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
            Message.Message = $"{file} could not be opened: {x.Message}";
            Message.IsOpen = true;
        }
    }
}
