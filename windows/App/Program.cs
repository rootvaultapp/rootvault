using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Rootvault.Core;

namespace Rootvault.App;

public static partial class Program
{
    private const uint AnyProcess = uint.MaxValue;

    [STAThread]
    private static int Main(string[] args)
    {
        // For the uninstaller: remove what the app leaves in the user's registry, and its key at Windows Hello.
        if (args is ["--uninstall"])
        {
            Installation.EndConnectors();
            Bridge.UnregisterBrowsers(Bridge.DesktopHome());
            Bridge.HelloForget(Bridge.DesktopHome());
            return Bridge.RemoveRegistryEntries() ? 0 : 1;
        }
        if (args is ["--close"]) return Installation.CloseOthers();
        Bridge.HardenProcess();
        // .NET would write the text of the exception into the event log, which every user of this
        // computer can read. What happens in the window ends in App.UnhandledException instead.
        AppDomain.CurrentDomain.UnhandledException += (_, _) => Process.GetCurrentProcess().Kill();

        var home = Bridge.DesktopHome();
        // One app per Rootvault home. The event disappears with the process that made it, so a
        // crash leaves nothing behind.
        using var show = new EventWaitHandle(false, EventResetMode.AutoReset, $@"Local\rootvault-windows-{Id(home)}", out var first);
        if (!first)
        {
            // This process was started by the user and may take the foreground; pass that on.
            AllowSetForegroundWindow(AnyProcess);
            show.Set();
            return 0;
        }

        // What the installer says after an update.
        var notice = args switch
        {
            ["--updated"] => (InfoBarSeverity.Success, $"Rootvault is up to date now: version {Installation.Version.Number}."),
            ["--update-failed"] => (InfoBarSeverity.Warning, "The new version could not be installed. This is still the one you had. You can try it again in the settings."),
            _ => ((InfoBarSeverity, string)?)null,
        };
        using var close = Installation.CloseRequest();
        WinRT.ComWrappersSupport.InitializeComWrappers();
        Application.Start(parameters =>
        {
            var queue = DispatcherQueue.GetForCurrentThread();
            SynchronizationContext.SetSynchronizationContext(new GuardedQueue.Context(queue));
            _ = new App(home, show, close, notice);
        });
        return 0;
    }

    /// <summary>The same for every way to write the path that Windows treats as equal.</summary>
    private static string Id(string path)
    {
        path = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path)).ToUpperInvariant();
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(path)).AsSpan(0, 8));
    }

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool AllowSetForegroundWindow(uint processId);
}
