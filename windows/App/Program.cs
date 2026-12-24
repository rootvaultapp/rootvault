using System.Runtime.InteropServices;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;

namespace Rootvault.App;

public static partial class Program
{
    private const uint WerFaultReportingFlagNoHeap = 1;
    private const uint AnyProcess = uint.MaxValue;

    [STAThread]
    private static int Main()
    {
        // As core::harden: keep the heap, which holds secrets, out of Windows' crash reports.
        _ = WerSetFlags(WerFaultReportingFlagNoHeap);

        var home = Home.FromEnvironment();
        // One app per Rootvault home. The event disappears with the process that made it, so a
        // crash leaves nothing behind.
        using var show = new EventWaitHandle(false, EventResetMode.AutoReset, $@"Local\rootvault-windows-{home.Id}", out var first);
        if (!first)
        {
            // This process was started by the user and may take the foreground; pass that on.
            AllowSetForegroundWindow(AnyProcess);
            show.Set();
            return 0;
        }

        WinRT.ComWrappersSupport.InitializeComWrappers();
        Application.Start(parameters =>
        {
            var queue = DispatcherQueue.GetForCurrentThread();
            SynchronizationContext.SetSynchronizationContext(new DispatcherQueueSynchronizationContext(queue));
            _ = new App(home, show);
        });
        return 0;
    }

    [LibraryImport("kernel32.dll")]
    private static partial int WerSetFlags(uint flags);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool AllowSetForegroundWindow(uint processId);
}
