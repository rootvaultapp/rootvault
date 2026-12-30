using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace Rootvault.App;

public partial class App : Application
{
    private readonly string home;
    private readonly EventWaitHandle show, close;
    private readonly (InfoBarSeverity, string)? notice;
    private MainWindow? window;
    private RegisteredWaitHandle[] waiting = []; // The garbage collector would end the waits without it.

    /// <param name="show">Another process wants the window in front.</param>
    /// <param name="close">The installer wants Rootvault to close.</param>
    internal App(string home, EventWaitHandle show, EventWaitHandle close, (InfoBarSeverity, string)? notice)
    {
        (this.home, this.show, this.close, this.notice) = (home, show, close, notice);
        InitializeComponent();
        // Without this Windows writes the exception and its text into the event log. A bug must
        // not leave the vault open either.
        UnhandledException += (_, e) =>
        {
            e.Handled = true;
            OnError(e.Exception);
        };
    }

    /// <summary>A bug. The window goes on, locked.</summary>
    internal static void OnError(Exception e) => ((App)Current).window?.LockAfterError(e);

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        window = new MainWindow(home, notice);
        window.Activate();
        waiting = [On(show, window.BringToFront), On(close, window.Quit)];
#if CRASH_TEST
        CrashTest.Run();
#endif
    }

    private RegisteredWaitHandle On(EventWaitHandle sign, Action run) =>
        ThreadPool.RegisterWaitForSingleObject(sign, (_, _) => window!.DispatcherQueue.Enqueue(run), null, Timeout.Infinite, executeOnlyOnce: false);
}
