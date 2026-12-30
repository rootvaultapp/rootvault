using Microsoft.UI.Xaml;

namespace Rootvault.App;

public partial class App : Application
{
    private readonly string home;
    private readonly EventWaitHandle show;
    private MainWindow? window;
    private RegisteredWaitHandle? waiting; // The garbage collector would end the wait without it.

    internal App(string home, EventWaitHandle show)
    {
        this.home = home;
        this.show = show;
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
        window = new MainWindow(home);
        window.Activate();
        waiting = ThreadPool.RegisterWaitForSingleObject(show, (_, _) => window.DispatcherQueue.Enqueue(window.BringToFront), null, Timeout.Infinite, executeOnlyOnce: false);
#if CRASH_TEST
        CrashTest.Run();
#endif
    }
}
