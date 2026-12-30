#if CRASH_TEST
using System.Runtime.InteropServices;

namespace Rootvault.App;

/// <summary>Only in the build of `build.ps1 -CrashTest`: end the app the way ROOTVAULT_CRASH says.</summary>
internal static partial class CrashTest
{
    public static async void Run()
    {
        // At once, or when the start is long over.
        if (int.TryParse(Environment.GetEnvironmentVariable("ROOTVAULT_CRASH_AFTER"), out var ms)) await Task.Delay(ms);
        End();
    }

    private static unsafe void End()
    {
        switch (Environment.GetEnvironmentVariable("ROOTVAULT_CRASH"))
        {
            case "in-window":
                // Not a crash: the app has to lock and go on.
                throw new InvalidOperationException("crash test");
            case "exception":
                new Thread(() => throw new InvalidOperationException("crash test")).Start();
                break;
            case "failfast":
                Environment.FailFast("crash test");
                break;
            case "native":
                RaiseFailFastException(0, 0, 0);
                break;
            case "access-violation":
                ((delegate* unmanaged<void>)16)();
                break;
        }
    }

    [LibraryImport("kernel32.dll")]
    private static partial void RaiseFailFastException(nint record, nint context, uint flags);
}
#endif
