#if CRASH_TEST
using System.Runtime.InteropServices;

namespace Rootvault.App;

/// <summary>Only in the build of `build.ps1 -CrashTest`: end the app the way ROOTVAULT_CRASH says.</summary>
internal static partial class CrashTest
{
    public static unsafe void Run()
    {
        switch (Environment.GetEnvironmentVariable("ROOTVAULT_CRASH"))
        {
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
