using System.Runtime.InteropServices;

namespace Rootvault.App;

/// <summary>Tells when Windows locks this user's session or the computer goes to sleep or wakes up.</summary>
internal sealed partial class SessionWatch
{
    private const uint SessionChange = 0x02B1; // WM_WTSSESSION_CHANGE
    private const uint PowerBroadcast = 0x0218; // WM_POWERBROADCAST
    private const uint Destroyed = 0x0082; // WM_NCDESTROY
    private const nuint SessionLock = 7; // WTS_SESSION_LOCK
    private const nuint Suspend = 4; // PBT_APMSUSPEND
    private const nuint Resumed = 18; // PBT_APMRESUMEAUTOMATIC
    private const uint ThisSession = 0;

    private readonly SubclassProc callback; // Windows keeps only the pointer.
    private readonly Action screenLocked;
    private readonly Action suspending;
    private readonly Action resumed;

    /// <summary>False when Windows refused: then the app does not notice the screen lock.</summary>
    public bool Works { get; }

    public SessionWatch(nint window, Action screenLocked, Action suspending, Action resumed)
    {
        this.screenLocked = screenLocked;
        this.suspending = suspending;
        this.resumed = resumed;
        callback = OnMessage;
        Works = SetWindowSubclass(window, Marshal.GetFunctionPointerForDelegate(callback), 1, 0) && WTSRegisterSessionNotification(window, ThisSession);
    }

    private nint OnMessage(nint window, uint message, nuint what, nint data, nuint id, nuint reference)
    {
        switch (message)
        {
            case SessionChange when what == SessionLock:
                screenLocked();
                break;
            case PowerBroadcast when what == Suspend:
                suspending();
                break;
            case PowerBroadcast when what == Resumed:
                resumed();
                break;
            case Destroyed:
                WTSUnRegisterSessionNotification(window);
                RemoveWindowSubclass(window, Marshal.GetFunctionPointerForDelegate(callback), 1);
                break;
        }
        return DefSubclassProc(window, message, what, data);
    }

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate nint SubclassProc(nint window, uint message, nuint what, nint data, nuint id, nuint reference);

    [LibraryImport("comctl32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetWindowSubclass(nint window, nint callback, nuint id, nuint reference);

    [LibraryImport("comctl32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool RemoveWindowSubclass(nint window, nint callback, nuint id);

    [LibraryImport("comctl32.dll")]
    private static partial nint DefSubclassProc(nint window, uint message, nuint what, nint data);

    [LibraryImport("wtsapi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool WTSRegisterSessionNotification(nint window, uint flags);

    [LibraryImport("wtsapi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool WTSUnRegisterSessionNotification(nint window);
}
