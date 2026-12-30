using System.Runtime.InteropServices;

namespace Rootvault.App;

/// <summary>Sees the messages Windows sends to a window. The window gets them all the same.</summary>
internal sealed partial class MessageHook
{
    private const uint Destroyed = 0x0082; // WM_NCDESTROY

    private readonly SubclassProc callback; // Windows keeps only the pointer.
    private readonly Action<uint, nuint, nint> seen;

    /// <summary>False when Windows refused: <paramref name="seen"/> is never called then.</summary>
    public bool Works { get; }

    public MessageHook(nint window, nuint id, Action<uint, nuint, nint> seen)
    {
        this.seen = seen;
        callback = OnMessage;
        Works = SetWindowSubclass(window, Marshal.GetFunctionPointerForDelegate(callback), id, 0);
    }

    private nint OnMessage(nint window, uint message, nuint what, nint data, nuint id, nuint reference)
    {
        seen(message, what, data);
        if (message == Destroyed) RemoveWindowSubclass(window, Marshal.GetFunctionPointerForDelegate(callback), id);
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
}
