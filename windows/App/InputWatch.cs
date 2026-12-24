using System.Runtime.InteropServices;
using Microsoft.UI.Content;
using Microsoft.UI.Input;

namespace Rootvault.App;

/// <summary>
/// Tells about typing, clicking, touching and scrolling in all windows of this thread, before
/// they get it: also in menus and dialogs, whose XAML events do not reach the main window's
/// content. It sees nothing of other programs.
/// </summary>
internal sealed unsafe partial class InputWatch
{
    private const int GetMessageHook = 3; // WH_GETMESSAGE
    private const nuint Removed = 1; // PM_REMOVE: the message is about to be handled

    private readonly HookProc callback; // Windows keeps only the pointer.
    private readonly Func<bool> input;
    private readonly List<InputPointerSource> pointers = []; // Keeps them alive.

    /// <summary>False when Windows refused: then nothing counts as input.</summary>
    public bool Works { get; }

    /// <param name="input">Returns false to keep the input from the window.</param>
    public InputWatch(Func<bool> input)
    {
        this.input = input;
        callback = OnMessage;
        Works = SetWindowsHookExW(GetMessageHook, Marshal.GetFunctionPointerForDelegate(callback), 0, GetCurrentThreadId()) != 0;
    }

    /// <summary>
    /// Watch the mouse, pen and touch in a window, with its menus and dialogs: WinUI gets that
    /// input past the message queue, except on the title bar.
    /// </summary>
    public void Watch(ContentIsland island)
    {
        var source = InputPointerSource.GetForIsland(island);
        source.PointerPressed += (_, _) => input();
        source.PointerWheelChanged += (_, _) => input();
        pointers.Add(source);
    }

    private nint OnMessage(int code, nuint what, Message* message)
    {
        if (code == 0 && what == Removed && IsInput(message->Number) && !input()) message->Number = 0;
        return CallNextHookEx(0, code, what, message);
    }

    private static bool IsInput(uint message) => message switch
    {
        0x0100 or 0x0104 => true, // WM_KEYDOWN, WM_SYSKEYDOWN
        0x0201 or 0x0204 or 0x0207 or 0x020B => true, // WM_LBUTTONDOWN, WM_RBUTTONDOWN, WM_MBUTTONDOWN, WM_XBUTTONDOWN
        0x00A1 or 0x00A4 => true, // WM_NCLBUTTONDOWN, WM_NCRBUTTONDOWN (title bar and borders)
        0x020A or 0x020E => true, // WM_MOUSEWHEEL, WM_MOUSEHWHEEL
        0x0242 or 0x0246 => true, // WM_NCPOINTERDOWN, WM_POINTERDOWN
        0x024E or 0x024F => true, // WM_POINTERWHEEL, WM_POINTERHWHEEL
        _ => false,
    };

    /// <summary>The start of MSG; the rest is not needed.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct Message
    {
        public nint Window;
        public uint Number;
    }

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate nint HookProc(int code, nuint what, Message* message);

    [LibraryImport("user32.dll")]
    private static partial nint SetWindowsHookExW(int type, nint callback, nint module, uint thread);

    [LibraryImport("user32.dll")]
    private static partial nint CallNextHookEx(nint hook, int code, nuint what, Message* message);

    [LibraryImport("kernel32.dll")]
    private static partial uint GetCurrentThreadId();
}
