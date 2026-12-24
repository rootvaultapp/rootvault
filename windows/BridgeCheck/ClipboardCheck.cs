using System.Runtime.InteropServices;
using Rootvault.App;

namespace Rootvault.BridgeCheck;

/// <summary>
/// Checks the app's clipboard code without touching the user's clipboard: this process moves to
/// a window station without a screen, which has its own clipboard. The clipboard history does not
/// watch that one, so only the marks for it can be checked here.
/// </summary>
internal static partial class ClipboardCheck
{
    private const uint AllAccess = 0x000F_037F;
    private const uint DesktopAccess = 0x000F_01FF;
    private static readonly nint MessageOnly = -3;

    public static void Run(Action<bool, string> check)
    {
        Console.WriteLine("clipboard (in a window station without a screen)");
        var station = CreateWindowStationW(null, 0, AllAccess, 0);
        if (station == 0 || station == GetProcessWindowStation() || !SetProcessWindowStation(station))
        {
            Console.WriteLine($"  SKIP Windows gives this process no window station (error {Marshal.GetLastPInvokeError()})");
            return;
        }
        if (CreateDesktopW("rootvault-bridge-check", 0, 0, 0, DesktopAccess, 0) is var desktop && (desktop == 0 || !SetThreadDesktop(desktop)))
        {
            Console.WriteLine($"  SKIP no desktop (error {Marshal.GetLastPInvokeError()})");
            return;
        }
        var window = CreateWindowExW(0, "STATIC", null, 0, 0, 0, 0, 0, MessageOnly, 0, 0, 0);
        var other = CreateWindowExW(0, "STATIC", null, 0, 0, 0, 0, 0, MessageOnly, 0, 0, 0);
        check(window != 0 && other != 0, "windows in it");
        // Windows gives every program of this login the same station, so it may be in use.
        if (CountClipboardFormats() != 0)
        {
            Console.WriteLine("  SKIP there is something in its clipboard; it stays untouched");
            return;
        }

        var clipboard = new SecretClipboard(window);
        const string secret = "Pässwört 🔑 日本";
        check(clipboard.Copy(secret) && Read(13) is { } text && Marshal.PtrToStringUni(text) == secret, "Copy puts the value there");
        string[] marks = ["ExcludeClipboardContentFromMonitorProcessing", "CanIncludeInClipboardHistory", "CanUploadToCloudClipboard"];
        check(marks.All(m => Read(RegisterClipboardFormatW(m)) is { } value && Marshal.ReadInt32(value) == 0), "marked: not for clipboard managers, the history and the cloud");
        clipboard.Clear();
        check(CountClipboardFormats() == 0, "Clear empties it");

        clipboard.Copy(secret);
        var another = new SecretClipboard(other);
        another.Copy("from another program");
        clipboard.Clear();
        check(Read(13) is { } kept && Marshal.PtrToStringUni(kept) == "from another program", "Clear leaves what another program copied since");

        var held = OpenClipboard(other);
        check(held && !clipboard.Copy(secret), "Copy reports that another program holds the clipboard");
        CloseClipboard();
        // The station can outlive this process, and the copy with it.
        another.Clear();
        check(CountClipboardFormats() == 0, "nothing is left behind");
    }

    /// <summary>The data stays valid because nothing else uses this clipboard.</summary>
    private static nint? Read(uint format)
    {
        if (!OpenClipboard(0)) return null;
        var memory = GetClipboardData(format);
        var data = memory == 0 ? (nint?)null : GlobalLock(memory);
        if (memory != 0) GlobalUnlock(memory);
        CloseClipboard();
        return data;
    }

    [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    private static partial nint CreateWindowStationW(string? name, uint flags, uint access, nint security);

    [LibraryImport("user32.dll")]
    private static partial nint GetProcessWindowStation();

    [LibraryImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetProcessWindowStation(nint station);

    [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    private static partial nint CreateDesktopW(string name, nint device, nint mode, uint flags, uint access, nint security);

    [LibraryImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetThreadDesktop(nint desktop);

    [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial nint CreateWindowExW(uint extended, string type, string? title, uint style, int x, int y, int width, int height, nint parent, nint menu, nint instance, nint data);

    [LibraryImport("user32.dll")]
    private static partial int CountClipboardFormats();

    [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial uint RegisterClipboardFormatW(string name);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool OpenClipboard(nint owner);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseClipboard();

    [LibraryImport("user32.dll")]
    private static partial nint GetClipboardData(uint format);

    [LibraryImport("kernel32.dll")]
    private static partial nint GlobalLock(nint memory);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GlobalUnlock(nint memory);
}
