using System.Runtime.InteropServices;

namespace Rootvault.App;

/// <summary>
/// Copies values so that Windows keeps them out of the clipboard history and does not send
/// them to other devices, and clears them again. Clearing asks only whether the
/// clipboard still belongs to this window; it never reads what is in there.
/// </summary>
internal sealed partial class SecretClipboard(nint window)
{
    private const uint UnicodeText = 13;
    private const uint Moveable = 0x0002;
    private const uint Zeroed = 0x0040;

    /// <summary>Formats Windows and clipboard managers look for; each holds a DWORD 0 ("no").</summary>
    private static readonly string[] Refusals = ["ExcludeClipboardContentFromMonitorProcessing", "CanIncludeInClipboardHistory", "CanUploadToCloudClipboard"];

    /// <summary>False when another program holds the clipboard.</summary>
    public bool Copy(string value)
    {
        if (!Open()) return false;
        try
        {
            // The refusals first: a value without them must never be there, even for a moment.
            var copied = EmptyClipboard()
                && Refusals.All(name => Put(RegisterClipboardFormatW(name), "\0"))
                && Put(UnicodeText, value);
            if (!copied) EmptyClipboard();
            return copied;
        }
        finally
        {
            CloseClipboard();
        }
    }

    /// <summary>Empty the clipboard if the last copy is still there.</summary>
    public void Clear()
    {
        if (GetClipboardOwner() != window || !Open()) return;
        try
        {
            if (GetClipboardOwner() == window) EmptyClipboard();
        }
        finally
        {
            CloseClipboard();
        }
    }

    private bool Open()
    {
        // Another program may hold it for a moment.
        for (var i = 0; i < 10; i++)
        {
            if (OpenClipboard(window)) return true;
            Thread.Sleep(10);
        }
        return false;
    }

    /// <summary>Puts the text and a zero after it there, so that "\0" makes a DWORD 0.</summary>
    private static unsafe bool Put(uint format, string data)
    {
        if (format == 0) return false;
        var memory = GlobalAlloc(Moveable | Zeroed, ((nuint)data.Length + 1) * sizeof(char));
        if (memory == 0) return false;
        var target = GlobalLock(memory);
        if (target != null)
        {
            data.CopyTo(new Span<char>(target, data.Length));
            GlobalUnlock(memory);
            // From here on the memory belongs to Windows.
            if (SetClipboardData(format, memory) != 0) return true;
        }
        GlobalFree(memory);
        return false;
    }

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool OpenClipboard(nint owner);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseClipboard();

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool EmptyClipboard();

    [LibraryImport("user32.dll")]
    private static partial nint GetClipboardOwner();

    [LibraryImport("user32.dll")]
    private static partial nint SetClipboardData(uint format, nint memory);

    [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial uint RegisterClipboardFormatW(string name);

    [LibraryImport("kernel32.dll")]
    private static partial nint GlobalAlloc(uint flags, nuint size);

    [LibraryImport("kernel32.dll")]
    private static unsafe partial void* GlobalLock(nint memory);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GlobalUnlock(nint memory);

    [LibraryImport("kernel32.dll")]
    private static partial nint GlobalFree(nint memory);
}
