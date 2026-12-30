using System.Runtime.InteropServices;
using Microsoft.UI.Dispatching;

namespace Rootvault.App;

/// <summary>
/// The icon in the notification area of the taskbar (design.md §9). It says only whether Rootvault
/// is unlocked: Windows remembers the texts of such icons, so a vault's name does not belong here.
/// It has a hidden window of its own. With the app's window as its owner, opening the menu would
/// count as opening the app, and Windows Hello would ask.
/// </summary>
internal sealed partial class TrayIcon : IDisposable
{
    private const uint Add = 0, Modify = 1, Delete = 2, SetVersion = 4; // NIM_*
    private const uint HasMessage = 0x01, HasIcon = 0x02, HasTip = 0x04, ShowTip = 0x80; // NIF_*
    private const uint Version = 4; // NOTIFYICON_VERSION_4
    private const uint Selected = 0x0400, SelectedByKey = 0x0401, ContextMenu = 0x007B; // NIN_SELECT, NIN_KEYSELECT, WM_CONTEXTMENU
    private const uint Popup = 0x80000000; // WS_POPUP
    private const uint IsIcon = 1, FromFile = 0x10; // IMAGE_ICON, LR_LOADFROMFILE
    private const int SmallIcon = 49; // SM_CXSMICON
    private const uint Disabled = 0x01, Separator = 0x0800; // MF_*
    private const uint ReturnsChoice = 0x0100, RightButton = 0x0002, NoMessages = 0x0080; // TPM_*
    private const nuint OpenChoice = 1, LockChoice = 2, QuitChoice = 3;

    private static readonly uint taskbarCreated = RegisterWindowMessageW("TaskbarCreated");
    private static readonly uint clicked = RegisterWindowMessageW("RootvaultTrayIcon");

    private readonly DispatcherQueue queue;
    private readonly Func<bool> canLock;
    private readonly Action open;
    private readonly Action @lock;
    private readonly Action quit;
    private readonly MessageHook? hook; // Lives as long as the window.
    private readonly nint window;
    private readonly nint icon;
    private bool unlocked;
    private bool choosing;

    /// <summary>
    /// Windows has the icon. If not, for example because the taskbar is not there at the moment,
    /// <see cref="Keep"/> tries again.
    /// </summary>
    public bool Shown { get; private set; }

    public TrayIcon(DispatcherQueue queue, bool unlocked, Func<bool> canLock, Action open, Action @lock, Action quit)
    {
        (this.queue, this.unlocked, this.canLock, this.open, this.@lock, this.quit) = (queue, unlocked, canLock, open, @lock, quit);
        // Not a message-only window: those do not hear when the taskbar starts again.
        window = CreateWindowExW(0, "Static", "Rootvault", Popup, 0, 0, 0, 0, 0, 0, 0, 0);
        if (window == 0) return;
        hook = new MessageHook(window, 1, OnMessage);
        var size = GetSystemMetricsForDpi(SmallIcon, GetDpiForSystem());
        icon = LoadImageW(0, Path.Combine(AppContext.BaseDirectory, "Assets", "rootvault.ico"), IsIcon, size, size, FromFile);
        Keep();
    }

    /// <summary>Put the icon there, if Windows does not have it.</summary>
    public void Keep()
    {
        if (Shown || hook is not { Works: true } || icon == 0) return;
        if (!Send(Add)) return;
        Shown = Send(SetVersion);
        if (!Shown) Send(Delete);
    }

    public void Tell(bool isUnlocked)
    {
        if (unlocked == isUnlocked) return;
        unlocked = isUnlocked;
        if (Shown) Send(Modify);
    }

    public void Dispose()
    {
        if (Shown) Send(Delete);
        Shown = false;
        if (window != 0) DestroyWindow(window);
        if (icon != 0) DestroyIcon(icon);
    }

    private unsafe bool Send(uint what)
    {
        var data = new NotifyIconData
        {
            Size = (uint)sizeof(NotifyIconData),
            Window = window,
            Id = 1,
            Flags = HasMessage | HasIcon | HasTip | ShowTip,
            Message = clicked,
            Icon = icon,
            Version = Version,
        };
        var tip = unlocked ? "Rootvault: unlocked" : "Rootvault: locked";
        tip.CopyTo(new Span<char>(data.Tip, 127));
        return Shell_NotifyIconW(what, &data);
    }

    private void OnMessage(uint message, nuint what, nint data)
    {
        if (message == taskbarCreated)
        {
            // A new taskbar knows nothing of the icons of the old one.
            Shown = false;
            Keep();
        }
        else if (message == clicked)
        {
            switch ((uint)data & 0xFFFF)
            {
                case Selected or SelectedByKey:
                    queue.TryEnqueue(() => open());
                    break;
                case ContextMenu:
                    var (x, y) = ((short)(what & 0xFFFF), (short)((what >> 16) & 0xFFFF));
                    queue.TryEnqueue(() => Choose(x, y));
                    break;
            }
        }
    }

    private void Choose(int x, int y)
    {
        if (choosing) return;
        var menu = CreatePopupMenu();
        if (menu == 0) return;
        choosing = true;
        nuint choice;
        try
        {
            AppendMenuW(menu, 0, OpenChoice, "&Open Rootvault");
            AppendMenuW(menu, canLock() ? 0 : Disabled, LockChoice, "&Lock");
            AppendMenuW(menu, Separator, 0, null);
            AppendMenuW(menu, 0, QuitChoice, "&Quit");
            SetMenuDefaultItem(menu, (uint)OpenChoice, 0);
            // Without this the menu stays when the user clicks somewhere else.
            SetForegroundWindow(window);
            choice = TrackPopupMenuEx(menu, ReturnsChoice | RightButton | NoMessages, x, y, window, 0);
        }
        finally
        {
            DestroyMenu(menu);
            choosing = false;
        }
        switch (choice)
        {
            case OpenChoice:
                open();
                break;
            case LockChoice:
                @lock();
                break;
            case QuitChoice:
                quit();
                break;
        }
    }

    /// <summary>NOTIFYICONDATAW.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct NotifyIconData
    {
        public uint Size;
        public nint Window;
        public uint Id, Flags, Message;
        public nint Icon;
        public fixed char Tip[128];
        public uint State, StateMask;
        public fixed char Info[256];
        public uint Version;
        public fixed char InfoTitle[64];
        public uint InfoFlags;
        public Guid Item;
        public nint BalloonIcon;
    }

    [LibraryImport("shell32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool Shell_NotifyIconW(uint what, NotifyIconData* data);

    [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial uint RegisterWindowMessageW(string name);

    [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial nint CreateWindowExW(uint extended, string type, string title, uint style, int x, int y, int width, int height, nint parent, nint menu, nint instance, nint data);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DestroyWindow(nint window);

    [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial nint LoadImageW(nint instance, string name, uint type, int width, int height, uint flags);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DestroyIcon(nint icon);

    [LibraryImport("user32.dll")]
    private static partial int GetSystemMetricsForDpi(int index, uint dpi);

    [LibraryImport("user32.dll")]
    private static partial uint GetDpiForSystem();

    [LibraryImport("user32.dll")]
    private static partial nint CreatePopupMenu();

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DestroyMenu(nint menu);

    [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool AppendMenuW(nint menu, uint flags, nuint id, string? text);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetMenuDefaultItem(nint menu, uint item, uint byPosition);

    [LibraryImport("user32.dll")]
    private static partial nuint TrackPopupMenuEx(nint menu, uint flags, int x, int y, nint window, nint area);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetForegroundWindow(nint window);
}
