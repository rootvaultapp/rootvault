using System.Runtime.InteropServices;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace Rootvault.App;

/// <summary>
/// The message of a page. Success and remarks go by themselves after the time to read them. Errors,
/// warnings and everything with a button stay. A right click closes what has a cross, but not when
/// there is a button: there, the cross is an answer.
/// </summary>
public sealed partial class NoticeBar : InfoBar
{
    private bool passing, pointed, focused;
    private int turn; // Of the wait that counts; an older one closes nothing any more.

    public NoticeBar()
    {
        // What came while the page was not on screen has its time from now on.
        Loaded += (_, _) => Wait();
        Unloaded += (_, _) => turn++;
        PointerEntered += (_, _) => Hold(ref pointed, true);
        // Also when the message came up under the pointer.
        PointerMoved += (_, _) => Hold(ref pointed, true);
        PointerExited += (_, _) => Hold(ref pointed, false);
        PointerCanceled += (_, _) => Hold(ref pointed, false);
        GotFocus += (_, _) => Hold(ref focused, true);
        LostFocus += (_, _) => Hold(ref focused, false);
        RightTapped += (_, args) =>
        {
            if (HasButton || !IsClosable) return;
            args.Handled = true;
            IsOpen = false;
        };
    }

    private bool HasButton => ActionButton is { Visibility: Visibility.Visible };

    /// <param name="stays">Something the user has to do or a state, not news.</param>
    internal void Say(InfoBarSeverity severity, string text, string title = "", bool stays = false)
    {
        // Closed first: screen readers read a message when it opens.
        IsOpen = false;
        (Severity, Title, Message) = (severity, title, text);
        passing = !stays && !HasButton && severity is InfoBarSeverity.Success or InfoBarSeverity.Informational;
        (pointed, focused) = (false, false);
        IsOpen = text.Length > 0;
        Wait();
    }

    private void Hold(ref bool reason, bool on)
    {
        if (reason == on) return;
        reason = on;
        Wait();
    }

    /// <summary>Close it after a while, unless something comes in between.</summary>
    private async void Wait()
    {
        var current = ++turn;
        if (!passing || !IsOpen || !IsLoaded || pointed || focused) return;
        // Windows' setting for how long notifications stay, and more for a long text.
        if (!SystemParametersInfoW(GetMessageDuration, 0, out var set, 0)) set = 5;
        var seconds = Math.Max(set, 2 + (Title.Length + Message.Length) / 15.0);
        await Task.Delay(TimeSpan.FromSeconds(seconds));
        if (current == turn) IsOpen = false;
    }

    private const uint GetMessageDuration = 0x2016;

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SystemParametersInfoW(uint action, uint size, out uint value, uint flags);
}
