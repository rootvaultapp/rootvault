using Microsoft.UI;
using Microsoft.UI.System;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Color = Windows.UI.Color;

namespace Rootvault.App;

/// <summary>
/// The colors of the three buttons of the window. The title bar could follow Windows by itself
/// (<c>PreferredTheme</c>), but then it paints them on a thread of its own at every change between
/// light and dark, at the same time as the window does, and the app crashes sooner or later
/// (https://github.com/microsoft/WindowsAppSDK/issues/7084). So that stays off, and they are
/// painted here, in the window's thread.
/// </summary>
internal sealed class CaptionButtons
{
    private readonly AppWindowTitleBar bar;
    private readonly FrameworkElement content;
    private readonly ThemeSettings theme;

    public CaptionButtons(AppWindow window, FrameworkElement content, ThemeSettings theme)
    {
        (bar, this.content, this.theme) = (window.TitleBar, content, theme);
        content.ActualThemeChanged += (_, _) => Paint();
        // For high contrast, which can come without a change between light and dark.
        theme.Changed += (_, _) => content.DispatcherQueue.Enqueue(Paint);
        Paint();
    }

    private void Paint()
    {
        // The colors of WinUI for text and for buttons without a frame, on a window without Mica:
        // most of these properties take no transparency. Null is the system's own color, which is
        // the right one in high contrast. The red of the close button always comes from Windows.
        var own = !theme.HighContrast;
        var dark = content.ActualTheme == ElementTheme.Dark;
        Color? Pick(byte inLight, byte inDark) => own ? Color.FromArgb(255, dark ? inDark : inLight, dark ? inDark : inLight, dark ? inDark : inLight) : null;
        bar.ButtonBackgroundColor = bar.ButtonInactiveBackgroundColor = own ? Colors.Transparent : null;
        bar.ButtonForegroundColor = bar.ButtonHoverForegroundColor = Pick(0x1a, 0xff);
        bar.ButtonPressedForegroundColor = Pick(0x5e, 0xc8);
        bar.ButtonInactiveForegroundColor = Pick(0x9b, 0x71);
        bar.ButtonHoverBackgroundColor = Pick(0xea, 0x2d);
        bar.ButtonPressedBackgroundColor = Pick(0xed, 0x29);
    }
}
