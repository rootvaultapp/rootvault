using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Controls;
using Rootvault.Core;
using Windows.System;

namespace Rootvault.App;

/// <summary>
/// The settings this app supports. A change counts at once. Times take any value of their
/// type; 0 means never, and the risk is written below while 0 is set.
/// </summary>
internal sealed partial class SettingsPage : UserControl
{
    private readonly Func<GuiSettings, string?> save;
    private GuiSettings settings;

    /// <param name="install">Install the downloaded update.</param>
    /// <param name="showUpdates">Start with that part in sight.</param>
    internal SettingsPage(GuiSettings settings, Func<GuiSettings, string?> save, BrowserConnection browser, Dialogs dialogs, Updater updater, Action install, bool showUpdates)
    {
        this.settings = settings;
        this.save = save;
        InitializeComponent();
        Idle.Value = settings.IdleLockMinutes;
        Screen.IsOn = settings.LockOnScreenLock;
        Seconds.Value = settings.ClipboardSeconds;
        Tray.IsOn = settings.Tray;
        Browsers.Content = new BrowserSettings(browser, dialogs, settings.BrowserExtension, on => Change(this.settings with { BrowserExtension = on }));
        Updates.Content = new UpdateSettings(updater, install, problem => Message.Say(InfoBarSeverity.Error, problem));
        // The part grows when it is filled, so its end is what has to be in sight.
        if (showUpdates) Updates.SizeChanged += (_, _) => Updates.StartBringIntoView(new BringIntoViewOptions { VerticalAlignmentRatio = 1 });
        ShowNotes();
        Idle.ValueChanged += (box, args) => { if (Number(box, args) is { } minutes) Change(this.settings with { IdleLockMinutes = minutes }); };
        Screen.Toggled += (_, _) => Change(this.settings with { LockOnScreenLock = Screen.IsOn });
        Tray.Toggled += (_, _) => Change(this.settings with { Tray = Tray.IsOn });
        Seconds.ValueChanged += (box, args) => { if (Number(box, args) is { } seconds) Change(this.settings with { ClipboardSeconds = seconds }); };
    }

    /// <summary>Only the user decides there which icons are always in sight.</summary>
    private async void OnTaskbar(object sender, RoutedEventArgs e)
    {
        if (!await Launcher.LaunchUriAsync(new Uri("ms-settings:taskbar"))) Message.Say(InfoBarSeverity.Error, "Windows did not open its settings. Look there under Personalization → Taskbar.");
    }

    /// <summary>The new number, or null when the box has to be put right first, which calls this again.</summary>
    internal static uint? Number(NumberBox box, NumberBoxValueChangedEventArgs args)
    {
        var whole = double.IsNaN(args.NewValue) ? args.OldValue : Math.Round(args.NewValue);
        if (whole == args.NewValue) return (uint)whole;
        box.Value = whole;
        return null;
    }

    private void Change(GuiSettings changed)
    {
        if (changed == settings) return;
        settings = changed;
        ShowNotes();
        var error = save(changed);
        Message.Say(InfoBarSeverity.Error, error ?? "");
    }

    private void ShowNotes()
    {
        Describe(Idle, IdleNote, settings.IdleLockMinutes == 0
            ? "Never locks on its own: while Rootvault runs unlocked, anyone at this computer can open the vault"
            : "Typing, clicking or scrolling in Rootvault counts as input · 0 = never");
        Describe(Seconds, ClipboardNote, settings.ClipboardSeconds == 0
            ? "Copied values stay in the clipboard until Rootvault locks or something else is copied; other apps can read them there"
            : "Only if the clipboard still holds the copied value · 0 = never");
    }

    private static void Describe(NumberBox box, TextBlock note, string text)
    {
        if (note.Text == text) return;
        var changed = note.Text.Length > 0;
        note.Text = text;
        AutomationProperties.SetHelpText(box, text);
        if (changed) FrameworkElementAutomationPeer.CreatePeerForElement(note)?.RaiseAutomationEvent(AutomationEvents.LiveRegionChanged);
    }
}
