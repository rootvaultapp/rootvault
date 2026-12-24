using Microsoft.UI.Input;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Windows.System;
using Windows.UI.Core;

namespace Rootvault.App;

/// <summary>Questions over the window. One at a time, and a lock takes it away.</summary>
internal sealed class Dialogs(Func<XamlRoot?> root, Action locked)
{
    private ContentDialog? open;
    private TaskCompletionSource? closing; // Answered, but still fading out.
    private int closed; // How often a lock took questions away.

    /// <summary>A question waits for its answer.</summary>
    public bool IsOpen => open != null && closing == null;

    /// <summary>
    /// True for <paramref name="yes"/>, false for <paramref name="no"/>, null when the user did
    /// not decide: Cancel, Esc, a lock, or another question is open already.
    /// </summary>
    public async Task<bool?> Ask(string title, string text, string yes, string? no = null, bool danger = false)
    {
        if (closing != null)
        {
            // Windows shows only one at a time.
            var before = closed;
            await closing.Task;
            if (before != closed) return null;
        }
        if (open != null || root() is not { } where) return null;
        var dialog = new ContentDialog
        {
            XamlRoot = where,
            Style = (Style)Application.Current.Resources["DefaultContentDialogStyle"],
            Title = title,
            Content = new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap },
            PrimaryButtonText = yes,
            SecondaryButtonText = no ?? "",
            CloseButtonText = "Cancel",
            // Enter must not delete anything.
            DefaultButton = danger ? ContentDialogButton.Close : ContentDialogButton.Primary,
        };
        AutomationProperties.SetAutomationId(dialog, "Question");
        // Keyboard accelerators, also those of the window, do not work while a dialog is open.
        dialog.AddHandler(UIElement.KeyDownEvent, new KeyEventHandler((_, e) =>
        {
            if (e.Key != VirtualKey.L || !InputKeyboardSource.GetKeyStateForCurrentThread(VirtualKey.Control).HasFlag(CoreVirtualKeyStates.Down)) return;
            e.Handled = true;
            locked();
        }), handledEventsToo: true);
        // From the answer on, not only from Closing: that comes later when the dialog is still opening.
        void Answered() => closing ??= new TaskCompletionSource();
        dialog.PrimaryButtonClick += (_, _) => Answered();
        dialog.SecondaryButtonClick += (_, _) => Answered();
        dialog.CloseButtonClick += (_, _) => Answered();
        dialog.Closing += (_, _) => Answered();
        open = dialog;
        try
        {
            var answer = await dialog.ShowAsync();
            return answer switch
            {
                ContentDialogResult.Primary => true,
                ContentDialogResult.Secondary => false,
                _ => null,
            };
        }
        finally
        {
            dialog.Title = null;
            dialog.Content = null;
            open = null;
            var done = closing;
            closing = null;
            done?.SetResult();
        }
    }

    public void Close()
    {
        closed++;
        open?.Hide();
    }
}
