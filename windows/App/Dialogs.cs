using Microsoft.UI.Input;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Rootvault.Core;
using Windows.System;
using Windows.UI.Core;

namespace Rootvault.App;

/// <summary>Questions over the window. One at a time, and a lock takes it away.</summary>
internal sealed class Dialogs(Func<XamlRoot?> root, Action locked)
{
    private ContentDialog? open;
    private TaskCompletionSource? closing; // Answered, but still fading out.
    private int closed; // How often a lock took questions away.
    private CancellationTokenSource? showing; // What `ShowWhile` runs.
    private TaskCompletionSource? free; // For those who wait until no question is open.

    /// <summary>A question waits for its answer.</summary>
    public bool IsOpen => open != null && closing == null;

    /// <summary>
    /// True for <paramref name="yes"/>, false for <paramref name="no"/>, null when the user did
    /// not decide: Cancel, Esc, a lock, or another question is open already.
    /// </summary>
    public async Task<bool?> Ask(string title, string text, string yes, string? no = null, bool danger = false, UIElement? more = null, string close = "Cancel")
    {
        var dialog = Make(title, text, yes);
        dialog.CloseButtonText = close;
        if (more != null) ((StackPanel)((ScrollViewer)dialog.Content).Content).Children.Add(more);
        dialog.SecondaryButtonText = no ?? "";
        // Enter must not delete anything.
        dialog.DefaultButton = danger ? ContentDialogButton.Close : ContentDialogButton.Primary;
        dialog.PrimaryButtonClick += (_, _) => Answered();
        dialog.SecondaryButtonClick += (_, _) => Answered();
        return await Open(dialog) switch
        {
            ContentDialogResult.Primary => true,
            ContentDialogResult.Secondary => false,
            _ => null,
        };
    }

    /// <summary>
    /// Ask for passwords and stay open until <paramref name="run"/> worked with them or the user
    /// gives up. It returns the message for the user when it did not work, and must not keep the
    /// passwords: they are overwritten when it is done. While it runs, only a lock closes the
    /// dialog. The password at <paramref name="rated"/> is a new one and comes twice; for a weak one the
    /// user has to confirm once.
    /// </summary>
    public async Task<bool> AskSecrets(string title, string text, string[] labels, string yes, Func<string[], Task<string?>> run, int rated = -1, string target = Passwords.VaultCopy, UIElement? more = null)
    {
        var dialog = Make(title, text, yes);
        var body = (StackPanel)((ScrollViewer)dialog.Content).Content;
        if (more != null) body.Children.Add(more);
        var boxes = labels.Select((label, i) => new PasswordBox { Header = label, Name = $"Secret{i + 1}" }).ToArray();
        var note = Ui.Note("");
        for (var i = 0; i < boxes.Length; i++)
        {
            body.Children.Add(boxes[i]);
            if (i == rated) body.Children.Add(note);
        }
        var problem = Ui.Live(Ui.Text("", "Problem"));
        problem.Name = "DialogProblem";
        var progress = new ProgressBar { IsIndeterminate = true, Visibility = Visibility.Collapsed };
        AutomationProperties.SetName(progress, "Working");
        body.Children.Add(problem);
        body.Children.Add(progress);
        dialog.DefaultButton = ContentDialogButton.Primary;

        var (running, done, accepted) = (false, false, false);
        var before = closed;
        if (rated >= 0)
        {
            boxes[rated].PasswordChanged += (_, _) =>
            {
                accepted = false;
                dialog.PrimaryButtonText = yes;
                note.Text = Passwords.Describe(boxes[rated], limited: target.Length == 0);
            };
        }
        void Say(string what)
        {
            problem.Text = what;
            if (what.Length > 0) Ui.Announce(problem);
        }
        dialog.Closing += (_, args) => args.Cancel = running && before == closed;
        dialog.PrimaryButtonClick += async (_, args) =>
        {
            args.Cancel = true;
            if (running) return;
            var values = boxes.Select(b => b.Password).ToArray();
            try
            {
                Say("");
                if (Array.FindIndex(values, v => v.Length == 0) is >= 0 and var empty)
                {
                    Say("Fill in every box.");
                    boxes[empty].Focus(FocusState.Programmatic);
                    return;
                }
                if (Array.FindIndex(values, v => !SecretText.IsText(v)) is >= 0 and var broken)
                {
                    Say(Passwords.NotText);
                    boxes[broken].Focus(FocusState.Programmatic);
                    return;
                }
                // The repetition comes right after it. A difference is worth saying first.
                if (rated >= 0 && values[rated] != values[rated + 1])
                {
                    Say("The two new entries differ.");
                    return;
                }
                if (rated >= 0 && !accepted && Passwords.Weakness(values[rated], target) is { } weak)
                {
                    accepted = true;
                    Say(weak);
                    dialog.PrimaryButtonText = "Use it anyway";
                    return;
                }
                running = true;
                dialog.IsPrimaryButtonEnabled = false;
                foreach (var box in boxes) box.IsEnabled = false;
                progress.Visibility = Visibility.Visible;
                var error = await run(values);
                if (before != closed) return;
                running = false;
                if (error == null)
                {
                    done = true;
                    dialog.Hide();
                    return;
                }
                Say(error);
                dialog.IsPrimaryButtonEnabled = true;
                foreach (var box in boxes) box.IsEnabled = true;
                progress.Visibility = Visibility.Collapsed;
                boxes[0].Focus(FocusState.Programmatic);
            }
            finally
            {
                foreach (var value in values) SecretText.Wipe(value);
            }
        };
        await Open(dialog);
        foreach (var box in boxes) box.Password = "";
        return done;
    }

    /// <summary>
    /// Ask something that did not come from the user: it waits until no other question is open.
    /// True only when the user agreed; a lock means no.
    /// </summary>
    public async Task<bool> AskInTurn(string title, string text, string yes, string no, UIElement more)
    {
        var before = closed;
        while (open != null)
        {
            free ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            await free.Task;
        }
        return before == closed && await Ask(title, text, yes, danger: true, more: more, close: no) == true;
    }

    /// <summary>
    /// A form that stays open until <paramref name="run"/> took what it says or the user gives up.
    /// It returns the message for the user when something is wrong.
    /// </summary>
    public async Task<bool> AskForm(string title, UIElement form, string yes, Func<Task<string?>> run)
    {
        var dialog = Make(title, "", yes);
        var problem = Ui.Live(Ui.Text("", "Problem"));
        problem.Name = "DialogProblem";
        var body = (StackPanel)((ScrollViewer)dialog.Content).Content;
        body.Children.Add(form);
        body.Children.Add(problem);
        dialog.DefaultButton = ContentDialogButton.Primary;
        var (running, done) = (false, false);
        var before = closed;
        dialog.PrimaryButtonClick += async (_, args) =>
        {
            args.Cancel = true;
            if (running) return;
            running = true;
            problem.Text = "";
            var error = await run();
            running = false;
            if (before != closed) return;
            if (error == null)
            {
                done = true;
                dialog.Hide();
                return;
            }
            problem.Text = error;
            Ui.Announce(problem);
        };
        await Open(dialog);
        return done;
    }

    /// <summary>
    /// Show something for as long as <paramref name="run"/> goes on. Its token is cancelled as
    /// soon as the user gives up, the app locks or <see cref="StopShowing"/> is called.
    /// </summary>
    public async Task ShowWhile(string title, string text, UIElement content, Func<CancellationToken, Task> run)
    {
        if (open != null && closing == null) return;
        var dialog = Make(title, text, "");
        ((StackPanel)((ScrollViewer)dialog.Content).Content).Children.Add(content);
        dialog.DefaultButton = ContentDialogButton.None;
        var stop = new CancellationTokenSource(); // Not disposed: `run` may end later than the dialog.
        dialog.Opened += async (_, _) =>
        {
            await run(stop.Token);
            dialog.Hide();
        };
        dialog.Closing += (_, _) => stop.Cancel();
        showing = stop;
        try
        {
            await Open(dialog);
        }
        finally
        {
            showing = null;
            stop.Cancel();
        }
    }

    /// <summary>The window is not on screen any more.</summary>
    public void StopShowing()
    {
        if (showing == null) return;
        showing.Cancel();
        open?.Hide();
    }

    private static ContentDialog Make(string title, string text, string yes)
    {
        var body = new StackPanel { Spacing = 12, MinWidth = 320 };
        if (text.Length > 0) body.Children.Add(Ui.Text(text));
        var scroll = new ScrollViewer { Content = body };
        // A text that does not fit has to be reachable with the keyboard, also without a box in it.
        scroll.Loaded += (_, _) => scroll.IsTabStop = scroll.ScrollableHeight > 0;
        var dialog = new ContentDialog
        {
            Style = (Style)Application.Current.Resources["DefaultContentDialogStyle"],
            Title = title,
            Content = scroll,
            PrimaryButtonText = yes,
            CloseButtonText = "Cancel",
        };
        AutomationProperties.SetAutomationId(dialog, "Question");
        return dialog;
    }

    // From the answer on, not only from Closing: that comes later when the dialog is still opening.
    private void Answered() => closing ??= new TaskCompletionSource();

    private async Task<ContentDialogResult> Open(ContentDialog dialog)
    {
        if (closing != null)
        {
            // Windows shows only one at a time.
            var before = closed;
            await closing.Task;
            if (before != closed) return ContentDialogResult.None;
        }
        if (open != null || root() is not { } where) return ContentDialogResult.None;
        dialog.XamlRoot = where;
        // Keyboard accelerators, also those of the window, do not work while a dialog is open.
        dialog.AddHandler(UIElement.KeyDownEvent, new KeyEventHandler((_, e) =>
        {
            if (e.Key != VirtualKey.L || !InputKeyboardSource.GetKeyStateForCurrentThread(VirtualKey.Control).HasFlag(CoreVirtualKeyStates.Down)) return;
            e.Handled = true;
            locked();
        }), handledEventsToo: true);
        dialog.Closing += (_, args) => { if (!args.Cancel) Answered(); };
        open = dialog;
        try
        {
            return await dialog.ShowAsync();
        }
        finally
        {
            dialog.Title = null;
            dialog.Content = null;
            open = null;
            var done = closing;
            closing = null;
            done?.SetResult();
            var waiting = free;
            free = null;
            waiting?.SetResult();
        }
    }

    public void Close()
    {
        closed++;
        showing?.Cancel();
        open?.Hide();
    }
}

/// <summary>What the app says about a new master password or unlock secret.</summary>
internal static class Passwords
{
    public const string NotText = "This password holds half of a character. Type it again.";

    /// <summary>A line about the password in the box while it is typed; empty when the box is.</summary>
    /// <param name="limited">The TPM lets nobody guess without limit.</param>
    public static string Describe(PasswordBox box, bool limited = false)
    {
        var password = box.Password;
        try
        {
            if (password.Length == 0) return "";
            var check = Bridge.MasterPasswordCheck(password);
            var label = string.Concat(check.Label[..1].ToUpperInvariant(), check.Label.AsSpan(1));
            if (limited) return check.Weak ? "Enough with the TPM, which limits guessing" : label;
            return $"{label} · {(check.Weak ? $"a large GPU cluster guesses it {Time(check)}" : $"{check.Bits:0} bits")}{(check.Warning is { } warning ? $" · {warning}" : "")}";
        }
        finally
        {
            SecretText.Wipe(password);
        }
    }

    /// <summary>The warning the user has to accept once, null when the password is strong enough.</summary>
    /// <param name="target">Empty when the TPM limits guessing.</param>
    public static string? Weakness(string password, string target)
    {
        if (target.Length == 0) return null;
        var check = Bridge.MasterPasswordCheck(password);
        return !check.Weak ? null
            : $"Anyone who gets {target} can try one password after another on it, without limit. A large GPU cluster would guess this one {Time(check)}.{(check.Warning is { } warning ? $" {warning}" : "")} Four or more random words are far harder to guess and still easy to remember.";
    }

    /// <summary>Asks about a weak password; false when the user wants another one.</summary>
    public static async Task<bool> Accept(Dialogs dialogs, string what, string password, string target) =>
        Weakness(password, target) is not { } weak || await dialogs.Ask($"Use this weak {what}?", weak, "Use it anyway", danger: true) == true;

    /// <summary>What somebody needs to guess a password: for the master password and for the unlock secret.</summary>
    public const string VaultCopy = "a copy of your vault (for example from your storage)", HomeCopy = "a copy of this computer's data";

    private static string Time(MasterCheck check) => check.Crack == "instant" ? "at once" : $"in about {check.Crack}";
}
