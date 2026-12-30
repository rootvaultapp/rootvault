using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Rootvault.Core;
using Windows.System;

namespace Rootvault.App;

internal sealed partial class UnlockView : UserControl, IPage
{
    private readonly VaultWorker worker;
    private readonly Action<Start> unlocked;
    private bool busy, waiting;

    /// <param name="hello">Ask Windows Hello; true when the user pressed the button for it.</param>
    internal UnlockView(VaultWorker worker, Action<Start> unlocked, Action<bool> hello, string? notice)
    {
        this.worker = worker;
        this.unlocked = unlocked;
        InitializeComponent();
        HelloButton.Click += (_, _) => hello(true);
        if (notice != null) Show(InfoBarSeverity.Warning, notice);
        Password.Header = "Unlock secret";
        Loaded += async (_, _) =>
        {
            Password.Focus(FocusState.Programmatic);
            hello(false);
            try
            {
                if (await worker.Run(e => e.UnlockIsMaster())) Password.Header = "Master password";
            }
            catch (OperationCanceledException)
            {
            }
        };
    }

    public void Forget() => Password.Password = "";

    /// <summary>The app was locked while an unlock ran.</summary>
    /// <summary>Unlocking right now.</summary>
    internal bool IsBusy => busy || waiting;

    internal void Reset()
    {
        Password.Password = "";
        SetBusy(false);
    }

    /// <summary>Windows Hello may ask now: nobody is unlocking or typing.</summary>
    internal bool MayAsk(bool pressed) => !busy && (pressed || !HasPassword());

    internal void ShowHello(bool ready, string? problem)
    {
        HelloButton.Visibility = Ui.Shown(ready);
        if (problem == null || (Message.IsOpen && Message.Message.Contains(problem, StringComparison.Ordinal))) return;
        // The reason for a lock stays readable.
        Show(InfoBarSeverity.Warning, Message.IsOpen ? $"{Message.Message}\n{problem}" : problem);
    }

    /// <summary>
    /// The user answers Windows, or the answer unlocks. The box works all the same: Windows keeps
    /// the window from being used while it asks, and if it ever does not, nobody is stuck.
    /// </summary>
    internal void WaitForHello(bool on)
    {
        waiting = on;
        if (on) Message.IsOpen = false;
        ShowState();
        if (!on) Password.Focus(FocusState.Programmatic);
    }

    private void OnPasswordChanged(object sender, RoutedEventArgs e) => UnlockButton.IsEnabled = !busy && HasPassword();

    /// <summary>The box makes a new string each time it is asked.</summary>
    private bool HasPassword()
    {
        var password = Password.Password;
        var any = password.Length > 0;
        SecretText.Wipe(password);
        return any;
    }

    private void OnPasswordKey(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key != VirtualKey.Enter) return;
        e.Handled = true;
        OnUnlock(sender, e);
    }

    private async void OnUnlock(object sender, RoutedEventArgs e)
    {
        if (busy || !HasPassword()) return;
        Message.IsOpen = false;
        Bridge.RenewHardening();
        SetBusy(true);
        try
        {
            var job = Unlock(Password.Password);
            // The box must not keep the password while the key derivation runs.
            Password.Password = "";
            unlocked(await job);
        }
        catch (OperationCanceledException)
        {
            // Locked in the meantime; Reset() ran already.
        }
        catch (RvException x)
        {
            SetBusy(false);
            Show(InfoBarSeverity.Error, x is RvException.WrongPassword ? $"Wrong {((string)Password.Header).ToLowerInvariant()}." : Errors.Text(x));
            Password.Focus(FocusState.Programmatic);
        }
    }

    private async Task<Start> Unlock(string password)
    {
        try
        {
            return await worker.Run(engine =>
            {
                engine.Unlock(password);
                return Start.Now(engine);
            });
        }
        finally
        {
            SecretText.Wipe(password);
        }
    }

    private void SetBusy(bool on)
    {
        busy = on;
        ShowState();
    }

    private void ShowState()
    {
        // The button stays enabled for the keyboard focus only when there is something to do.
        Password.IsEnabled = !busy;
        UnlockButton.IsEnabled = !busy && HasPassword();
        HelloButton.IsEnabled = !busy && !waiting;
        Progress.Visibility = Ui.Shown(busy || waiting);
    }

    void IPage.Tell(string text, InfoBarSeverity severity, bool stays) => Show(severity, text);

    private void Show(InfoBarSeverity severity, string text)
    {
        Message.Severity = severity;
        Message.Message = text;
        Message.IsOpen = true;
    }
}
