using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Rootvault.Core;
using Windows.System;

namespace Rootvault.App;

internal sealed partial class UnlockView : UserControl, IPage
{
    private readonly VaultWorker worker;
    private readonly Action unlocked;
    private bool busy;

    internal UnlockView(VaultWorker worker, Action unlocked, string? notice)
    {
        this.worker = worker;
        this.unlocked = unlocked;
        InitializeComponent();
        if (notice != null) Show(InfoBarSeverity.Warning, notice);
        Password.Header = "Unlock secret";
        Loaded += async (_, _) =>
        {
            Password.Focus(FocusState.Programmatic);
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
    internal void Reset()
    {
        Password.Password = "";
        SetBusy(false);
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
            var job = Start(Password.Password);
            // The box must not keep the password while the key derivation runs.
            Password.Password = "";
            await job;
            unlocked();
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

    private async Task Start(string password)
    {
        try
        {
            await worker.Run(engine =>
            {
                engine.Unlock(password);
                return true;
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
        // The button stays enabled for the keyboard focus only when there is something to do.
        Password.IsEnabled = !on;
        UnlockButton.IsEnabled = !on && HasPassword();
        Progress.Visibility = on ? Visibility.Visible : Visibility.Collapsed;
    }

    private void Show(InfoBarSeverity severity, string text)
    {
        Message.Severity = severity;
        Message.Message = text;
        Message.IsOpen = true;
    }
}
