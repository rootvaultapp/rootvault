using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Rootvault.Core;
using Windows.System;

namespace Rootvault.App;

internal sealed partial class UnlockView : UserControl
{
    private readonly VaultWorker worker;
    private readonly Action<VaultInfo[]> unlocked;
    private bool busy;

    internal UnlockView(VaultWorker worker, Action<VaultInfo[]> unlocked, string? notice)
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
                var (ready, master) = await worker.Run(e => (e.IsSetUp(), e.UnlockIsMaster()));
                if (master) Password.Header = "Master password";
                if (ready) return;
                Form.Visibility = Visibility.Collapsed;
                Heading.Text = "No vault on this computer yet";
                Show(InfoBarSeverity.Informational, "This preview of the Windows app cannot create or join a vault. Do that with rootvault-tui, then start this app again.");
            }
            catch (OperationCanceledException)
            {
            }
        };
    }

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

    private async Task<VaultInfo[]> Start(string password)
    {
        try
        {
            return await worker.Run(engine =>
            {
                engine.Unlock(password);
                return engine.Vaults();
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
