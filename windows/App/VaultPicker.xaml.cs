using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Rootvault.Core;

namespace Rootvault.App;

public sealed partial class VaultRow(VaultInfo vault)
{
    public string Id => vault.LocalId;
    public string Name => vault.Name;
    public string Detail => vault.Error ?? vault.Status switch
    {
        VaultStatus.Joining => "Waiting for approval by another device",
        VaultStatus.Revoked => "This device was removed from the vault",
        _ => Bridge.FriendlyLocation(vault.Store),
    };

    /// <summary>What screen readers say for the row.</summary>
    public override string ToString() => $"{Name}, {Detail}";
}

internal sealed partial class VaultPicker : UserControl
{
    private readonly VaultWorker worker;
    private readonly Action<VaultView> opened;
    private readonly Action lockApp;
    private bool busy;

    internal VaultPicker(VaultWorker worker, VaultInfo[] vaults, Action<VaultView> opened, Action lockApp)
    {
        this.worker = worker;
        this.opened = opened;
        this.lockApp = lockApp;
        InitializeComponent();
        var rows = vaults.Select(v => new VaultRow(v)).ToList();
        List.ItemsSource = rows;
        if (rows.Count == 0) Show(InfoBarSeverity.Informational, "There is no vault on this computer yet.");
        Loaded += async (_, _) =>
        {
            List.Focus(FocusState.Programmatic);
            if (vaults is [{ Status: VaultStatus.Active, Error: null }]) await Open(rows[0]);
        };
    }

    private void OnLock(object sender, RoutedEventArgs e) => lockApp();

    private async void OnOpen(object sender, ItemClickEventArgs e) => await Open((VaultRow)e.ClickedItem);

    private async Task Open(VaultRow row)
    {
        if (busy) return;
        busy = true;
        Message.IsOpen = false;
        try
        {
            switch (await worker.Run(engine => engine.OpenVault(row.Id)))
            {
                case Opened.Vault vault:
                    opened(vault.View);
                    break;
                default:
                    Show(InfoBarSeverity.Informational, "This computer is not a member of the vault yet. Finish joining with rootvault-tui.");
                    break;
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (RvException e)
        {
            Show(InfoBarSeverity.Error, Errors.Text(e));
        }
        finally
        {
            busy = false;
        }
    }

    private void Show(InfoBarSeverity severity, string text)
    {
        Message.Severity = severity;
        Message.Message = text;
        Message.IsOpen = true;
    }
}
