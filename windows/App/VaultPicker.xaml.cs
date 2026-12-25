using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Rootvault.Core;

namespace Rootvault.App;

public sealed partial class VaultRow(VaultInfo vault, bool open)
{
    public string Id => vault.LocalId;
    public string Name => vault.Name.Length > 0 ? vault.Name : "A vault this computer wants to join";
    public string Detail => (open ? "Open now · " : "") + (vault.Error ?? vault.Status switch
    {
        VaultStatus.Joining => "Waiting for approval by another device",
        VaultStatus.Revoked => "This computer was removed from the vault",
        _ => Bridge.FriendlyLocation(vault.Store),
    });

    public string RemoveLabel => $"Remove {Name} from this computer";

    /// <summary>What screen readers say for the row.</summary>
    public override string ToString() => $"{Name}, {Detail}";
}

/// <summary>The vaults of this computer: open, add and remove them.</summary>
internal sealed partial class VaultPicker : UserControl, IPage
{
    private readonly VaultWorker worker;
    private readonly Dialogs dialogs;
    private readonly string? open;
    private readonly Action<Opened> opened;
    private readonly Action<string> removed;
    private readonly Action add;
    private bool busy;
    private bool gone;

    /// <param name="open">The vault that is open now; opening it again only shows it.</param>
    /// <param name="only">Open the vault right away when there is just one.</param>
    /// <param name="removed">Gets the local id of a vault that is not on this computer any more.</param>
    internal VaultPicker(VaultWorker worker, Dialogs dialogs, string? open, bool only, string? notice, Action<Opened> opened, Action<string> removed, Action add)
    {
        (this.worker, this.dialogs, this.open, this.opened, this.removed, this.add) = (worker, dialogs, open, opened, removed, add);
        InitializeComponent();
        if (notice != null) Show(InfoBarSeverity.Success, notice);
        Loaded += async (_, _) =>
        {
            // Read anew each time: joining, linking and removing change the list.
            var vaults = await Fill();
            if (gone) return;
            // An empty list takes no focus, and a filled one only once its rows are there.
            List.UpdateLayout();
            (vaults.Length > 0 ? (Control)List : AddButton).Focus(FocusState.Programmatic);
            if (vaults is [{ Status: VaultStatus.Active, Error: null } vault] && only) await Open(vault.LocalId);
        };
    }

    void IPage.Forget()
    {
        gone = true;
        List.ItemsSource = null;
        Message.Message = "";
    }

    private async Task<VaultInfo[]> Fill()
    {
        try
        {
            var vaults = await worker.Run(engine => engine.Vaults());
            if (gone) return [];
            List.ItemsSource = vaults.Select(v => new VaultRow(v, v.LocalId == open)).ToList();
            if (vaults.Length == 0 && !Message.IsOpen) Show(InfoBarSeverity.Informational, "There is no vault on this computer yet. Add one to start.");
            return vaults;
        }
        catch (OperationCanceledException)
        {
        }
        catch (RvException e)
        {
            Show(InfoBarSeverity.Error, Errors.Text(e));
        }
        return [];
    }

    private void OnAdd(object sender, RoutedEventArgs e) => add();

    private async void OnOpen(object sender, ItemClickEventArgs e) => await Open(((VaultRow)e.ClickedItem).Id);

    private async Task Open(string id)
    {
        if (busy) return;
        busy = true;
        Message.IsOpen = false;
        try
        {
            var result = await worker.Run(engine => engine.OpenVault(id));
            if (!gone) opened(result);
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

    private async void OnRemove(object sender, RoutedEventArgs e)
    {
        if (busy || ((FrameworkElement)sender).Tag is not VaultRow row) return;
        busy = true;
        try
        {
            if (await Removal.Ask(dialogs, row.Name) != true || gone) return;
            await worker.Run(engine =>
            {
                engine.RemoveVault(row.Id);
                return true;
            });
            if (gone) return;
            removed(row.Id);
        }
        catch (OperationCanceledException)
        {
        }
        catch (RvException x)
        {
            Show(InfoBarSeverity.Error, Errors.Text(x));
        }
        finally
        {
            busy = false;
        }
    }

    private void Show(InfoBarSeverity severity, string text)
    {
        if (gone) return;
        Message.IsOpen = false;
        Message.Severity = severity;
        Message.Message = text;
        Message.IsOpen = true;
    }
}

internal static class Removal
{
    public static Task<bool?> Ask(Dialogs dialogs, string name) => dialogs.Ask(
        $"Remove “{name}” from this computer?",
        "The vault and its other devices are not changed. To use it here again, pair this computer again. If no other device has this vault, nobody can open it any more, not even with the master password.",
        "Remove", danger: true);
}
