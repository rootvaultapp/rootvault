using System.Globalization;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Rootvault.Core;

namespace Rootvault.App;

/// <summary>What belongs to the open vault as a whole: its storage, links, files in and out, and leaving it.</summary>
internal sealed partial class VaultSettingsPage : Sheet
{
    private readonly VaultSync sync;
    private readonly Files files;
    private readonly Action<string> removed;
    private readonly Action travelled;
    private string location = "";
    private bool bound; // To the TPM, which limits guessing the unlock secret.
    private readonly StackPanel storage = Ui.Column(4), links = Ui.Column(4);
    private readonly RadioButtons kind = new() { Name = "ExportKind", Header = "Export the items outside the trash as" };
    private readonly TextBox query = new() { Name = "ExportQuery", Header = "Only items matching (empty = all)", PlaceholderText = "Same as the search box, e.g. type:login" };
    private readonly ComboBox tag = new() { Name = "ExportTag", Header = "Only items with the tag", MinWidth = 240 };
    private readonly InfoBar plain = new()
    {
        Name = "PlainWarning", IsClosable = false, Severity = InfoBarSeverity.Warning, Title = "This file is NOT encrypted",
        Message = "The file holds your passwords in plain text. Anyone and any program that gets it can read them, and a sync tool or a backup may keep copies. Delete it when you no longer need it.",
    };
    private readonly ToggleSwitch wifi = new() { Name = "WifiSync", OnContent = "On", OffContent = "Off" };
    private readonly TextBlock wifiState = Ui.Live(Ui.Note(""));
    private readonly Button wifiNow;
    private bool showingWifi; // The switch moves, but not by the user.
    private StoreForm? move;
    private bool busy;

    /// <param name="removed">Gets the local id of the vault when it is not on this computer any more.</param>
    /// <param name="travelled">Called when Travel Mode took the vault off this computer.</param>
    internal VaultSettingsPage(VaultWorker worker, VaultSync sync, Dialogs dialogs, Files files, Action<string> removed, Action travelled) : base(worker, dialogs, "Vault")
    {
        (this.sync, this.files, this.removed, this.travelled) = (sync, files, removed, travelled);
        Body.Children.Add(Ui.Section("Storage"));
        Body.Children.Add(storage);
        Body.Children.Add(Ui.Section("Linked vaults"));
        Body.Children.Add(Ui.Note($"Every device of “{sync.View.Name}” can add itself to these vaults without pairing. A linked vault holds nothing about this one; its device list shows the link as one more device."));
        Body.Children.Add(links);
        Body.Children.Add(Ui.Section("Wi-Fi networks"));
        wifiState.Name = "WifiState";
        wifiNow = Ui.Button("WifiNow", "Save them now", () => RunWifi(engine => engine.RunWifiSync(true)));
        wifi.Toggled += (_, _) =>
        {
            var on = wifi.IsOn;
            if (!showingWifi) RunWifi(engine => engine.SetWifiSync(on));
        };
        Body.Children.Add(Ui.Card(Ui.Column(8,
            Ui.Column(2, Ui.Text("Save this vault's networks in Windows"),
                Ui.Note("This computer can then join them. They are saved for your Windows account only, and follow the vault when a network is changed or deleted there. Networks that Windows has for all accounts stay as they are.")),
            wifi.Named("Save this vault's Wi-Fi networks in Windows"), wifiState, wifiNow,
            Ui.Note("Networks do not go from Windows into the vault: Windows tells the passwords of saved networks only to administrators. Add such a network as a new item, by hand or with its QR code."))));
        Body.Children.Add(Ui.Section("Import"));
        var import = Ui.Button("Import", "Choose a file…", Import, spoken: "Import a file");
        import.IsEnabled = !sync.View.ReadOnly;
        Body.Children.Add(Ui.Card("Add the items of a file", "Files of Rootvault, and exports of Bitwarden (JSON or CSV) and KeePass (XML or CSV). Items this vault has already are skipped.", import));
        Body.Children.Add(Ui.Section("Export"));
        kind.Items.Add("Encrypted Rootvault file, sealed with a passphrase you choose");
        kind.Items.Add("Rootvault JSON, NOT encrypted");
        kind.Items.Add("CSV for spreadsheets and other password managers, NOT encrypted");
        kind.SelectedIndex = 0;
        kind.SelectionChanged += (_, _) => plain.IsOpen = kind.SelectedIndex > 0;
        Body.Children.Add(Ui.Card(Ui.Column(12, kind, plain, query, tag, Ui.Button("Export", "Export…", Export))));
        Body.Children.Add(Ui.Section("This computer"));
        Body.Children.Add(Ui.Card("Remove the vault from this computer", "The vault and its other devices are not changed.", Ui.Button("RemoveVault", "Remove…", Remove, spoken: "Remove the vault from this computer")));
        var travel = Ui.Button("Travel", "Travel Mode…", Travel);
        travel.IsEnabled = sync.View.Status == VaultStatus.Active;
        Body.Children.Add(Ui.Card("Travel Mode", "Before a trip: take this vault off this computer without a trace in Rootvault, and bring it back later with its master password.", travel));
        Loaded += async (_, _) => await Load();
    }

    public override bool IsDirty => busy || move?.IsDirty == true;

    public override async Task<bool> MayLeave() =>
        !busy && (move?.IsDirty != true || await Dialogs.Ask("Discard what you entered?", "The vault stays where it is.", "Discard", danger: true) == true);

    public override void Forget()
    {
        move?.Forget();
        query.Text = "";
        tag.Items.Clear();
        base.Forget();
    }

    private async Task Load()
    {
        if (await Try(engine => Tuple.Create(engine.StoreLogin(), engine.StoreLocation(), engine.Links(), engine.Tags(), engine.IsTpmBound(), engine.WifiSync())) is not { } known) return;
        (location, bound) = (known.Item2, known.Item5);
        if (tag.Items.Count == 0)
        {
            tag.Items.Add("(all items)");
            foreach (var t in known.Item4) tag.Items.Add(t.Name);
            tag.SelectedIndex = 0;
        }
        ShowStorage(known.Item1, known.Item2);
        ShowLinks(known.Item3);
        ShowWifi(known.Item6);
    }

    // ---- storage

    private void ShowStorage(StoreLogin login, string location)
    {
        move?.Forget();
        move = null;
        storage.Children.Clear();
        var active = sync.View.Status == VaultStatus.Active;
        var change = Ui.Button("MoveStore", "Change…", () => ShowMove(login, location), spoken: "Move the vault or log in again");
        change.IsEnabled = active;
        storage.Children.Add(Ui.Card(login.Location, login.User.Length > 0 ? $"Logged in as {login.User}" : "", change));
        if (login.HasSecret && active)
        {
            storage.Children.Add(Ui.Card("Password of the storage", "Only this computer uses it.", Ui.Button("ChangeStoreSecret", "Change…", ChangeSecret, spoken: "Change the password of the storage")));
        }
        if (login.HostKey is { } key && active)
        {
            storage.Children.Add(Ui.Card("Key of the SSH server", key, Ui.Button("CheckHostKey", "Check…", () => CheckHostKey(key), spoken: "Check the key of the SSH server")));
        }
    }

    private void ShowMove(StoreLogin login, string location)
    {
        storage.Children.Clear();
        move = new StoreForm(Worker, Dialogs, files, "Another folder on this computer. An empty one is set up for the vault.");
        move.KindChanged += QuietError;
        move.Suggest(location);
        var go = Ui.Button("MoveNow", "Check and use it", Move, accent: true);
        var cancel = Ui.Button("CancelMove", "Cancel", () => ShowStorage(login, location));
        storage.Children.Add(Ui.Card(Ui.Column(12,
            Ui.Text($"The vault is stored at {login.Location}. Enter another place to move it there: an empty one is set up, and what the current storage holds is copied. Do the same on every device. Or enter the same place to log in again."),
            move, Ui.Row(go, cancel))));
        move.Focus(FocusState.Programmatic);
    }

    private async void Move()
    {
        if (busy || move is not { } form) return;
        StorePlace? place = null;
        Start();
        try
        {
            if ((place = await form.Place()) is not { } where) return;
            var message = await Worker.Run(engine => engine.MoveStore(where));
            if (Gone) return;
            busy = false;
            form.Forget();
            Tell(message, stays: true); // The other devices have to follow.
            await Load();
            sync.Start();
        }
        catch (OperationCanceledException)
        {
        }
        catch (RvException e)
        {
            Fail(Errors.Text(e));
        }
        finally
        {
            StoreForm.Wipe(place);
            End();
        }
    }

    private void Start()
    {
        busy = true;
        Quiet();
        Busy(true);
        Body.IsHitTestVisible = false;
    }

    private void End()
    {
        busy = false;
        Busy(false);
        Body.IsHitTestVisible = true;
    }

    private async void ChangeSecret()
    {
        var done = await Dialogs.AskSecrets(
            "Change the password of the storage",
            "Enter the password or secret key the storage expects now. It is checked before it is kept, and only this computer uses it.",
            ["New password or secret key"], "Check and keep it",
            values => Attempt(engine => engine.ChangeStoreSecret(values[0])));
        if (!done || Gone) return;
        Tell("The login works and is saved.");
        sync.Start();
    }

    private async void CheckHostKey(string pinned)
    {
        Start();
        var now = await Try(engine => engine.CurrentHostKey());
        End();
        if (now == null) return;
        if (now.Fingerprint == pinned)
        {
            Tell("The server shows the key this computer remembers.");
            return;
        }
        var fingerprint = new TextBlock { Text = now.Fingerprint, FontFamily = new("Consolas"), TextWrapping = TextWrapping.Wrap, IsTextSelectionEnabled = true };
        if (await Dialogs.Ask(
            "The server shows another key",
            "Only continue if you know the server got a new key, for example because it was reinstalled, and this fingerprint is its own. If it is not, someone may be intercepting the connection.",
            "Use the new key", danger: true, more: fingerprint) != true || Gone) return;
        if (await Try(engine => engine.RepinHostKey(now.Key)) == null) return;
        Tell("This computer remembers the new key.");
        await Load();
        sync.Start();
    }

    // ---- links

    private void ShowLinks(LinksView view)
    {
        links.Children.Clear();
        var writable = !sync.View.ReadOnly;
        foreach (var link in view.Links)
        {
            var remove = Ui.Button("RemoveLink", "Remove…", () => RemoveLink(link), spoken: $"Remove the link to {link.Name}");
            remove.IsEnabled = writable;
            var actions = Ui.Row(remove);
            if (!link.Here) actions.Children.Insert(0, Ui.Button("OpenLink", "Add this computer…", () => OpenLink(link), spoken: $"Add this computer to {link.Name}"));
            links.Children.Add(Ui.Card(link.Name, $"{link.Store} · {(link.Here ? "on this computer" : "not on this computer")}", actions));
        }
        foreach (var other in view.Linkable)
        {
            var add = Ui.Button("CreateLink", "Link it…", () => CreateLink(other), spoken: $"Link {other.Name}");
            add.IsEnabled = writable;
            links.Children.Add(Ui.Card(other.Name, "A vault on this computer that is not linked. Its master password is needed once.", add));
        }
        if (links.Children.Count == 0) links.Children.Add(Ui.Note("There is no other vault on this computer to link. Create or join it first: Vaults → Add a vault."));
    }

    private async void CreateLink(VaultInfo other)
    {
        var done = await Dialogs.AskSecrets(
            $"Link “{other.Name}”",
            $"This adds a device named “Linked access” to “{other.Name}”. Every device of “{sync.View.Name}” can use it to add itself.",
            [$"Master password of “{other.Name}”"], "Link",
            values => Attempt(engine => engine.CreateLink(other.LocalId, values[0])));
        if (done) await Linked($"“{other.Name}” is linked.");
    }

    private async void OpenLink(LinkView link)
    {
        if (await Dialogs.Ask($"Add this computer to “{link.Name}”?", $"This computer joins “{link.Name}” as “{sync.View.DeviceName}” through the link; no code has to be compared.", "Add") != true || Gone) return;
        Start();
        var name = await Try(engine => engine.OpenLink(link.Id));
        End();
        if (name != null) await Linked($"This computer is a device of “{name}” now. Open it under Vaults.");
    }

    private async void RemoveLink(LinkView link)
    {
        if (await Dialogs.Ask($"Remove the link to “{link.Name}”?", $"The link's device stays in “{link.Name}” until you remove it there, under Devices.", "Remove", danger: true) != true || Gone) return;
        if (await Do(engine => engine.RemoveLink(link.Id))) await Linked("The link is removed.");
    }

    private async Task Linked(string text)
    {
        if (Gone) return;
        Tell(text);
        await Load();
        sync.Start();
    }

    // ---- Wi-Fi networks

    private void ShowWifi(WifiSyncView view)
    {
        showingWifi = true;
        wifi.IsOn = view.On;
        showingWifi = false;
        wifiNow.Visibility = Ui.Shown(view.On);
        if (wifiState.Text == view.Text) return;
        var first = wifiState.Text.Length == 0;
        wifiState.Text = view.Text;
        if (!first) Ui.Announce(wifiState);
    }

    private async void RunWifi(Func<Engine, WifiSyncResult> run)
    {
        Quiet();
        wifi.IsEnabled = wifiNow.IsEnabled = false;
        var result = await Try(run);
        // Also after an error: the switch shows what is, not what was wanted.
        if (!Gone && await Try(engine => engine.WifiSync()) is { } view) ShowWifi(view);
        wifi.IsEnabled = wifiNow.IsEnabled = true;
        if (Gone || result == null) return;
        if (result.Problems.Length > 0) Tell(string.Join('\n', result.Problems), InfoBarSeverity.Warning);
        else if (result.Changes is { } changes) Tell(changes);
    }

    // ---- Travel Mode

    private async void Travel()
    {
        List<string> before = [.. Bridge.TravelChecklist(),
            "Windows may remember the folders and files that were picked in its dialogs, also the vault's folder and exported files. You could clear the recent files in the options of File Explorer."];
        if (await Try(engine => engine.WifiSync()) is not { } networks) return;
        if (networks.Saved.Length > 0) before.Add($"Windows keeps the Wi-Fi networks Rootvault saved from this vault: {string.Join(", ", networks.Saved)}. You could remove them in Windows' settings, under Network & internet → Wi-Fi → Manage known networks.");
        // The files of the vault are not Rootvault's own data.
        if (Path.IsPathFullyQualified(location)) before.Add($"This vault is stored in a folder of this computer, {location}, and stays there. You may want to move the folder somewhere else. To come back, you need the folder or a copy of it.");
        var text = $"Travel Mode takes “{sync.View.Name}” off this computer until you return. Its data, settings and storage location are erased here; a hidden sign-in that only its master password opens stays. Other vaults stay. To come back: Add a vault → Return from Travel Mode.\n\nSome ideas for before the trip, all optional:\n{string.Join('\n', before.Select(line => $"• {line}"))}";
        // A step of its own: with the boxes below it, the dialog would open scrolled down to them, past the list.
        if (await Dialogs.Ask("Travel Mode", text, "Continue") != true || Gone) return;
        var done = await Dialogs.AskSecrets($"Take “{sync.View.Name}” off this computer?", "The unlock secret of this computer changes now. One you have never used for Rootvault protects best, because older copies of Rootvault's data still open with the old one.", ["Master password", "New unlock secret", "Repeat the new unlock secret"], "Take it off this computer",
            values => Attempt(engine => engine.EnterTravel(values[0], values[1], values[2])), rated: 1, target: bound ? "" : Passwords.HomeCopy);
        if (done) travelled();
    }

    // ---- files

    private async void Import()
    {
        if (busy || await files.Open("*") is not { } path) return;
        Quiet();
        var needed = await Try(engine => Tuple.Create(engine.ImportNeedsPassphrase(path)));
        if (needed == null) return;
        string? result = null;
        if (needed.Item1)
        {
            if (!await Dialogs.AskSecrets("Import an encrypted export", "Enter the passphrase this file was made with.", ["Passphrase of the file"], "Import",
                values => Attempt(engine => result = engine.ImportFrom(path, values[0])))) return;
        }
        else
        {
            Start();
            result = await Try(engine => engine.ImportFrom(path, null));
            End();
        }
        if (Gone || result == null) return;
        Tell(needed.Item1 ? result : $"{result} If the file is not encrypted, delete it now if you no longer need it.", stays: !needed.Item1);
        if (await Try(engine => engine.LocalView()) is { } view) sync.Update(view);
        sync.Start();
    }

    private async void Export()
    {
        if (busy) return;
        Quiet();
        var what = kind.SelectedIndex switch
        {
            1 => ExportKind.Json,
            2 => ExportKind.Csv,
            _ => ExportKind.Encrypted,
        };
        var (wanted, tagged) = (query.Text, tag.SelectedIndex > 0 ? (string)tag.SelectedItem : null);
        var date = DateTime.Now.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        if (await Try(engine => engine.ExportName(what, date)) is not { } name) return;
        if (await files.Save(name, what == ExportKind.Encrypted ? "Encrypted Rootvault file" : "Unencrypted file", Path.GetExtension(name)) is not { } path || Gone) return;
        ExportReport? report = null;
        var sealing = what == ExportKind.Encrypted;
        var done = await Dialogs.AskSecrets(
            sealing ? "Export the vault" : "Export your passwords unencrypted?",
            sealing ? "The export holds every password, so it needs the master password. Without the passphrase nobody can open the file, you included."
                : $"{plain.Message} The export needs the master password.",
            sealing ? ["Master password", "Passphrase for the file", "Repeat the passphrase"] : ["Master password"],
            sealing ? "Export" : "Export unencrypted",
            values => Attempt(engine => report = engine.ExportTo(path, values[0], wanted, tagged, what, sealing ? values[1] : null)),
            rated: sealing ? 1 : -1, target: "the file");
        if (!done || Gone || report == null) return;
        var text = $"{report.Items} item{(report.Items == 1 ? "" : "s")} exported to {path}.";
        if (report.DroppedFields > 0) text += $"\n{report.DroppedFields} value(s) do not fit into CSV and were left out. Use Rootvault JSON or the encrypted file to keep everything.";
        if (report.FormulaCells > 0) text += $"\n{report.FormulaCells} value(s) start with = + - or @. A spreadsheet may run them as formulas: import the file with all columns as text.";
        if (!sealing) text += "\nThis file is NOT encrypted. Delete it when you no longer need it.";
        Tell(text, sealing && report.DroppedFields == 0 && report.FormulaCells == 0 ? InfoBarSeverity.Success : InfoBarSeverity.Warning);
    }

    private async void Remove()
    {
        if (busy || await Removal.Ask(Dialogs, sync.View.Name) != true || Gone) return;
        var id = sync.View.LocalId;
        if (await Do(engine => engine.RemoveVault(id)) && !Gone) removed(id);
    }
}
