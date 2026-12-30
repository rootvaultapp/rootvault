using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Rootvault.Core;

namespace Rootvault.App;

/// <summary>
/// Create a vault or join one. On the first start it also chooses what unlocks Rootvault on this
/// computer. Nothing is written before everything is checked, and a try that fails takes back
/// what it made.
/// </summary>
internal sealed partial class AddVaultView : Sheet
{
    private enum Way { Create, Join, JoinWithFile, Paper, Travel }

    private readonly bool first;
    private readonly Action<Opened> opened;
    private readonly Action created, restore;
    private readonly RadioButtons way = new() { Name = "Way" };
    private readonly StoreForm store;
    private readonly StackPanel place, names, master, secrets;
    private readonly TextBox name = new() { Name = "VaultName", Header = "Name of the vault", Text = "Personal" };
    private readonly TextBox device = new() { Name = "DeviceName", Header = "Name of this computer in the vault", Text = Environment.MachineName };
    private readonly PasswordBox master1 = new() { Name = "Master" };
    private readonly PasswordBox master2 = new() { Name = "MasterRepeat", Header = "Repeat the master password" };
    private readonly TextBlock masterNote = Ui.Note(""), masterRating = Ui.Note(""), secretRating = Ui.Note("");
    private readonly RadioButtons unlock = new() { Name = "UnlockWith", Header = "Unlock Rootvault on this computer with" };
    private readonly PasswordBox secret1 = new() { Name = "UnlockSecret", Header = "Unlock secret" };
    private readonly PasswordBox secret2 = new() { Name = "UnlockSecretRepeat", Header = "Repeat the unlock secret" };
    private readonly CheckBox tpm = new() { Name = "UseTpm", Content = "Bind Rootvault to this computer's TPM (recommended)", IsChecked = true };
    private readonly StackPanel protection;
    private readonly Button go, cancel;
    private readonly StackPanel form;
    private int attempt; // Another number means the user stopped waiting for a check.
    private bool checking, writing;

    /// <param name="first">There is no keystore on this computer yet.</param>
    /// <param name="notice">Shown above the form.</param>
    /// <param name="created">Called after <paramref name="opened"/> when the vault is a new one.</param>
    /// <param name="restore">Goes on with a paper backup, once this computer has a keystore.</param>
    /// <param name="back">Called for Cancel; there is no way back on the first start.</param>
    internal AddVaultView(VaultWorker worker, Dialogs dialogs, Files files, bool first, string? notice, Action<Opened> opened, Action created, Action restore, Action back)
        : base(worker, dialogs, first ? "Set up Rootvault" : "Add a vault")
    {
        (this.first, this.opened, this.created, this.restore) = (first, opened, created, restore);
        way.Items.Add("Create a new vault");
        way.Items.Add("Join a vault that another device has, through its storage");
        way.Items.Add("Join a vault with files, for example on a USB stick");
        way.Items.Add("Restore from a paper backup");
        // Always, so that it tells nothing about this computer.
        if (!first) way.Items.Add("Return from Travel Mode");
        store = new StoreForm(worker, dialogs, files, "");
        place = Ui.Column(4, Ui.Section("Where the vault is stored"), store);
        names = Ui.Column(12, Ui.Section("Names"), name, device);
        unlock.Items.Add("The master password");
        unlock.Items.Add("A separate unlock secret");
        secrets = Ui.Column(12, secret1, secretRating, secret2);
        master = Ui.Column(12, Ui.Section("Master password"), masterNote, master1, masterRating, master2);
        protection = Ui.Column(4, tpm, Ui.Note($"{Protection.Tpm} {Protection.WayBack}"));
        protection.Visibility = Visibility.Collapsed;
        go = Ui.Button("Go", "", Submit, accent: true);
        cancel = Ui.Button("CancelButton", "Cancel", () =>
        {
            if (checking) Stop();
            else back();
        });
        form = Ui.Column(12,
            Ui.Note(first ? "Rootvault keeps your passwords encrypted in storage you choose. Only your devices can open them." : "A computer can hold several vaults, for example one of your own and one for the family."),
            way, place, names, master);
        if (first)
        {
            form.Children.Add(Ui.Section("Unlocking this computer"));
            form.Children.Add(Ui.Note("With the master password there is one secret to remember. A separate one keeps the master password off this computer's daily use: someone who learns it here can read the vault, but cannot approve new devices."));
            form.Children.Add(unlock);
            form.Children.Add(secrets);
            form.Children.Add(protection);
        }
        Body.Children.Add(form);
        var buttons = Ui.Row(go, cancel);
        buttons.Margin = new Thickness(0, 20, 0, 0);
        Body.Children.Add(buttons);

        master1.PasswordChanged += (_, _) => masterRating.Text = Current == Way.Create ? Passwords.Describe(master1) : "";
        secret1.PasswordChanged += (_, _) => RateSecret();
        tpm.Click += (_, _) => RateSecret();
        way.SelectionChanged += (_, _) =>
        {
            QuietError();
            ShowParts();
        };
        store.KindChanged += QuietError;
        unlock.SelectionChanged += (_, _) => ShowParts();
        way.SelectedIndex = unlock.SelectedIndex = 0;
        ShowParts();
        if (notice != null) Tell(notice, InfoBarSeverity.Warning);
        Loaded += async (_, _) =>
        {
            way.Focus(FocusState.Programmatic);
            // Without a usable TPM there is nothing to choose; the page “Security” says why.
            if (first) protection.Visibility = Ui.Shown(await Task.Run(Bridge.TpmAccess) is TpmAccess.Ready);
        };
    }

    private Way Current => (Way)Math.Max(0, way.SelectedIndex);
    private bool UsesMaster => unlock.SelectedIndex != 1;
    private bool HasTpm => protection.Visibility == Visibility.Visible;
    private bool UsesTpm => HasTpm && tpm.IsChecked == true;

    private void RateSecret() => secretRating.Text = Passwords.Describe(secret1, limited: UsesTpm);

    public override bool IsDirty => writing || (store.IsDirty || new[] { master1, master2, secret1, secret2 }.Any(StoreForm.IsFilled));

    public override async Task<bool> MayLeave()
    {
        if (writing) return false;
        // On the first start the form stays while another page is on screen.
        return first || !IsDirty || await Dialogs.Ask("Discard what you entered?", "No vault was added yet.", "Discard", danger: true) == true;
    }

    public override void Forget()
    {
        Stop();
        store.Forget();
        foreach (var box in new[] { master1, master2, secret1, secret2 }) box.Password = "";
        name.Text = device.Text = "";
        base.Forget();
    }

    private void ShowParts()
    {
        var create = Current == Way.Create;
        name.Visibility = master2.Visibility = masterRating.Visibility = Ui.Shown(create);
        place.Visibility = Ui.Shown(Current is Way.Create or Way.Join or Way.Travel);
        store.FolderNote = Current switch
        {
            Way.Join => "The same folder as on the other device, for example the one a sync tool keeps up to date here.",
            Way.Travel => "The folder of the vault, or a copy of it.",
            _ => "An empty folder for a new vault. A sync tool, such as Syncthing, can keep it in step with your other devices.",
        };
        names.Visibility = Ui.Shown(Current is not (Way.Paper or Way.Travel));
        // To join, the master password is only needed when this computer unlocks with it.
        master.Visibility = Ui.Shown(create || Current == Way.Travel || (first && UsesMaster));
        master1.Header = create ? "Master password" : "Master password of the vault";
        masterNote.Text = create
            ? "Protects your vault, and approves new devices. Choose a long one you can remember: it cannot be recovered."
            : Current == Way.Travel ? "The master password of the vault this computer left for Travel Mode. It opens the hidden sign-in."
            : Current == Way.Paper ? "The current master password of the vault. This computer unlocks with it. If it is lost, enter a new one: the entries then go into a new vault with it."
            : "The master password of the vault you join. This computer unlocks with it.";
        secrets.Visibility = Ui.Shown(first && !UsesMaster);
        go.Content = Current switch
        {
            Way.Create => "Create the vault",
            Way.Join => "Ask to join",
            Way.Travel => "Return",
            _ => "Continue",
        };
        ShowButtons();
    }

    private void ShowButtons()
    {
        go.IsEnabled = form.IsHitTestVisible = !checking && !writing;
        cancel.IsEnabled = !writing;
        cancel.Visibility = Ui.Shown(!first || checking);
        cancel.Content = checking ? "Stop" : "Cancel";
        Busy(checking || writing);
    }

    private void Stop()
    {
        attempt++;
        checking = false;
        ShowButtons();
    }

    private void Refuse(string text, Control box)
    {
        Fail(text);
        box.Focus(FocusState.Programmatic);
    }

    private async void Submit()
    {
        if (checking || writing) return;
        Quiet();
        var current = ++attempt;
        var (chosen, vaultName, deviceName) = (Current, name.Text, device.Text);
        var usesMaster = first && UsesMaster;
        var (asked, usesTpm) = (HasTpm, UsesTpm);
        var (one, two) = (master1.Password, master2.Password);
        var (own, repeated) = (secret1.Password, secret2.Password);
        StorePlace? where = null;
        try
        {
            if (chosen == Way.Create && vaultName.Trim().Length == 0) Refuse("Enter a name for the vault.", name);
            else if (chosen is not (Way.Paper or Way.Travel) && deviceName.Trim().Length == 0) Refuse("Enter a name for this computer.", device);
            else if (master.Visibility == Visibility.Visible && one.Length == 0) Refuse("Enter the master password.", master1);
            else if (!SecretText.IsText(one)) Refuse(Passwords.NotText, master1);
            else if (chosen == Way.Create && one != two) Refuse("The two master passwords differ.", master2);
            else if (first && !usesMaster && own.Length == 0) Refuse("Enter the unlock secret.", secret1);
            else if (first && !usesMaster && !SecretText.IsText(own)) Refuse(Passwords.NotText, secret1);
            else if (first && !usesMaster && own != repeated) Refuse("The two unlock secrets differ.", secret2);
            else if (chosen == Way.Create && !await Passwords.Accept(Dialogs, "master password", one, Passwords.VaultCopy)) master1.Focus(FocusState.Programmatic);
            else if (first && !usesMaster && !usesTpm && !await Passwords.Accept(Dialogs, "unlock secret", own, Passwords.HomeCopy)) secret1.Focus(FocusState.Programmatic);
            else
            {
                if (Gone || current != attempt) return;
                checking = true;
                ShowButtons();
                if (chosen is Way.Create or Way.Join or Way.Travel)
                {
                    if ((where = await store.Place()) is not { } target || current != attempt) return;
                    // Before anything is written, and stopped by just not waiting for it.
                    await Worker.Aside(engine =>
                    {
                        engine.CheckPlace(target, chosen != Way.Create);
                        return true;
                    });
                    if (current != attempt) return;
                }
                checking = false;
                writing = true;
                ShowButtons();
                Bridge.RenewHardening();
                if (chosen == Way.Paper)
                {
                    // The core needs the keystore before it reads a sheet; giving up removes it again.
                    if (first) await Worker.Run(engine =>
                    {
                        engine.SetupProtected(usesMaster, usesMaster ? one : own, usesTpm, asked);
                        return true;
                    });
                    writing = false;
                    if (!Gone) restore();
                    return;
                }
                var result = await Worker.Run(engine => Write(engine, chosen, where, vaultName, deviceName, one, usesMaster, usesMaster ? one : own, usesTpm, asked));
                writing = false;
                if (Gone) return;
                opened(result);
                if (chosen == Way.Create && result is Opened.Vault) created();
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (RvException e)
        {
            if (current == attempt) Fail(Errors.Text(e));
        }
        finally
        {
            foreach (var value in new[] { one, two, own, repeated }) SecretText.Wipe(value);
            StoreForm.Wipe(where);
            if (current == attempt)
            {
                checking = writing = false;
                ShowButtons();
            }
        }
    }

    /// <summary>One step for the worker, so that a lock comes before or after all of it.</summary>
    private Opened Write(Engine engine, Way chosen, StorePlace? where, string vaultName, string deviceName, string password, bool usesMaster, string unlockSecret, bool usesTpm, bool asked)
    {
        if (first) engine.SetupProtected(usesMaster, unlockSecret, usesTpm, asked);
        try
        {
            switch (chosen)
            {
                case Way.Create:
                    return engine.CreateVaultAt(where!, vaultName, deviceName, password);
                case Way.Travel:
                    return engine.ReturnFromTravelAt(where!, password);
                case Way.Join:
                    return engine.JoinVaultAt(where!, deviceName);
                default:
                    return new Opened.Joining(engine.JoinWithoutStore(deviceName).Code, true);
            }
        }
        catch
        {
            if (first) engine.UndoSetup();
            throw;
        }
    }
}
