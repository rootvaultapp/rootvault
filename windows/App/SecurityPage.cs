using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Rootvault.Core;

namespace Rootvault.App;

/// <summary>Security alerts and how to settle them, and what unlocks this computer and the vault.</summary>
internal sealed partial class SecurityPage : Sheet
{
    private readonly VaultSync sync;
    private readonly StackPanel alerts = Ui.Column(8);
    /// <summary>One card for each way to unlock or protect this computer.</summary>
    private readonly StackPanel unlocking = Ui.Column(4);
    private readonly Button changeMaster;
    private readonly HelloUnlock hello;
    private readonly Action<bool> helloAsked;
    private readonly Action decided;
    private bool bound;
    private string shown = "";
    private int load;

    /// <param name="helloAsked">Whether to keep quiet about Windows Hello from now on.</param>
    /// <param name="decided">The user chose here what the offer above the page is about.</param>
    internal SecurityPage(VaultWorker worker, VaultSync sync, Dialogs dialogs, HelloUnlock hello, Action<bool> helloAsked, Action decided) : base(worker, dialogs, "Security")
    {
        (this.sync, this.hello, this.helloAsked, this.decided) = (sync, hello, helloAsked, decided);
        changeMaster = Ui.Button("ChangeMaster", "Change…", ChangeMaster, spoken: "Change the master password");
        Body.Children.Add(Ui.Section("Security alerts"));
        Body.Children.Add(alerts);
        Body.Children.Add(Ui.Section("Unlocking this computer"));
        Body.Children.Add(unlocking);
        Body.Children.Add(Ui.Section("Master password"));
        Body.Children.Add(Ui.Card($"The master password of “{sync.View.Name}”", "Approves and removes devices. A new one applies to every device of this vault.", changeMaster));
        sync.Changed += OnSync;
        Loaded += async (_, _) => await Load();
    }

    public override void Forget()
    {
        sync.Changed -= OnSync;
        base.Forget();
    }

    private async void OnSync(bool ended) => await Load();

    private async Task Load()
    {
        var current = ++load;
        var view = sync.View;
        if (await Try(engine => Tuple.Create(engine.UnlockInfo(), engine.UnlocksWithThisVault(), engine.UnlockIsMaster(), view.Alerts.Any(a => a.Kind == AlertKind.Fork) ? engine.Fork() : null, engine.IsTpmBound())) is not { } known) return;
        var (info, here, master, fork, tpmBound) = known;
        var access = await Task.Run(Bridge.TpmAccess);
        await hello.Refresh();
        var set = await hello.IsSetUp();
        if (Gone || current != load) return;
        bound = tpmBound;
        var now = $"{view.ReadOnly} {info} {here} {master} {string.Join(' ', view.Alerts.Select(a => a.Id))} {fork?.Height} {string.Join(' ', (fork?.Branches ?? []).Select(b => b.Blocks))} {bound} {access} {hello.Ready} {set}";
        if (now == shown) return;
        shown = now;
        changeMaster.IsEnabled = !view.ReadOnly;
        ShowAlerts(view, fork);
        ShowUnlocking(info, here, master, view);
        ShowProtection(access, set);
    }

    // ---- alerts

    private void ShowAlerts(VaultView view, ForkView? fork)
    {
        alerts.Children.Clear();
        if (view.Alerts.Length == 0) alerts.Children.Add(Ui.Note("No security alerts. Rootvault checks the vault's storage on every sync."));
        else if (view.ReadOnly && view.Status != VaultStatus.Revoked) alerts.Children.Add(Ui.Text("The vault is read-only until the alerts marked below are settled. Everything on this computer stays readable."));
        foreach (var alert in view.Alerts)
        {
            var text = Ui.Column(4,
                Ui.Text(TitleOf(alert.Kind) + (alert.BlocksWrites ? " (blocks changes)" : ""), "BodyStrongTextBlockStyle"),
                Ui.Text(alert.Message),
                Ui.Note(Times.Text(alert.Time)));
            // A fork is settled, not dismissed, and a removed device stays removed.
            var dismiss = alert.Kind is AlertKind.Fork or AlertKind.Revoked ? null : Ui.Button("DismissAlert", "Dismiss…", () => Dismiss(alert), spoken: $"Dismiss: {TitleOf(alert.Kind)}");
            alerts.Children.Add(Ui.Card(text, dismiss));
            if (alert.Kind == AlertKind.Fork && fork != null) alerts.Children.Add(ForkCard(fork));
        }
    }

    private static string TitleOf(AlertKind kind) => kind switch
    {
        AlertKind.Rollback => "Data disappeared from the vault's storage",
        AlertKind.Fork => "Two versions of the device list",
        AlertKind.Tamper => "A file failed verification",
        _ => "This computer was removed",
    };

    private async void Dismiss(AlertView alert)
    {
        var text = alert.Kind == AlertKind.Rollback
            ? "Dismiss it only if you know why files are missing, for example because a backup of the storage was restored. This computer then uploads again what it still has."
            : "The alert is removed from the list.";
        if (await Dialogs.Ask("Dismiss this alert?", text, "Dismiss", danger: true) != true || Gone) return;
        if (await Try(engine => engine.DismissAlert(alert.Id)) is not { } view) return;
        Tell("The alert is dismissed.");
        sync.Update(view);
        sync.Start();
    }

    private Grid ForkCard(ForkView fork)
    {
        var choices = new RadioButtons { Name = "ForkChoice" };
        var values = new List<ForkResolution>();
        void Add(ForkResolution value, string title, string text, bool possible = true)
        {
            values.Add(value);
            choices.Items.Add(new RadioButton { Content = Ui.Column(2, Ui.Text(title), Ui.Note(text)), IsEnabled = possible, Margin = new Thickness(0, 4, 0, 4) }.Named(title));
        }
        for (var i = 0; i < fork.Branches.Length; i++)
        {
            var b = fork.Branches[i];
            Add(new ForkResolution.Keep((uint)i), $"Keep the version made by {b.Author}",
                $"{Times.Text(b.Time)} · {b.Blocks} change{(b.Blocks == 1 ? "" : "s")} · devices: {string.Join(", ", b.Members)}{(b.Member ? "" : ". This computer is not in it, so it cannot keep it")}", b.Member);
        }
        Add(new ForkResolution.Merge(), "Merge both versions", "Devices added in either version stay; a device removed in either version is removed.");
        Add(new ForkResolution.Compromised(), "I did not make one of these changes", "Go back to the devices from before the fork and set a new master password. Use this if someone else may know the master password.");
        var resolve = Ui.Button("ResolveFork", "Settle the fork…", () => { if (choices.SelectedIndex >= 0) Resolve(values[choices.SelectedIndex]); }, accent: true);
        resolve.IsEnabled = false;
        choices.SelectionChanged += (_, _) => resolve.IsEnabled = choices.SelectedIndex >= 0;
        return Ui.Card(Ui.Column(8,
            Ui.Text($"At block {fork.Height}, two devices changed the devices or the master password at the same time, each without seeing the other. Choose which version goes on. The vault stays read-only until then."),
            choices, resolve));
    }

    private async void Resolve(ForkResolution choice)
    {
        var compromised = choice is ForkResolution.Compromised;
        string[] labels = compromised ? ["Master password", "New master password", "Repeat the new master password"] : ["Master password"];
        VaultView? view = null;
        var done = await Dialogs.AskSecrets(
            "Settle the fork",
            choice is ForkResolution.Keep ? "Enter the master password of the version you keep. This writes a new block that every device follows." : "This writes a new block that every device follows.",
            labels, "Settle",
            values => Attempt(engine => view = engine.ResolveFork(choice, values[0], compromised ? values[1] : "", compromised ? values[2] : "")),
            rated: compromised ? 1 : -1);
        if (!done || Gone || view == null) return;
        Tell("The fork is settled.");
        sync.Update(view);
        sync.Start();
    }

    // ---- secrets

    private void ShowUnlocking(UnlockInfo info, bool here, bool master, VaultView view)
    {
        unlocking.Children.Clear();
        var now = info.Linked ? $"Rootvault unlocks with the master password of “{info.MasterVault}”."
            : master ? "Rootvault unlocks with the master password of the next vault you add."
            : "Rootvault unlocks with a separate secret, not with a master password.";
        if (info.Outdated)
        {
            unlocking.Children.Add(Ui.Card("The master password was changed on another device", "This computer still unlocks with the old one.", Ui.Button("UseNewMaster", "Use the new one…", LinkMaster)));
        }
        unlocking.Children.Add(Ui.Card("Unlock secret", now, Ui.Button("ChangeUnlock", info.Linked || master ? "Use a separate secret…" : "Change…", ChangeUnlock, spoken: "Change the unlock secret")));
        if (!here && view.Status == VaultStatus.Active)
        {
            unlocking.Children.Add(Ui.Card($"Unlock with the master password of “{view.Name}”", "One secret less to remember. Someone who learns it at this computer can also approve devices.", Ui.Button("LinkMaster", "Use it…", LinkMaster, spoken: "Unlock with the master password of this vault")));
        }
    }

    private void ChangeUnlock() => Change(
        SecurityChange.NewUnlock, "Change the unlock secret", "It unlocks Rootvault on this computer only. The master password stays the same.",
        ["What unlocks Rootvault now", "New unlock secret", "Repeat the new unlock secret"], "The unlock secret is changed.", bound ? "" : Passwords.HomeCopy);

    private void LinkMaster() => Change(
        SecurityChange.LinkMaster, "Unlock with the master password", $"Rootvault on this computer then unlocks with the master password of “{sync.View.Name}”.",
        [$"Master password of “{sync.View.Name}”"], "", "");

    private void ChangeMaster() => Change(
        SecurityChange.ChangeMaster, "Change the master password", $"Every device of “{sync.View.Name}” needs the new one from now on. It cannot be recovered.",
        ["Current master password", "New master password", "Repeat the new master password"], "", Passwords.VaultCopy);

    private async void Change(SecurityChange what, string title, string text, string[] labels, string success, string target)
    {
        var renewed = labels.Length > 1;
        var had = hello.Ready;
        var message = "";
        var done = await Dialogs.AskSecrets(title, text, labels, "Change",
            values => Attempt(engine => message = engine.ChangeSecurity(what, values[0], renewed ? values[1] : "", renewed ? values[2] : "")),
            rated: renewed ? 1 : -1, target: target);
        if (!done || Gone) return;
        await Changed(had, success.Length > 0 ? success : message);
        sync.Start();
    }

    /// <summary>A new key of the keystore turns Windows Hello off.</summary>
    private async Task Changed(bool had, string text)
    {
        shown = "";
        await Load();
        Tell(had && !hello.Ready ? $"{text} Windows Hello is off now, because it knew only the old key; turn it on again if you want." : text);
    }

    // ---- TPM and Windows Hello

    private void ShowProtection(TpmAccess access, bool helloSet)
    {
        var tpm = bound ? Ui.Card("Bound to this computer's TPM", $"A copy of Rootvault's data is useless on another computer, and the TPM blocks trying one unlock secret after another. {Protection.WayBack}", Ui.Button("ReleaseTpm", "Release…", () => SetTpm(false), spoken: "Release Rootvault from the TPM"))
            : access switch
            {
                TpmAccess.Ready => Ui.Card("Not bound to this computer's TPM", $"{Protection.Tpm} {Protection.WayBack}", Ui.Button("BindTpm", "Bind…", () => SetTpm(true), spoken: "Bind Rootvault to the TPM")),
                TpmAccess.Failed x => Ui.Card("The TPM of this computer does not work", $"{x.Msg}. The unlock secret alone protects Rootvault's data here."),
                _ => Ui.Card("No TPM", "This computer has no TPM 2.0. The unlock secret alone protects Rootvault's data here."),
            };
        unlocking.Children.Add(tpm);
        var toggle = new ToggleSwitch { Name = "UseHello", IsOn = hello.Ready, IsEnabled = helloSet || hello.Ready, MinWidth = 0, OnContent = "", OffContent = "" }.Named("Unlock with Windows Hello");
        toggle.Toggled += (_, _) => SetHello(toggle);
        unlocking.Children.Add(Ui.Card("Unlock with Windows Hello", helloSet ? Protection.Hello
            : "Windows Hello is not set up. Add a PIN in Windows' settings, under Accounts → Sign-in options, and come back here.", toggle));
    }

    private async void SetTpm(bool bind)
    {
        var had = hello.Ready;
        var done = await Dialogs.AskSecrets(
            bind ? "Bind Rootvault to the TPM" : "Release Rootvault from the TPM",
            bind ? Protection.WayBack : "Then the unlock secret alone protects Rootvault's data on this computer. Do this before the computer gets another TPM or mainboard.",
            ["What unlocks Rootvault now"], bind ? "Bind" : "Release",
            values => Attempt(engine => engine.SetTpm(bind, values[0])));
        if (done) decided();
        if (done && !Gone) await Changed(had, bind ? "Rootvault is bound to this computer's TPM." : "Rootvault is not bound to the TPM any more.");
    }

    private async void SetHello(ToggleSwitch toggle)
    {
        var on = toggle.IsOn;
        if (on == hello.Ready) return; // Put back below.
        toggle.IsEnabled = false;
        Quiet();
        string? problem = null;
        if (on) problem = await hello.On();
        else await hello.Off();
        // Off by hand: do not offer it. On: offer it again when it stops working one day.
        if (problem == null)
        {
            helloAsked(!on);
            decided();
        }
        if (Gone) return;
        toggle.IsOn = hello.Ready;
        toggle.IsEnabled = true;
        if (problem == null) Tell(on ? "Windows Hello unlocks Rootvault now." : "Windows Hello does not unlock Rootvault any more.");
        else if (problem.Length > 0) Fail(problem);
    }
}
