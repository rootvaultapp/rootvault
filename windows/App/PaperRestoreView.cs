using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Rootvault.Core;
using Windows.System;

namespace Rootvault.App;

/// <summary>
/// Get into a vault with a paper backup (design.md §16): read the sheet, open it, find the vault,
/// then add this computer to it or copy its entries into a new vault. The core says what comes
/// next and holds what was read; a lock drops it.
/// </summary>
internal sealed partial class PaperRestoreView : Sheet
{
    private const long MaxPdf = 256 << 20; // As for a picture in the other apps; one of ours has less than 1 MB a sheet.

    private readonly Files files;
    private readonly Action<Joined> joined;
    private readonly Action given;
    private readonly List<PasswordBox> secrets = [];
    private TextBox? typed;
    private StoreForm? store;
    private bool busy;
    private bool started; // Something of the sheet was read.
    private bool finished;

    /// <param name="given">The user gave up, and nothing of it is left.</param>
    internal PaperRestoreView(VaultWorker worker, Dialogs dialogs, Files files, Action<Joined> joined, Action given) : base(worker, dialogs, "Restore from a paper backup")
    {
        (this.files, this.joined, this.given) = (files, joined, given);
        Loaded += (_, _) => { if (Body.Children.Count == 0) Next(engine => engine.PaperStart()); };
    }

    public override bool IsDirty => busy || (started && !finished);

    public override async Task<bool> MayLeave() =>
        !busy && (!IsDirty || await Dialogs.Ask("Stop restoring?", "You can start again with the same sheet at any time.", "Stop", danger: true) == true);

    public override void Forget()
    {
        Clear();
        // Drops what was read. Does nothing when the app is locked: then it is gone already.
        if (!finished) _ = DropSheet();
        base.Forget();
    }

    private async Task DropSheet()
    {
        try
        {
            await Worker.Run(engine => engine.PaperStart());
        }
        catch (Exception e) when (e is OperationCanceledException or RvException)
        {
        }
    }

    private void Clear()
    {
        foreach (var box in secrets) box.Password = "";
        secrets.Clear();
        if (typed != null) typed.Text = "";
        typed = null;
        store?.Forget();
        store = null;
        Body.Children.Clear();
    }

    /// <summary>One step of the core, then the form it asks for. An error leaves the form as it is.</summary>
    private async void Next(Func<Engine, PaperNext> step, params string?[] wipe) => await Run(async () => Show(await Worker.Run(step)), wipe);

    private async Task Run(Func<Task> job, params string?[] wipe)
    {
        if (busy) return;
        busy = true;
        Busy(true);
        Quiet();
        try
        {
            await job();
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
            foreach (var value in wipe) SecretText.Wipe(value);
            busy = false;
            Busy(false);
        }
    }

    private void Show(PaperNext next)
    {
        if (Gone) return;
        Clear();
        started = next is not PaperNext.Sheets { Status.Length: 0 };
        switch (next)
        {
            case PaperNext.Sheets sheets:
                ShowSheets(sheets.Status);
                break;
            case PaperNext.Unlock unlock:
                ShowUnlock(unlock.Key, unlock.Password);
                break;
            case PaperNext.Store at:
                ShowStore(at.Hint, at.Error);
                break;
            case PaperNext.Found found:
                ShowFound(found);
                break;
        }
    }

    private void Put(Control focus, Button go, params UIElement[] parts)
    {
        foreach (var part in parts) Body.Children.Add(part);
        var buttons = Ui.Row(go, Ui.Button("StopRestoring", "Cancel", async () =>
        {
            if (await MayLeave() && !Gone) GiveUp();
        }));
        buttons.Margin = new Thickness(0, 20, 0, 0);
        Body.Children.Add(buttons);
        Body.UpdateLayout();
        focus.Focus(FocusState.Programmatic);
    }

    private async void GiveUp()
    {
        await Run(async () =>
        {
            await Worker.Run(engine =>
            {
                engine.PaperStart();
                // On the first start this was the only reason for the keystore.
                return engine.Vaults().Length > 0 || engine.UndoSetup();
            });
            finished = true;
        });
        if (finished && !Gone) given();
    }

    private PasswordBox Secret(string id, string header, Action enter)
    {
        var box = new PasswordBox { Name = id, Header = header };
        box.KeyDown += (_, e) =>
        {
            if (e.Key != VirtualKey.Enter) return;
            e.Handled = true;
            enter();
        };
        secrets.Add(box);
        return box;
    }

    private void ShowSheets(string status)
    {
        var open = Ui.Button("OpenPaperPdf", "Open the PDF…", OpenPdf);
        var help = Ui.Live(Ui.Note(""));
        help.Name = "PaperTypingHelp";
        var code = typed = new TextBox
        {
            Name = "PaperCode", AcceptsReturn = true, IsSpellCheckEnabled = false, IsTextPredictionEnabled = false,
            FontFamily = new FontFamily("Cascadia Mono, Consolas"), MinHeight = 170, MaxHeight = 320, TextWrapping = TextWrapping.Wrap,
        };
        AutomationProperties.SetName(code, "Code from the sheet");
        var go = Ui.Button("PaperContinue", "Continue", () =>
        {
            var text = code.Text;
            Next(engine => engine.PaperTyped(text), text);
        }, accent: true);
        go.IsEnabled = false;
        code.TextChanged += (_, _) =>
        {
            var text = code.Text;
            var state = Bridge.PaperTyping(text);
            SecretText.Wipe(text);
            go.IsEnabled = state.Complete;
            if (help.Text == state.Text) return;
            help.Style = (Style)Application.Current.Resources[state.Ok ? "Note" : "Problem"];
            help.Text = state.Text;
            // Not each time a line grows, only what is wrong with it.
            if (!state.Ok || state.Complete) Ui.Announce(help);
        };
        Put(open, go,
            Ui.Section(status.Length == 0 ? "Read the sheet" : status),
            Ui.Text("If you still have the PDF of the paper backup, open it here."),
            open,
            Ui.Section("Or type the code"),
            Ui.Note(status.Length == 0 ? "The lines under the QR code. Capitals and spaces do not matter, and mistakes show at once." : "Lines 7 to 9 of the next sheet are enough."),
            code, help);
    }

    private async void OpenPdf()
    {
        if (busy || await files.Open(".pdf", "*") is not { } path || Gone) return;
        var (bytes, problem) = await SmallFile.Read(path, "This is not a paper backup.", MaxPdf);
        if (Gone) return;
        if (bytes == null) Fail(problem!);
        else Next(engine => engine.PaperReadPdf(bytes));
    }

    private void ShowUnlock(bool key, bool password)
    {
        PasswordBox handwritten = null!, master = null!;
        void Open()
        {
            var (one, two) = (handwritten.Password, master.Password);
            if (key && one.Length == 0) Refuse("Enter the key from the paper.", handwritten);
            else if (password && two.Length == 0) Refuse("Enter the master password.", master);
            else if (!SecretText.IsText(one) || !SecretText.IsText(two)) Refuse(Passwords.NotText, key ? handwritten : master);
            else Next(engine => engine.PaperUnlock(one, two), one, two);
        }
        handwritten = Secret("PaperKeyBox", "Handwritten key", Open);
        master = Secret("PaperMaster", "Master password from that day", Open);
        (handwritten.Visibility, master.Visibility) = (Ui.Shown(key), Ui.Shown(password));
        Put(key ? handwritten : master, Ui.Button("PaperUnlock", "Open", Open, accent: true),
            Ui.Section("Open the paper backup"),
            Ui.Text((key, password) switch
            {
                (true, true) => "It asks for its handwritten key and for the master password from the day it was printed.",
                (true, false) => "It asks for its handwritten key.",
                _ => "It asks for the master password from the day it was printed.",
            }),
            Ui.Column(12, handwritten, master));
    }

    private void Refuse(string text, Control box)
    {
        Fail(text);
        box.Focus(FocusState.Programmatic);
    }

    private void ShowStore(string hint, string? error)
    {
        var form = store = new StoreForm(Worker, Dialogs, files, "The folder of the vault, or a copy of it.");
        form.Suggest(hint, folder: true);
        var go = Ui.Button("PaperReach", "Continue", async () => await Run(async () =>
        {
            var place = await form.Place();
            if (place == null || Gone) return;
            try
            {
                Show(await Worker.Run(engine => engine.PaperReachAt(place)));
            }
            finally
            {
                StoreForm.Wipe(place);
            }
        }), accent: true);
        List<UIElement> parts = [Ui.Section("Where is the vault?"), Ui.Text("The storage the vault's other devices use, or a copy of the vault's folder.")];
        if (hint.Length > 0) parts.Add(Ui.Note($"On the day of printing it was stored at {hint}"));
        parts.Add(form);
        Put(form, go, [.. parts]);
        if (error != null) Fail($"The vault could not be reached with what is on the sheet: {error}");
    }

    private void ShowFound(PaperNext.Found found)
    {
        var what = new RadioButtons { Name = "PaperWhat" };
        what.Items.Add("Add this computer to the vault");
        what.Items.Add("Copy the entries into a new vault");
        var device = new TextBox { Name = "DeviceName", Header = "Name of this computer in the vault", Text = Environment.MachineName };
        Button go = null!;
        Action finish = null!; // Below, because it reads the boxes.
        void Finish() => finish();

        var current = Secret("PaperCurrent", "Current master password", Finish);
        var join = Ui.Column(12, Ui.Note("The vault's master password as it is now. The sheet stays valid."), current);

        var name = new TextBox { Name = "VaultName", Header = "Name of the vault", Text = found.Name };
        var master = Secret("Master", "New master password", Finish);
        var rating = Ui.Note("");
        var repeat = Secret("MasterRepeat", "Repeat the new master password", Finish);
        master.PasswordChanged += (_, _) => rating.Text = Passwords.Describe(master);
        var place = store = new StoreForm(Worker, Dialogs, files, "An empty folder for the new vault.");
        var copy = Ui.Column(12,
            Ui.Note("For when the current master password is lost. The entries go into a new vault with a new master password; the old vault stays as it is."),
            Ui.Column(4, Ui.Section("Where the new vault is stored"), place), name, master, rating, repeat);

        finish = async () =>
        {
            if (busy) return;
            var copying = what.SelectedIndex == 1;
            var (called, vault) = (device.Text, name.Text);
            var (one, two, now) = (master.Password, repeat.Password, current.Password);
            var secret = copying ? one : now;
            try
            {
                if (called.Trim().Length == 0) Refuse("Enter a name for this computer.", device);
                else if (copying && vault.Trim().Length == 0) Refuse("Enter a name for the vault.", name);
                else if (secret.Length == 0) Refuse("Enter the master password.", copying ? master : current);
                else if (!SecretText.IsText(secret)) Refuse(Passwords.NotText, copying ? master : current);
                else if (copying && one != two) Refuse("The two master passwords differ.", repeat);
                else if (copying && !await Passwords.Accept(Dialogs, "master password", one, Passwords.VaultCopy)) master.Focus(FocusState.Programmatic);
                else if (!Gone)
                {
                    await Run(async () =>
                    {
                        var at = copying ? await place.Place() : null;
                        if (Gone || (copying && at == null)) return;
                        try
                        {
                            Bridge.RenewHardening();
                            var result = await Worker.Run(engine => copying ? engine.PaperCopyAt(at!, vault, called, one) : engine.PaperJoin(called, now));
                            finished = true;
                            if (!Gone) joined(result);
                        }
                        finally
                        {
                            StoreForm.Wipe(at);
                        }
                    });
                }
            }
            finally
            {
                foreach (var value in new[] { one, two, now }) SecretText.Wipe(value);
            }
        };

        go = Ui.Button("PaperFinish", "", Finish, accent: true);
        what.SelectionChanged += (_, _) =>
        {
            QuietError();
            var copying = what.SelectedIndex == 1;
            (join.Visibility, copy.Visibility) = (Ui.Shown(!copying), Ui.Shown(copying));
            go.Content = copying ? "Copy into a new vault" : "Add this computer";
        };
        // With a security alert no device can be added; the entries can still be copied.
        what.SelectedIndex = found.Problem != null ? 1 : 0;
        var entries = found.Items == 1 ? "1 entry" : $"{found.Items} entries";
        Put(what, go,
            Ui.Section("Vault found"),
            Ui.Card(found.Name, $"{entries} · {found.LastChange}"),
            found.Problem != null ? Ui.Text(found.Problem, "Problem") : Ui.Text("If you know of newer changes, the storage holds an old copy. Do not continue then."),
            Ui.Column(12, what, device, join, copy));
    }
}
