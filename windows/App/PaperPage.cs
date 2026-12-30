using System.Globalization;
using System.Runtime.InteropServices;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Rootvault.Core;

namespace Rootvault.App;

/// <summary>
/// Make a paper backup of the open vault (design.md §16): first the form, then print it and write
/// down its key. The sheet and the key exist only while this page is there.
/// </summary>
internal sealed partial class PaperPage : Sheet
{
    private static readonly string[] Letter = ["US", "CA", "MX", "PH", "CL", "CO", "VE", "PR", "GT", "CR", "PA", "SV", "NI", "DO"];
    private static readonly PaperKey[] Keys = [PaperKey.Sheet, PaperKey.Separate, PaperKey.None];

    private readonly VaultSync sync;
    private readonly Files files;
    private readonly Action<string?> remember;
    private readonly Action<string?> done;
    private readonly TextBox name = new() { Name = "PaperName", Header = "Name in the list of devices" };
    private readonly ToggleSwitch protect = Switch("PaperProtect", true), split = Switch("PaperSplit", false);
    private readonly RadioButtons key = new() { Name = "PaperKey", Header = "Key you write down by hand; the printer never gets it" };
    private readonly NumberBox of = Number("PaperOf", "Sheets to print", 3), need = Number("PaperNeed", "Sheets needed to restore", 2);
    private readonly ComboBox size = new() { Name = "PaperSize", Header = "Paper" };
    private readonly TextBlock risk = Ui.Live(Ui.Text("", "BodyStrongTextBlockStyle"));
    private readonly Button create;

    private PaperMade? made;
    private bool given; // Printed or saved.
    private bool copied; // The key on the paper is the right one.
    private bool busy;

    /// <param name="remember">Gets what to say after unlocking when the app locks before the user is done; null when they are.</param>
    /// <param name="done">Goes back to the devices, with something to say there.</param>
    internal PaperPage(VaultWorker worker, VaultSync sync, Dialogs dialogs, Files files, Action<string?> remember, Action<string?> done) : base(worker, dialogs, "Paper backup")
    {
        (this.sync, this.files, this.remember, this.done) = (sync, files, remember, done);
        risk.Name = "PaperRisk";
        AutomationProperties.SetName(protect, "Protect with the current master password");
        AutomationProperties.SetName(split, "Split over several sheets");
        foreach (var where in new[] { "On the sheet", "On a page of its own", "None" }) key.Items.Add(where);
        key.SelectedIndex = 0;
        size.Items.Add("A4");
        size.Items.Add("Letter");
        size.SelectedIndex = Letter.Contains(RegionInfo.CurrentRegion.TwoLetterISORegionName) ? 1 : 0;
        create = Ui.Button("CreatePaper", "Create…", Create, accent: true, spoken: "Create the paper backup");
        create.IsEnabled = false;
        var numbers = Ui.Row(of, need);
        numbers.Visibility = Visibility.Collapsed;
        var note = new InfoBar { Name = "PaperStoreNote", IsClosable = false, Severity = InfoBarSeverity.Warning };
        var buttons = Ui.Row(create, Ui.Button("CancelPaper", "Cancel", () => done(null)));
        buttons.Margin = new Thickness(0, 12, 0, 0);
        var intro = Ui.Text("A printed sheet with a QR code that can add a new device when all others are lost. It holds no entries, only the way to them.");
        intro.Margin = new Thickness(0, 8, 0, 0);
        Body.Children.Add(Ui.Column(12,
            intro,
            Ui.Card("Protect with the current master password", "Restoring asks for the master password as it is today, also after you change it.", protect),
            Ui.Card(key),
            Ui.Card(Ui.Column(12, Ui.Column(2, Ui.Text("Split over several sheets"), Ui.Note("Only several sheets together restore the vault.")), numbers), split),
            name, size, risk, note, buttons));

        protect.Toggled += (_, _) => ShowRisk();
        key.SelectionChanged += (_, _) => ShowRisk();
        split.Toggled += (_, _) =>
        {
            numbers.Visibility = Ui.Shown(split.IsOn);
            ShowRisk();
        };
        of.ValueChanged += (_, _) => ShowRisk();
        need.ValueChanged += (_, _) => ShowRisk();
        name.TextChanged += (_, _) => ShowRisk();
        Loaded += async (_, _) =>
        {
            if (made != null) return;
            protect.Focus(FocusState.Programmatic);
            if (await Try(engine => engine.PaperDefaults()) is not { } defaults) return;
            name.Text = defaults.Name;
            note.Message = defaults.Note ?? "";
            note.IsOpen = defaults.Note != null;
            ShowRisk();
        };
    }

    private static ToggleSwitch Switch(string name, bool on) => new() { Name = name, IsOn = on, OnContent = "", OffContent = "", MinWidth = 0 };

    private static NumberBox Number(string name, string header, int value) => new()
    {
        Name = name, Header = header, Minimum = 2, Maximum = 255, Value = value, SmallChange = 1,
        SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Inline, ValidationMode = NumberBoxValidationMode.InvalidInputOverwritten,
    };

    private bool IsLetter => size.SelectedIndex == 1;

    private PaperForm Form() => new(name.Text, Keys[Math.Max(0, key.SelectedIndex)], protect.IsOn, split.IsOn ? new PaperSplit(Count(need), Count(of)) : null);

    private static byte Count(NumberBox box) => box.Value is >= 0 and <= 255 ? (byte)box.Value : (byte)0;

    private void ShowRisk()
    {
        var now = Bridge.PaperRisk(Form());
        create.IsEnabled = now.Ok && name.Text.Trim().Length > 0;
        if (risk.Text == now.Text) return;
        risk.Text = now.Text;
        Ui.Announce(risk);
    }

    private async void Create()
    {
        if (busy) return;
        busy = true;
        PaperMade? result = null;
        var form = Form();
        var ok = await Dialogs.AskSecrets("Create the paper backup", "It becomes a device of the vault, in the list under Devices.", ["Master password"], "Create",
            values => Attempt(engine => result = engine.CreatePaper(form, values[0])));
        busy = false;
        if (!ok || Gone || result == null) return;
        made = result;
        remember(made.Reminder);
        ShowMade(made);
        if (await Try(engine => engine.LocalView()) is not { } view) return;
        sync.Update(view);
        sync.Start();
    }

    private void ShowMade(PaperMade paper)
    {
        Body.Children.Clear();
        var print = Ui.Button("PrintPaper", "Print…", Print, accent: true);
        var step = 1;
        TextBlock? shown = null;
        var covered = Ui.Note("Hidden while you check what you wrote.");
        covered.Visibility = Visibility.Collapsed;
        var body = Ui.Column(12,
            Ui.Section(paper.Pages == 1 ? "1. Print the sheet, at actual size" : $"1. Print the {paper.Pages} pages, each on its own paper, at actual size"),
            Ui.Row(print, Ui.Button("SavePaper", "Save as PDF…", Save)));
        if (paper.Key is { } secret)
        {
            shown = new TextBlock { Name = "PaperKeyText", Text = secret, FontFamily = new FontFamily("Cascadia Mono, Consolas"), FontSize = 24, TextWrapping = TextWrapping.Wrap, HorizontalAlignment = HorizontalAlignment.Center };
            body.Children.Add(Ui.Section($"{++step}. Write down this key. It is shown only now"));
            body.Children.Add(Ui.Card(Ui.Column(0, shown, covered)));
        }
        foreach (var what in paper.Steps) body.Children.Add(Ui.Text($"• {Dates.InText(what)}"));
        if (shown != null)
        {
            var typed = new PasswordBox { Name = "PaperKeyAgain", Header = "Type the key from the paper", PasswordRevealMode = PasswordRevealMode.Peek };
            var result = Ui.Live(Ui.Note(""));
            result.Name = "PaperKeyResult";
            Button begin = null!;
            StackPanel form = null!;
            // With the key in sight one would only copy it from the screen.
            void Cover(bool on)
            {
                shown.Text = on ? "" : paper.Key!;
                shown.Visibility = begin.Visibility = Ui.Shown(!on);
                covered.Visibility = form.Visibility = Ui.Shown(on);
                typed.Password = result.Text = "";
                Body.UpdateLayout();
                (on ? (Control)typed : begin).Focus(FocusState.Programmatic);
                // With its buttons, also in a small window.
                if (on) form.StartBringIntoView();
            }
            begin = Ui.Button("CheckWritten", "Check what I wrote…", () => Cover(true));
            form = Ui.Column(12, typed, result, Ui.Row(
                Ui.Button("CheckPaperKey", "Check", () => Check(typed, result), spoken: "Check the key"),
                Ui.Button("ShowPaperKey", "Show the key again", () => Cover(false))));
            form.Visibility = Visibility.Collapsed;
            body.Children.Add(Ui.Section("Check what you wrote (optional)"));
            body.Children.Add(begin);
            body.Children.Add(form);
        }
        var finish = Ui.Row(Ui.Button("PaperDone", "Done", Finish));
        finish.Margin = new Thickness(0, 20, 0, 0);
        body.Children.Add(finish);
        Body.Children.Add(body);
        Body.UpdateLayout();
        print.Focus(FocusState.Programmatic);
    }

    private async void Print()
    {
        if (busy) return;
        Quiet();
        busy = true;
        // Not inside the call: that runs on another thread, which may not ask the box.
        var letter = IsLetter;
        try
        {
            using var printer = await files.ChoosePrinter(letter);
            if (printer == null || Gone || await Try(engine => engine.PaperPdf(letter)) is not { } pdf) return;
            Busy(true);
            try
            {
                await Task.Run(() => printer.Draw(pdf, "Rootvault paper backup"));
            }
            finally
            {
                Array.Clear(pdf);
            }
            given = true;
            Tell("Sent to the printer.");
        }
        catch (Exception e) when (e is PrintException or COMException)
        {
            Fail($"{(e is PrintException ? e.Message : "The pages could not be printed.")} You can save the backup as a PDF and print that instead.");
        }
        finally
        {
            busy = false;
            Busy(false);
        }
    }

    private async void Save()
    {
        if (busy || made == null) return;
        Quiet();
        busy = true;
        var letter = IsLetter;
        try
        {
            if (await files.Save(made.FileName, "PDF", ".pdf") is not { } path || Gone || await Try(engine => engine.PaperPdf(letter)) is not { } pdf) return;
            var problem = await SmallFile.Write(path, pdf);
            Array.Clear(pdf);
            if (problem != null)
            {
                Fail(problem);
                return;
            }
            given = true;
            Tell("Saved. Delete the file once it is printed.", stays: true);
        }
        finally
        {
            busy = false;
        }
    }

    private async void Check(PasswordBox box, TextBlock result)
    {
        var typed = box.Password;
        var problem = await Attempt(engine => engine.CheckPaperKey(typed));
        SecretText.Wipe(typed);
        if (Gone) return;
        copied = problem == null;
        // Nothing to remind of any more.
        if (copied) remember(null);
        result.Style = (Style)Application.Current.Resources[copied ? "Note" : "Problem"];
        result.Text = problem ?? "Correct.";
        Ui.Announce(result);
    }

    private async void Finish()
    {
        if (await MayLeave() && !Gone) done(news);
    }

    private string? news;

    public override bool IsDirty => busy || made != null;

    /// <summary>The sheet and its key are gone after this.</summary>
    public override async Task<bool> MayLeave()
    {
        if (busy) return false;
        if (made == null) return true;
        if (!given || (made.Key != null && !copied))
        {
            const string Title = "Is the paper backup finished?", Discard = "Discard the backup", Back = "Go back";
            bool? discard;
            if (!given)
            {
                discard = await Dialogs.Ask(Title, "The backup was not printed or saved yet, and it cannot be shown again.", Discard, danger: true, close: Back);
            }
            else
            {
                // Finished is the first button, so the answer is the other way round.
                discard = !await Dialogs.Ask(Title, "The key is never shown again. Without it the backup is worthless.", "It is finished", Discard, danger: true, close: Back);
            }
            if (discard == null || Gone) return false;
            if (discard == true && !await Remove()) return false;
        }
        else
        {
            await Do(engine => engine.ForgetPaper());
        }
        if (Gone) return false;
        remember(null);
        made = null;
        return true;
    }

    private async Task<bool> Remove()
    {
        busy = true;
        Busy(true);
        var problem = await Attempt(engine => engine.DiscardPaper());
        busy = false;
        Busy(false);
        if (Gone) return false;
        if (problem != null)
        {
            Fail($"The backup could not be removed: {problem} Remove it later under Devices.");
            return false;
        }
        news = "The paper backup was removed again.";
        sync.Start();
        return true;
    }

    public override void Forget()
    {
        SecretText.Wipe(made?.Key);
        made = null;
        name.Text = "";
        base.Forget();
    }
}
