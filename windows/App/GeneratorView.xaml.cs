using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Rootvault.Core;
using Windows.System;

namespace Rootvault.App;

/// <summary>In the order of the list on the page.</summary>
internal enum GeneratorKind { Password, Passphrase, Username, Email }

/// <summary>
/// The generator, as a page or over the item form. Everything it makes comes from the core, and
/// so do the limits of the numbers.
/// </summary>
internal sealed partial class GeneratorView : UserControl, IPage
{
    private readonly VaultWorker worker;
    private readonly Dialogs dialogs;
    private readonly Func<string, string, string?> copy;
    private readonly Action<string, double>? use;
    private EmailPrefs addresses = new([], "");
    private string? origin; // What was generated last, to rate a change of it.
    private double bits;
    private bool loading = true;
    private string? written; // What the generator put into the box, until the user changes it.
    private bool recorded;
    private int version;

    /// <summary>The user is done without taking a value.</summary>
    internal event Action? Leaving;
    /// <summary>Something in the vault changed: the history, a preset, an address.</summary>
    internal event Action? Changed;

    /// <param name="use">Takes a value and its entropy; null on the page, where there is nothing to use it for.</param>
    internal GeneratorView(VaultWorker worker, Dialogs dialogs, Func<string, string, string?> copy, GeneratorKind kind = GeneratorKind.Password, string? site = null, Action<string, double>? use = null)
    {
        (this.worker, this.dialogs, this.copy, this.use) = (worker, dialogs, copy, use);
        InitializeComponent();
        if (use != null)
        {
            UseButton.Visibility = BackButton.Visibility = Visibility.Visible;
            Heading.Style = (Style)Application.Current.Resources["SubtitleTextBlockStyle"];
        }
        var defaults = Bridge.GeneratorDefaults();
        Load(new GenSettings.Password(defaults.Password));
        Load(new GenSettings.Passphrase(defaults.Passphrase));
        NameStyle.SelectedIndex = defaults.Username.Memorable ? 0 : 1;
        NameLength.Value = defaults.Username.Length;
        NameDigits.Value = defaults.Username.Digits;
        CapitalName.IsOn = defaults.Username.Capitalize;
        AddressStyle.SelectedIndex = 0;
        SiteName.Text = site ?? "";
        Kind.SelectedIndex = (int)kind;
        Output.TextChanged += (_, _) => OnTyped();
        FieldEditor.Guard(Output, value => Say(copy("Generated value", value)));
        Loaded += async (_, _) => await Start(kind);
    }

    private GeneratorKind Current => (GeneratorKind)Math.Max(0, Kind.SelectedIndex);
    private bool MakesSecrets => Current is GeneratorKind.Password or GeneratorKind.Passphrase;

    private async Task Start(GeneratorKind kind)
    {
        if (!loading) return;
        if (use == null) Output.Focus(FocusState.Programmatic);
        else UseButton.Focus(FocusState.Programmatic);
        await FillPresets(kind == GeneratorKind.Password);
        if (await Try(e => e.EmailPrefs()) is { } prefs) ShowAddresses(prefs);
        loading = false;
        ShowOptions();
    }

    /// <summary>For the lock and for leaving: no value may stay.</summary>
    public void Forget()
    {
        version++;
        loading = true;
        Generated.Show([]);
        SecretText.Wipe(origin);
        origin = null;
        Write("");
        Rating.Text = "";
        CrackTable.Children.Clear();
        PresetList.Children.Clear();
        BaseAddress.Items.Clear();
        Addresses.Text = CatchAll.Text = SiteName.Text = PresetName.Text = Message.Message = "";
    }

    // ---- options

    private void Load(GenSettings settings)
    {
        switch (settings)
        {
            case GenSettings.Password { Opts: var o }:
                Length.Value = o.Length;
                Lower.Set(o.Lower, o.Exact.Lower);
                Upper.Set(o.Upper, o.Exact.Upper);
                Digits.Set(o.Digits, o.Exact.Digits);
                Symbols.Set(o.Symbols, o.Exact.Symbols);
                Ambiguous.IsOn = o.AvoidAmbiguous;
                break;
            case GenSettings.Passphrase { Opts: var o }:
                Words.Value = o.Words;
                Separator.Text = o.Separator;
                CapitalWords.IsOn = o.Capitalize;
                Number.IsOn = o.Number;
                ShortWords.IsOn = o.ShortWords;
                break;
        }
    }

    private GenSettings Options() => Current == GeneratorKind.Password
        ? new GenSettings.Password(new PasswordOpts(
            (uint)Length.Value, Lower.IsOn, Upper.IsOn, Digits.IsOn, Symbols.IsOn, Ambiguous.IsOn,
            new Exactly(Lower.Exactly, Upper.Exactly, Digits.Exactly, Symbols.Exactly)))
        : new GenSettings.Passphrase(new PassphraseOpts((uint)Words.Value, Separator.Text, CapitalWords.IsOn, Number.IsOn, ShortWords.IsOn));

    private void ShowOptions()
    {
        static Visibility Shown(bool yes) => yes ? Visibility.Visible : Visibility.Collapsed;
        PasswordOptions.Visibility = Shown(Current == GeneratorKind.Password);
        PassphraseOptions.Visibility = Shown(Current == GeneratorKind.Passphrase);
        UsernameOptions.Visibility = Shown(Current == GeneratorKind.Username);
        EmailOptions.Visibility = Shown(Current == GeneratorKind.Email);
        Presets.Visibility = Crack.Visibility = Rating.Visibility = Shown(MakesSecrets);
        var memorable = NameStyle.SelectedIndex == 0;
        NameLength.Visibility = Shown(!memorable);
        NameDigits.Visibility = CapitalName.Visibility = Shown(memorable);
        BaseAddress.Visibility = SiteName.Visibility = Shown(AddressStyle.SelectedIndex == 0);
        Make();
    }

    private void OnChoice(object sender, SelectionChangedEventArgs e)
    {
        if (!loading) ShowOptions();
    }

    private void OnOption(object? sender, EventArgs e) => Make();

    private void OnToggle(object sender, RoutedEventArgs e) => Make();

    private void OnText(object sender, TextChangedEventArgs e) => Make();

    private void OnNumber(NumberBox sender, NumberBoxValueChangedEventArgs args)
    {
        if (SettingsPage.Number(sender, args) != null) Make();
    }

    // ---- the value

    private async void Make()
    {
        if (loading) return;
        var current = ++version;
        var make = Maker();
        GeneratedValue? made = null;
        string? problem = null;
        try
        {
            made = await Task.Run(make);
        }
        catch (RvException e)
        {
            problem = Errors.Text(e);
        }
        if (current != version)
        {
            SecretText.Wipe(made?.Value);
            return;
        }
        if (problem != null) Show(InfoBarSeverity.Error, problem);
        else Message.IsOpen = false;
        SecretText.Wipe(origin);
        (origin, bits, recorded) = (made?.Value, made?.Bits ?? 0, false);
        Write(origin ?? "");
        ShowStrength(made?.Strength);
    }

    private Func<GeneratedValue> Maker()
    {
        static GeneratedValue Plain(string value) => new(value, 0, new StrengthView(0, 0, "", null, []));
        switch (Current)
        {
            case GeneratorKind.Username:
                var name = new UsernameOpts(NameStyle.SelectedIndex == 0, (uint)NameLength.Value, (uint)NameDigits.Value, CapitalName.IsOn);
                return () => Bridge.GenerateUsername(name);
            case GeneratorKind.Email when AddressStyle.SelectedIndex == 1:
                var domain = addresses.CatchAll;
                return () => domain.Length > 0 ? Plain(Bridge.CatchAllAddress(domain)) : throw new RvException.Invalid("Enter your catch-all domain below first.");
            case GeneratorKind.Email:
                var (address, site) = (BaseAddress.SelectedItem as string, SiteName.Text);
                return () => address != null ? Plain(Bridge.PlusAddress(address, site)) : throw new RvException.Invalid("Add one of your email addresses below first.");
            default:
                var options = Options();
                return () => Bridge.GenerateWith(options);
        }
    }

    private void Write(string value)
    {
        SecretText.Wipe(written);
        written = new string(value.AsSpan());
        Output.Text = value;
    }

    private async void OnTyped()
    {
        var value = Output.Text;
        // The box reports a change a moment later, also one that the generator made.
        if (value == written)
        {
            SecretText.Wipe(value);
            return;
        }
        SecretText.Wipe(written);
        written = null;
        var current = ++version;
        recorded = false;
        Message.IsOpen = false;
        if (!MakesSecrets) return;
        if (value.Length == 0)
        {
            ShowStrength(null);
            return;
        }
        var (from, entropy) = (origin == null ? null : new string(origin.AsSpan()), bits);
        var strength = await Task.Run(() => Bridge.PasswordStrength(value, from, from == null ? null : entropy, []));
        SecretText.Wipe(value);
        SecretText.Wipe(from);
        if (current == version) ShowStrength(strength);
    }

    private void ShowStrength(StrengthView? strength)
    {
        CrackTable.Children.Clear();
        Rating.Text = "";
        if (strength == null || !MakesSecrets) return;
        Rating.Text = FieldEditor.Describe(strength);
        var columns = Bridge.CrackColumns();
        AddCrackRow(0, ["Protected with", .. columns]);
        for (var i = 0; i < strength.Crack.Length; i++)
        {
            var row = strength.Crack[i];
            AddCrackRow(i + 1, [row.Hash, row.Consumer, row.Datacenter]);
        }
    }

    private void AddCrackRow(int row, string[] cells)
    {
        while (CrackTable.RowDefinitions.Count <= row) CrackTable.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        for (var i = 0; i < cells.Length; i++)
        {
            var cell = new TextBlock { Text = cells[i], Style = (Style)Application.Current.Resources["Note"], TextWrapping = TextWrapping.Wrap };
            Grid.SetRow(cell, row);
            Grid.SetColumn(cell, i);
            CrackTable.Children.Add(cell);
        }
    }

    private void OnAgain(object sender, RoutedEventArgs e) => Make();

    private async void OnCopy(object sender, RoutedEventArgs e)
    {
        var value = Output.Text;
        if (value.Length == 0) return;
        Say(copy("Generated value", value));
        await Record(value);
        SecretText.Wipe(value);
    }

    private async void OnUse(object sender, RoutedEventArgs e)
    {
        var value = Output.Text;
        if (value.Length == 0 || use == null) return;
        // The form closes the generator, so this has to be known before.
        var entropy = value == origin ? bits : 0;
        await Record(value);
        if (Output.Text.Length > 0) use(value, entropy);
        SecretText.Wipe(value);
    }

    private void OnOutputKey(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key != VirtualKey.Enter) return;
        e.Handled = true;
        if (use != null) OnUse(sender, e);
        else OnCopy(sender, e);
    }

    /// <summary>Keep the value in the vault's history, once.</summary>
    private async Task Record(string value)
    {
        if (recorded) return;
        recorded = true;
        var kind = Current switch { GeneratorKind.Password => "password", GeneratorKind.Passphrase => "passphrase", GeneratorKind.Username => "username", _ => "email" };
        await Change(e => e.RecordGenerated(kind, value));
    }

    // ---- presets and addresses

    private async Task FillPresets(bool start = false)
    {
        if (await Try(e => e.GeneratorPresets()) is not { } presets) return;
        PresetList.Children.Clear();
        foreach (var preset in presets)
        {
            if (preset.IsDefault && start) Pick(preset.Settings);
            PresetList.Children.Add(PresetRow(preset));
        }
    }

    private void Pick(GenSettings settings)
    {
        var before = loading;
        loading = true;
        Load(settings);
        Kind.SelectedIndex = (int)(settings is GenSettings.Password ? GeneratorKind.Password : GeneratorKind.Passphrase);
        loading = before;
        if (!loading) ShowOptions();
    }

    private Grid PresetRow(PresetView preset)
    {
        var row = new Grid { Style = (Style)Application.Current.Resources["Card"], ColumnSpacing = 4, Padding = new Thickness(16, 8, 8, 8) };
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        var texts = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
        texts.Children.Add(new TextBlock { Text = preset.Name + (preset.IsDefault ? " (default)" : ""), TextWrapping = TextWrapping.Wrap });
        texts.Children.Add(new TextBlock { Text = preset.Description, Style = (Style)Application.Current.Resources["Note"] });
        row.Children.Add(texts);
        void AddButton(string caption, string name, Action click)
        {
            var button = new Button { Content = caption };
            AutomationProperties.SetName(button, $"{name}: {preset.Name}");
            button.Click += (_, _) => click();
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            Grid.SetColumn(button, row.ColumnDefinitions.Count - 1);
            row.Children.Add(button);
        }
        AddButton("Load", "Load the preset", () => Pick(preset.Settings));
        AddButton(preset.IsDefault ? "No default" : "Make default", preset.IsDefault ? "Do not start with the preset" : "Start with the preset", () => ChangePresets(e => e.SetDefaultPreset(preset.IsDefault ? null : preset.Name)));
        AddButton("Delete", "Delete the preset", () => ChangePresets(e => e.RemovePreset(preset.Name)));
        return row;
    }

    private async void ChangePresets(Action<Engine> job)
    {
        if (!await Change(job)) return;
        await FillPresets();
        // The button that was pressed is gone.
        PresetName.Focus(FocusState.Programmatic);
    }

    private void OnSavePreset(object sender, RoutedEventArgs e)
    {
        var name = PresetName.Text.Trim();
        var options = Options();
        if (name.Length == 0) return;
        PresetName.Text = "";
        ChangePresets(engine => engine.SavePreset(name, options));
    }

    private void OnPresetNameKey(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key != VirtualKey.Enter) return;
        e.Handled = true;
        OnSavePreset(sender, e);
    }

    private void ShowAddresses(EmailPrefs prefs)
    {
        addresses = prefs;
        Addresses.Text = string.Join(", ", prefs.Emails);
        CatchAll.Text = prefs.CatchAll;
        BaseAddress.Items.Clear();
        foreach (var address in prefs.Emails) BaseAddress.Items.Add(address);
        if (prefs.Emails.Length > 0) BaseAddress.SelectedIndex = 0;
    }

    private async void OnSaveAddresses(object sender, RoutedEventArgs e)
    {
        var prefs = new EmailPrefs(Addresses.Text.Split(',', ';', '\r', '\n'), CatchAll.Text);
        if (await Try(engine => engine.SetEmailPrefs(prefs)) is not { } saved) return;
        loading = true;
        ShowAddresses(saved);
        loading = false;
        Changed?.Invoke();
        ShowOptions();
    }

    // ---- generated values

    private async void OnHistory(object sender, RoutedEventArgs e)
    {
        if (History.Visibility == Visibility.Visible) ShowGenerator();
        else await ShowHistory();
    }

    private void ShowGenerator()
    {
        Generated.Show([]);
        History.Visibility = Visibility.Collapsed;
        Generate.Visibility = Visibility.Visible;
        HistoryButton.Content = "Generated values";
        Heading.Text = "Generator";
    }

    private async Task ShowHistory()
    {
        if (await Try(e => e.GeneratorHistory()) is not { } entries) return;
        Generated.Show(entries.Select(entry =>
        {
            var when = Times.Text(entry.Millis);
            return new FieldRow(entry.Id, $"{entry.Kind} · {when}", FieldType.Text, entry.Value, Fetch, (_, value) => Say(copy("Value", value)), $"{entry.Kind} from {when}");
        }));
        ClearButton.IsEnabled = entries.Length > 0;
        Generate.Visibility = Visibility.Collapsed;
        History.Visibility = Visibility.Visible;
        HistoryButton.Content = "Back to the generator";
        Heading.Text = "Generated values";
        Message.IsOpen = false;
        if (entries.Length == 0) Tell("Nothing generated yet.", InfoBarSeverity.Informational, stays: true);
        Scroller.ChangeView(null, 0, null, true);
    }

    private async Task<string?> Fetch(FieldRow row)
    {
        var value = await Try(e => e.HistoryValue(row.Key));
        if (Generated.Rows.Contains(row)) return value;
        SecretText.Wipe(value);
        return null;
    }

    private async void OnClear(object sender, RoutedEventArgs e)
    {
        if (await dialogs.Ask("Clear the generated values?", "The list is cleared on every device of this vault. Items keep their passwords.", "Clear", danger: true) != true) return;
        if (await Change(engine => engine.ClearGeneratorHistory())) await ShowHistory();
    }

    // ---- leaving

    private void OnBack(object sender, RoutedEventArgs e) => Leaving?.Invoke();

    private void OnBackKey(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args)
    {
        if (dialogs.IsOpen) return;
        if (History.Visibility == Visibility.Visible) ShowGenerator();
        else if (use != null) Leaving?.Invoke();
        else return;
        args.Handled = true;
    }

    // ---- calls and messages

    private async Task<bool> Change(Action<Engine> job)
    {
        var done = await Try(e =>
        {
            job(e);
            return "";
        }) != null;
        if (done) Changed?.Invoke();
        return done;
    }

    private async Task<T?> Try<T>(Func<Engine, T> job) where T : class
    {
        try
        {
            return await worker.Run(job);
        }
        catch (OperationCanceledException)
        {
            return null;
        }
        catch (RvException e)
        {
            Show(InfoBarSeverity.Error, Errors.Text(e));
            return null;
        }
    }

    private void Say(string? copied)
    {
        if (copied != null) Show(InfoBarSeverity.Success, copied);
        else Show(InfoBarSeverity.Error, "Another program is using the clipboard. Try again.");
    }

    private void Show(InfoBarSeverity severity, string text) => Message.Say(severity, text);

    public void Tell(string text, InfoBarSeverity severity, bool stays) => Message.Say(severity, text, stays: stays);
}
