using System.ComponentModel;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Rootvault.Core;
using Windows.System;

namespace Rootvault.App;

public sealed partial class ItemRow(ItemSummary item)
{
    public string Id => item.Id;
    public string Title => item.Title;
    public string Subtitle => item.Subtitle.Length > 0 ? item.Subtitle : item.TemplateName;

    /// <summary>What screen readers say for the row.</summary>
    public override string ToString() => $"{Title}, {Subtitle}";
}

/// <summary>One field of the item on screen. A secret is fetched only to show or copy it.</summary>
public sealed partial class FieldRow : INotifyPropertyChanged
{
    private const string Dots = "••••••••••••";
    private static readonly FontFamily Plain = FontFamily.XamlAutoFontFamily;
    private static readonly FontFamily Fixed = new("Cascadia Mono, Consolas");

    private readonly FieldView view;
    private readonly Func<FieldRow, Task<string?>> fetch;
    private readonly Action<string, string> copy;
    private string? revealed;

    internal FieldRow(FieldView view, Func<FieldRow, Task<string?>> fetch, Action<string, string> copy)
    {
        this.view = view;
        this.fetch = fetch;
        this.copy = copy;
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    internal string Key => view.Key;
    internal bool IsTotp => view.Kind == FieldType.Totp;

    public string Label => view.Label;
    public string Shown => view.Sensitive ? revealed ?? Dots : view.Value ?? "";
    public string SpokenValue => view.Sensitive && revealed == null ? $"{Label}, hidden" : Shown;
    public FontFamily Font => revealed == null ? Plain : Fixed;
    public bool Selectable => !view.Sensitive;
    public Visibility RevealVisibility => view.Sensitive ? Visibility.Visible : Visibility.Collapsed;
    public string RevealText => revealed == null ? "Show" : "Hide";
    public string RevealName => $"{RevealText} {Label}";
    public string CopyName => $"Copy {Label}";

    public async void Reveal()
    {
        SetRevealed(revealed == null ? await fetch(this) : null);
    }

    public async void Copy()
    {
        if (!view.Sensitive)
        {
            copy(Label, view.Value ?? "");
        }
        else if (await fetch(this) is { } value)
        {
            copy(Label, value);
            SecretText.Wipe(value);
        }
    }

    internal void SetRevealed(string? value)
    {
        var old = revealed;
        revealed = value;
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(""));
        SecretText.Wipe(old);
    }
}

/// <summary>The open vault: search and items on the left, the selected item on the right.</summary>
internal sealed partial class VaultPage : UserControl
{
    private static readonly ItemFilterSpec Active = new(true, false, false, [], [], false);

    private readonly VaultWorker worker;
    private readonly Func<string, string, string?> copy;
    private readonly Action? vaults;
    private readonly Action lockApp;
    private int search;
    private string? shown;
    private List<FieldRow> fields = [];
    private bool filling;

    internal VaultPage(VaultWorker worker, VaultView view, Func<string, string, string?> copy, Action? vaults, Action lockApp)
    {
        this.worker = worker;
        this.copy = copy;
        this.vaults = vaults;
        this.lockApp = lockApp;
        InitializeComponent();
        VaultsButton.Visibility = vaults == null ? Visibility.Collapsed : Visibility.Visible;
        if (view.Alerts.Length > 0)
        {
            Warning.Title = "Security alert";
            Warning.Message = string.Join("\n", view.Alerts.Select(a => a.Message));
            Warning.IsOpen = true;
        }
        Loaded += (_, _) =>
        {
            Search.Focus(FocusState.Programmatic);
            Find();
        };
        Unloaded += (_, _) => Forget();
    }

    private void OnLock(object sender, RoutedEventArgs e) => lockApp();

    private void OnVaults(object sender, RoutedEventArgs e) => vaults?.Invoke();

    private void OnFind(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args)
    {
        args.Handled = true;
        Search.Focus(FocusState.Keyboard);
    }

    private void OnSearch(AutoSuggestBox sender, AutoSuggestBoxTextChangedEventArgs args) => Find();

    private void OnSearchKey(object sender, KeyRoutedEventArgs e)
    {
        switch (e.Key)
        {
            case VirtualKey.Down when Items.Items.Count > 0:
                if (Items.SelectedIndex < 0) Items.SelectedIndex = 0;
                (Items.ContainerFromIndex(Items.SelectedIndex) as Control ?? Items).Focus(FocusState.Keyboard);
                e.Handled = true;
                break;
            case VirtualKey.Escape when Search.Text.Length > 0:
                Search.Text = "";
                e.Handled = true;
                break;
        }
    }

    private async void Find()
    {
        var current = ++search;
        var query = Search.Text;
        if (await Try(engine => engine.FindItems(query, Active)) is not { } found || current != search) return;

        var rows = found.Items.Select(i => new ItemRow(i)).ToList();
        filling = true;
        Items.ItemsSource = rows;
        Items.SelectedItem = rows.Find(r => r.Id == shown);
        filling = false;
        if (Items.SelectedItem == null) Forget();

        Nothing.Visibility = rows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        if (rows.Count > 0) return;
        string[] elsewhere = [.. new[] { (found.ElsewhereArchived, "in the archive"), (found.ElsewhereTrash, "in the trash") }.Where(x => x.Item1 > 0).Select(x => $"{x.Item1} {x.Item2}")];
        Nothing.Text = elsewhere.Length > 0 ? $"Nothing found here, but {string.Join(" and ", elsewhere)}." : query.Length > 0 ? "Nothing found." : "This vault is empty.";
        FrameworkElementAutomationPeer.CreatePeerForElement(Nothing)?.RaiseAutomationEvent(AutomationEvents.LiveRegionChanged);
    }

    private async void OnSelect(object sender, SelectionChangedEventArgs e)
    {
        if (filling) return;
        if (Items.SelectedItem is not ItemRow row)
        {
            Forget();
            return;
        }
        var id = shown = row.Id;
        if (await Try(engine => engine.Item(id)) is not { } item || shown != id) return;
        HideSecrets();
        ItemTitle.Text = item.Title;
        ItemKind.Text = string.Join(" · ", [item.TemplateName, .. item.Tags]);
        fields = [.. item.Fields.Select(f => new FieldRow(f, Fetch, CopyValue))];
        Fields.ItemsSource = fields;
        Detail.ChangeView(null, 0, null, true);
        Detail.Visibility = Visibility.Visible;
        Hint.Visibility = Visibility.Collapsed;
    }

    /// <summary>A secret's value, or the current code of a one-time password; null when that failed.</summary>
    private async Task<string?> Fetch(FieldRow field)
    {
        if (shown is not { } id) return null;
        var value = await Try(engine => field.IsTotp ? engine.Totp(id, field.Key).Code : engine.FieldValue(id, field.Key));
        if (fields.Contains(field)) return value;
        // Another item is on screen by now.
        SecretText.Wipe(value);
        return null;
    }

    private void CopyValue(string what, string value)
    {
        if (copy(what, value) is { } done) Show(InfoBarSeverity.Success, done);
        else Show(InfoBarSeverity.Error, "Another program is using the clipboard. Try again.");
    }

    private void HideSecrets()
    {
        foreach (var field in fields) field.SetRevealed(null);
    }

    private void Forget()
    {
        shown = null;
        HideSecrets();
        fields = [];
        Fields.ItemsSource = null;
        ItemTitle.Text = ItemKind.Text = "";
        Detail.Visibility = Visibility.Collapsed;
        Hint.Visibility = Visibility.Visible;
    }

    /// <summary>Run a job; shows the error and returns null when it fails.</summary>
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

    private void Show(InfoBarSeverity severity, string text)
    {
        Message.Severity = severity;
        Message.Message = text;
        Message.IsOpen = true;
    }
}
