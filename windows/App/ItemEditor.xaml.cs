using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Rootvault.Core;
using Windows.System;

namespace Rootvault.App;

/// <summary>What the item form starts with: an item, or nothing but its type for a new one.</summary>
internal sealed record ItemForm(string? Item, TemplateView? Type, string TypeId, string TypeName, ItemEditView? Opening, TagView[] Tags);

/// <summary>The form for a new item or an existing one.</summary>
internal sealed partial class ItemEditor : UserControl
{
    /// <summary>In the order of the list in the form.</summary>
    private static readonly FieldType[] Kinds = [FieldType.Text, FieldType.Secret, FieldType.Url, FieldType.Email, FieldType.Totp, FieldType.Multiline, FieldType.Bool, FieldType.Date];
    private static readonly string[] KeyFields = ["private_key", "public_key", "fingerprint"];

    private readonly VaultWorker worker;
    private readonly Dialogs dialogs;
    private readonly ItemForm form;
    private readonly Func<string, string, string?> copy;
    private readonly List<FieldEditor> fields = [];
    private readonly List<string> removed = [];
    private readonly string title;
    private bool busy;

    /// <summary>The item was saved (its id).</summary>
    internal event Action<string>? Saved;
    /// <summary>The user wants to leave the form; the page asks about changes.</summary>
    internal event Action? Leaving;
    /// <summary>The generator put a value into the vault's history.</summary>
    internal event Action? Changed;

    internal ItemEditor(VaultWorker worker, Dialogs dialogs, ItemForm form, Func<string, string, string?> copy)
    {
        (this.worker, this.dialogs, this.form, this.copy) = (worker, dialogs, form, copy);
        InitializeComponent();
        Heading.Text = $"{(form.Item == null ? "New" : "Edit")} {form.TypeName}";
        ItemName.Text = form.Opening?.Title ?? "";
        title = ItemName.Text;

        // The fields of the type first, then the item's own.
        var values = (form.Opening?.Fields ?? []).ToDictionary(f => f.Key);
        foreach (var field in form.Type?.Fields ?? [])
        {
            values.Remove(field.Key, out var value);
            Add(field.Key, field.Label, value?.Kind ?? field.Kind, value?.Value, isNew: false, removable: false);
        }
        foreach (var field in form.Opening?.Fields ?? [])
        {
            if (values.ContainsKey(field.Key)) Add(field.Key, field.Label, field.Kind, field.Value, isNew: false, removable: true);
        }
        // The boxes have them now.
        foreach (var field in form.Opening?.Fields ?? [])
        {
            if (field.Sensitive) SecretText.Wipe(field.Value);
        }
        foreach (var tag in form.Tags) AddTagBox(tag.Name, tag.Id, form.Opening?.SelectedTagIds.Contains(tag.Id) ?? false);
        if (fields.Any(f => f.IsUrl)) ItemName.PlaceholderText = "Empty: taken from the web address";
        NewKey.Visibility = form.TypeId == "ssh_key" ? Visibility.Visible : Visibility.Collapsed;
        ItemName.TextChanged += (_, _) => RatePasswords();
        Loaded += (_, _) => ItemName.Focus(FocusState.Programmatic);
    }

    internal bool IsDirty => ItemName.Text != title || removed.Count > 0 || fields.Any(f => f.Changed)
        || TagBoxes.Any(t => t.IsChecked == true != WasPicked(t)) || FieldName.Text.Length > 0 || TagName.Text.Length > 0;

    /// <summary>For the lock and for leaving the form: empty everything.</summary>
    internal void Forget()
    {
        CloseGenerator();
        foreach (var field in fields) field.Forget();
        fields.Clear();
        Fields.Children.Clear();
        Tags.Children.Clear();
        ItemName.Text = FieldName.Text = TagName.Text = Heading.Text = "";
        Message.Message = "";
    }

    // ---- fields

    private FieldEditor Add(string key, string label, FieldType kind, string? value, bool isNew, bool removable)
    {
        var field = new FieldEditor(key, label, kind, value, isNew, CopySecret);
        field.Edited += RatePasswords;
        if (field.IsPassword)
        {
            field.AddButton("Generate", "Generate {0}", () => OpenGenerator(field, GeneratorKind.Password));
        }
        else if (key == "username")
        {
            field.AddMenu("Choices for {0}", menu => FillUsernames(field, menu));
        }
        else if (kind == FieldType.Email)
        {
            field.AddMenu("Choices for {0}", menu => FillAddresses(field, menu));
        }
        if (removable) field.AddButton("Remove", "Remove {0}", () => Remove(field));
        fields.Add(field);
        Fields.Children.Add(field);
        return field;
    }

    private void Remove(FieldEditor field)
    {
        var next = fields.IndexOf(field);
        fields.Remove(field);
        Fields.Children.Remove(field);
        field.Forget();
        if (!field.IsNew) removed.Add(field.Key);
        if (next < fields.Count) fields[next].Focus();
        else FieldName.Focus(FocusState.Programmatic);
    }

    private void OnAddField(object sender, RoutedEventArgs e)
    {
        var label = FieldName.Text.Trim();
        if (label.Length == 0)
        {
            FieldName.Focus(FocusState.Programmatic);
            return;
        }
        if (fields.Any(f => Same(f.Label, label) || Same(f.Key, label)))
        {
            Fail($"This item already has a field named “{label}”.");
            return;
        }
        FieldName.Text = "";
        Message.IsOpen = false;
        var field = Add(label, label, Kinds[Math.Max(0, FieldKind.SelectedIndex)], null, isNew: true, removable: true);
        field.Loaded += (_, _) => field.Focus();
    }

    private void OnFieldNameKey(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key != VirtualKey.Enter) return;
        e.Handled = true;
        OnAddField(sender, e);
    }

    /// <summary>The user name and the title count as known to an attacker.</summary>
    private void RatePasswords()
    {
        if (!fields.Any(f => f.IsPassword)) return;
        string[] known = [ItemName.Text, .. fields.Where(f => f.Key is "username" or "email").Select(f => f.Read())];
        foreach (var field in fields.Where(f => f.IsPassword)) field.Rate(known);
    }

    private string? Site() => fields.Find(f => f.IsUrl) is { } url ? Bridge.SiteLabel(url.Read()) : null;

    private async Task FillUsernames(FieldEditor field, MenuFlyout menu)
    {
        foreach (var name in await Try(e => e.FrequentUsernames()) ?? []) AddChoice(menu, name, () => field.Set(name));
        if (menu.Items.Count > 0) menu.Items.Add(new MenuFlyoutSeparator());
        AddChoice(menu, "Generate a user name…", () => OpenGenerator(field, GeneratorKind.Username));
    }

    private async Task FillAddresses(FieldEditor field, MenuFlyout menu)
    {
        if (await Try(e => e.EmailPrefs()) is not { } prefs) return;
        var site = Site();
        foreach (var address in prefs.Emails)
        {
            AddChoice(menu, address, () => field.Set(address));
            if (site == null) continue;
            try
            {
                var plus = Bridge.PlusAddress(address, site);
                AddChoice(menu, plus, () => field.Set(plus));
            }
            catch (RvException)
            {
                // Not an address; the generator says so where it can be changed.
            }
        }
        if (prefs.CatchAll.Length > 0)
        {
            AddChoice(menu, $"Random address @{prefs.CatchAll}", () =>
            {
                try
                {
                    field.Set(Bridge.CatchAllAddress(prefs.CatchAll));
                }
                catch (RvException e)
                {
                    Fail(Errors.Text(e));
                }
            });
        }
        if (menu.Items.Count > 0) menu.Items.Add(new MenuFlyoutSeparator());
        AddChoice(menu, "Generate an address, or set up yours…", () => OpenGenerator(field, GeneratorKind.Email));
    }

    private static void AddChoice(MenuFlyout menu, string text, Action pick)
    {
        var choice = new MenuFlyoutItem { Text = text };
        choice.Click += (_, _) => pick();
        menu.Items.Add(choice);
    }

    private async void OnNewKey(object sender, RoutedEventArgs e)
    {
        var targets = fields.Where(f => KeyFields.Contains(f.Key)).ToDictionary(f => f.Key);
        if (targets.Values.Any(f => !f.IsEmpty)
            && await dialogs.Ask("Replace the key?", "The private key, the public key and the fingerprint in this form are replaced. A key that was saved before stays in the item's history.", "Replace", danger: true) != true) return;
        var comment = ItemName.Text.Trim() is { Length: > 0 } name ? name : "rootvault";
        if (await Try(engine => engine.GenerateSshKey(comment)) is not { } key) return;
        foreach (var (field, value) in KeyFields.Zip([key.PrivateKey, key.PublicKey, key.Fingerprint]))
        {
            if (targets.TryGetValue(field, out var target)) target.Set(value);
        }
        SecretText.Wipe(key.PrivateKey);
        Changed?.Invoke();
    }

    // ---- generator

    private void OpenGenerator(FieldEditor field, GeneratorKind kind)
    {
        var view = new GeneratorView(worker, dialogs, copy, kind, Site(), (value, bits) =>
        {
            field.Set(value, bits);
            CloseGenerator();
            field.Focus();
        });
        view.Leaving += () =>
        {
            CloseGenerator();
            field.Focus();
        };
        view.Changed += () => Changed?.Invoke();
        Generator.Content = view;
        Generator.Visibility = Visibility.Visible;
        Form.Visibility = Visibility.Collapsed;
    }

    private void CloseGenerator()
    {
        (Generator.Content as GeneratorView)?.Forget();
        Generator.Content = null;
        Generator.Visibility = Visibility.Collapsed;
        Form.Visibility = Visibility.Visible;
    }

    // ---- tags

    private IEnumerable<CheckBox> TagBoxes => Tags.Children.OfType<CheckBox>();

    /// <summary>The id of a tag of the vault; a tag that was typed here has none.</summary>
    private static string? TagId(CheckBox box) => box.Tag as string;

    private bool WasPicked(CheckBox box) => TagId(box) is { } id && (form.Opening?.SelectedTagIds.Contains(id) ?? false);

    private void AddTagBox(string name, string? id, bool picked)
    {
        // A TextBlock of its own, because the text of a control does not wrap.
        var box = new CheckBox { Content = new TextBlock { Text = name, TextWrapping = TextWrapping.Wrap }, Tag = id, IsChecked = picked };
        AutomationProperties.SetName(box, name);
        Tags.Children.Add(box);
    }

    private void OnAddTag(object sender, RoutedEventArgs e)
    {
        var name = TagName.Text.Trim();
        TagName.Text = "";
        TagName.Focus(FocusState.Programmatic);
        if (name.Length == 0) return;
        if (TagBoxes.FirstOrDefault(t => Same(AutomationProperties.GetName(t), name)) is { } known) known.IsChecked = true;
        else AddTagBox(name, null, true);
    }

    private void OnTagNameKey(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key != VirtualKey.Enter) return;
        e.Handled = true;
        OnAddTag(sender, e);
    }

    // ---- saving

    private async void OnSave(object sender, RoutedEventArgs e) => await Save();

    private async void OnSaveKey(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args)
    {
        args.Handled = true;
        if (Generator.Content == null && !dialogs.IsOpen) await Save();
    }

    private void OnCancel(object sender, RoutedEventArgs e) => Leaving?.Invoke();

    private void OnCancelKey(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args)
    {
        // The generator has the same key.
        if (Generator.Content != null || dialogs.IsOpen) return;
        args.Handled = true;
        Leaving?.Invoke();
    }

    /// <summary>False when there is something to put right first; the form says what.</summary>
    internal async Task<bool> Save()
    {
        if (busy) return false;
        // Typed but not added yet: it would be lost without a word.
        if (TagName.Text.Trim().Length > 0) OnAddTag(this, new RoutedEventArgs());
        if (FieldName.Text.Trim().Length > 0)
        {
            Fail("Add the new field first, or empty its name.");
            FieldName.Focus(FocusState.Programmatic);
            return false;
        }
        var values = fields.Where(f => f.Changed).Select(f => new DraftField(f.Key, f.Read(), f.IsNew ? f.Kind : null)).ToArray();
        SetBusy(true);
        try
        {
            if (values.FirstOrDefault(v => !SecretText.IsText(v.Value)) is { } broken)
            {
                Fail($"“{fields.Find(f => f.Key == broken.Name)?.Label}” contains half of a character, which cannot be saved. Enter it again.");
                return false;
            }
            var picked = TagBoxes.Where(t => t.IsChecked == true).ToList();
            var id = await worker.Run(Job(values, picked));
            Saved?.Invoke(id);
            return true;
        }
        catch (OperationCanceledException)
        {
            return false;
        }
        catch (RvException e)
        {
            Fail(Errors.Text(e));
            return false;
        }
        finally
        {
            foreach (var value in values) SecretText.Wipe(value.Value);
            SetBusy(false);
        }
    }

    private Func<Engine, string> Job(DraftField[] values, List<CheckBox> picked)
    {
        // Tags go by name, except known tags of a known item.
        string[] Names(IEnumerable<CheckBox> boxes) => [.. boxes.Select(AutomationProperties.GetName)];
        string[] Ids(IEnumerable<CheckBox> boxes) => [.. boxes.Select(TagId).OfType<string>()];
        if (form.Item == null)
        {
            var created = new Draft(null, form.TypeId, ItemName.Text, values, Names(picked));
            return engine => engine.SaveItem(created);
        }
        // Only what the user changed, so that a change another device made meanwhile stays.
        var original = form.Opening!.Title;
        var draft = new Draft(form.Item, form.TypeId, ItemName.Text == title ? original : ItemName.Text, values, Names(picked.Where(t => TagId(t) == null)));
        var changes = new DraftChanges(original, [.. removed], Ids(picked.Where(t => !WasPicked(t))), Ids(TagBoxes.Where(t => t.IsChecked != true && WasPicked(t))));
        return engine => engine.SaveItemChanges(draft, changes);
    }

    private void SetBusy(bool on)
    {
        busy = on;
        SaveButton.IsEnabled = CancelButton.IsEnabled = Scroller.IsEnabled = !on;
    }

    private void CopySecret(string what, string value)
    {
        if (copy(what, value) is { } done) Show(InfoBarSeverity.Success, done);
        else Fail("Another program is using the clipboard. Try again.");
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
            Fail(Errors.Text(e));
            return null;
        }
    }

    private void Fail(string text) => Show(InfoBarSeverity.Error, text);

    private void Show(InfoBarSeverity severity, string text)
    {
        // Closed first: screen readers read a message when it opens.
        Message.IsOpen = false;
        Message.Severity = severity;
        Message.Message = text;
        Message.IsOpen = true;
    }

    private static bool Same(string a, string b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
}
