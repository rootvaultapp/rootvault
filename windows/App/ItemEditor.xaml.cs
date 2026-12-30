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
    private static readonly string[] KeyFields = ["private_key", "public_key", "fingerprint"];

    private readonly VaultWorker worker;
    private readonly Dialogs dialogs;
    private readonly Files files;
    private readonly ItemForm form;
    private readonly Func<string, string, string?> copy;
    private readonly List<FieldEditor> fields = [];
    private readonly List<string> removed = [];
    private readonly string title;
    private bool busy;
    private bool gone; // Left or locked: a call that was still running must not go on.

    /// <summary>The item was saved (its id).</summary>
    internal event Action<string>? Saved;
    /// <summary>The user wants to leave the form; the page asks about changes.</summary>
    internal event Action? Leaving;
    /// <summary>The generator put a value into the vault's history.</summary>
    internal event Action? Changed;

    internal ItemEditor(VaultWorker worker, Dialogs dialogs, Files files, ItemForm form, Func<string, string, string?> copy)
    {
        (this.worker, this.dialogs, this.files, this.form, this.copy) = (worker, dialogs, files, form, copy);
        InitializeComponent();
        FieldKinds.Fill(FieldKind);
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
        foreach (var tag in form.Tags) AddChoice(new TagChoice(tag.Name, tag.Color, tag.Id, form.Opening?.SelectedTagIds.Contains(tag.Id) ?? false));
        PickColor(NextColor());
        if (fields.Any(f => f.IsUrl)) ItemName.PlaceholderText = "Empty: taken from the web address";
        NewKey.Visibility = form.TypeId == "ssh_key" ? Visibility.Visible : Visibility.Collapsed;
        WifiCode.Visibility = Ui.Shown(form.TypeId == "wifi");
        NewTagColors.Opening += OnTagColors;
        NewTagColors.Closed += (_, _) => NewTagColors.Content = null;
        ItemName.TextChanged += (_, _) => RatePasswords();
        Loaded += (_, _) => ItemName.Focus(FocusState.Programmatic);
    }

    internal bool IsDirty => ItemName.Text != title || removed.Count > 0 || fields.Any(f => f.Changed)
        || Choices.Any(t => t.Changed) || FieldName.Text.Length > 0 || TagName.Text.Length > 0;

    /// <summary>For the lock and for leaving the form: empty everything.</summary>
    internal void Forget()
    {
        gone = true;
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
        var field = Add(label, label, FieldKinds.Of(FieldKind), null, isNew: true, removable: true);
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
        if (busy || gone) return;
        var passphrase = fields.Find(f => f.Key == "passphrase")?.Read() ?? "";
        SshKey? key;
        SetBusy(true);
        try
        {
            // Next to the other calls: encrypting takes a moment, and a lock must not wait for it.
            key = await Try(engine => engine.GenerateSshKey(comment, passphrase), aside: true);
        }
        finally
        {
            SecretText.Wipe(passphrase);
            SetBusy(false);
        }
        if (key == null) return;
        if (gone)
        {
            SecretText.Wipe(key.PrivateKey);
            return;
        }
        NewKey.Focus(FocusState.Programmatic);
        foreach (var (field, value) in KeyFields.Zip([key.PrivateKey, key.PublicKey, key.Fingerprint]))
        {
            if (targets.TryGetValue(field, out var target)) target.Set(value);
        }
        SecretText.Wipe(key.PrivateKey);
        Changed?.Invoke();
    }

    // ---- the QR code of a Wi-Fi network

    private async void OnWifiCamera(object sender, RoutedEventArgs e)
    {
        Message.IsOpen = false;
        if (await QrScan.Ask(dialogs, "Scan a Wi-Fi QR code",
            "Hold a Wi-Fi QR code in front of this computer's camera. Android shows it under Settings → Internet → (network) → Share; some routers have it on a sticker.",
            "Open a picture of the code instead, or type what it says.", QrScan.Wifi) is { } network) FillWifi(network);
    }

    private async void OnWifiPicture(object sender, RoutedEventArgs e)
    {
        Message.IsOpen = false;
        if (await files.Open(SmallFile.Pictures) is not { } path || gone) return;
        var (bytes, problem) = await SmallFile.Read(path, "This picture is too large.", 256 << 20);
        if (gone) return;
        if (bytes == null) Fail(problem!);
        else await ReadWifi(bytes);
    }

    private async void OnWifiClipboard(object sender, RoutedEventArgs e)
    {
        Message.IsOpen = false;
        byte[]? bytes;
        try
        {
            bytes = await ClipboardPicture.Read();
        }
        catch (System.Runtime.InteropServices.COMException)
        {
            if (!gone) Fail("The clipboard cannot be read. Copy the picture once more.");
            return;
        }
        if (gone) return;
        if (bytes == null) Fail("There is no picture on the clipboard. Copy a screenshot first.");
        else await ReadWifi(bytes);
    }

    private async Task ReadWifi(byte[] picture)
    {
        SetBusy(true);
        try
        {
            // Next to the other calls: a photo takes a moment, and a lock must not wait for it.
            if (await Try(_ => Bridge.ParseWifiQr(Bridge.ReadQrPicture(picture)), aside: true) is { } network) FillWifi(network);
        }
        finally
        {
            Array.Clear(picture);
            SetBusy(false);
        }
    }

    private void FillWifi(WifiQr network)
    {
        if (gone) return;
        foreach (var (key, value) in new[] { ("ssid", network.Ssid), ("password", network.Password), ("security", network.Security), ("hidden", network.Hidden ? "yes" : "no") }) fields.Find(f => f.Key == key)?.Set(value);
        SecretText.Wipe(network.Password);
        if (ItemName.Text.Trim().Length == 0) ItemName.Text = network.Ssid;
        WifiCode.Focus(FocusState.Programmatic);
        Show(InfoBarSeverity.Success, $"The form has the network “{network.Ssid}” from the code now. Save it to keep it.");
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

    /// <summary>A tag to pick, and the button that changes it.</summary>
    private sealed partial class TagChoice : StackPanel
    {
        private readonly bool was;

        public CheckBox Box { get; } = new() { MinWidth = 0, VerticalAlignment = VerticalAlignment.Center };
        public Button Edit { get; } = new() { Name = "EditTag", Content = new FontIcon { Glyph = "\uE70F", FontSize = 12 }, Padding = new Thickness(6), VerticalAlignment = VerticalAlignment.Center };

        /// <summary>Its id in the vault; a tag that was typed here has none.</summary>
        public string? Id { get; }
        public string TagName { get; private set; } = "";
        public string Color { get; private set; } = "";
        public bool Picked => Box.IsChecked == true;
        public bool Changed => Picked != was;

        public TagChoice(string name, string color, string? id, bool picked)
        {
            (Id, was) = (id, id != null && picked);
            Box.IsChecked = picked;
            Orientation = Orientation.Horizontal;
            Spacing = 2;
            Margin = new Thickness(0, 0, 10, 0);
            Edit.Style = (Style)Application.Current.Resources["SubtleButtonStyle"];
            Children.Add(Box);
            Children.Add(Edit);
            Look(name, color);
        }

        public void Look(string name, string color)
        {
            (TagName, Color) = (name, color);
            Box.Content = new TagChip(name, color);
            AutomationProperties.SetName(Box, name);
            AutomationProperties.SetName(Edit, $"Edit the tag {name}");
            ToolTipService.SetToolTip(Edit, "Rename or recolor");
        }
    }

    private string newColor = "";

    private IEnumerable<TagChoice> Choices => Tags.Children.OfType<TagChoice>();

    private void AddChoice(TagChoice choice)
    {
        choice.Edit.Click += (_, _) => EditTag(choice);
        Tags.Children.Add(choice);
    }

    /// <summary>The color of the palette the tags use least so far (gray last), as in the core.</summary>
    private string NextColor() => TagColors.Palette.Skip(1).MinBy(c => Choices.Count(t => t.Color == c.Name)).Name;

    private void PickColor(string color)
    {
        newColor = color;
        NewTagColor.Content = TagColorChooser.Dot(TagColors.Of(color));
        AutomationProperties.SetName(NewTagColor, $"Color of the new tag: {TagColorChooser.Label(color)}");
    }

    private void OnTagColors(object? sender, object e)
    {
        var chooser = new TagColorChooser(newColor);
        chooser.Changed += () => PickColor(chooser.Value);
        NewTagColors.Content = chooser;
    }

    private async void EditTag(TagChoice choice)
    {
        await TagDialog.Ask(dialogs, "Edit the tag", choice.TagName, choice.Color, "Save", async (name, color) =>
        {
            if (TagDialog.Problem(name, Choices.Where(t => t != choice).Select(t => t.TagName)) is { } wrong) return wrong;
            if (choice.Id is { } id)
            {
                // A tag of the vault changes for all its items, so not only when this form is saved.
                try
                {
                    await worker.Run(engine =>
                    {
                        engine.UpdateTag(id, name, color);
                        return true;
                    });
                }
                catch (OperationCanceledException)
                {
                    return null;
                }
                catch (RvException e)
                {
                    return Errors.Text(e);
                }
                Changed?.Invoke();
            }
            choice.Look(name, color);
            return null;
        });
        choice.Edit.Focus(FocusState.Programmatic);
    }

    private void OnAddTag(object sender, RoutedEventArgs e)
    {
        var name = TagName.Text.Trim();
        TagName.Text = "";
        TagName.Focus(FocusState.Programmatic);
        if (name.Length == 0) return;
        if (Choices.FirstOrDefault(t => Same(t.TagName, name)) is { } known)
        {
            known.Box.IsChecked = true;
            return;
        }
        AddChoice(new TagChoice(name, newColor, null, true));
        PickColor(NextColor());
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
            var picked = Choices.Where(t => t.Picked).ToList();
            var (draft, save) = Job(values, picked);
            if (form.TypeId == "ssh_key" && !await MaySaveKey(draft)) return false;
            var id = await worker.Run(save);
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

    /// <summary>A private key and a passphrase that do not fit together: ask first.</summary>
    private async Task<bool> MaySaveKey(Draft draft)
    {
        // Next to the other calls: trying the passphrase takes a moment, and a lock must not wait for it.
        var warning = await worker.Aside(engine => engine.KeyWarning(draft));
        if (gone) return false;
        if (warning == null) return true;
        var yes = await dialogs.Ask(warning.Title, warning.Message, "Save anyway", danger: true) == true;
        if (gone) return false;
        if (yes) return true;
        SetBusy(false);
        fields.Find(f => f.Key == "passphrase")?.Focus();
        return false;
    }

    private (Draft Draft, Func<Engine, string> Save) Job(DraftField[] values, List<TagChoice> picked)
    {
        // Tags go by name, except known tags of a known item.
        string[] Names(IEnumerable<TagChoice> tags) => [.. tags.Select(t => t.TagName)];
        string[] Ids(IEnumerable<TagChoice> tags) => [.. tags.Select(t => t.Id).OfType<string>()];
        NewTag[] made = [.. picked.Where(t => t.Id == null).Select(t => new NewTag(t.TagName, t.Color))];
        if (form.Item == null)
        {
            var created = new Draft(null, form.TypeId, ItemName.Text, values, Names(picked));
            return (created, engine => engine.SaveForm(created, null, made));
        }
        // Only what the user changed, so that a change another device made meanwhile stays.
        var original = form.Opening!.Title;
        var draft = new Draft(form.Item, form.TypeId, ItemName.Text == title ? original : ItemName.Text, values, Names(picked.Where(t => t.Id == null)));
        var changes = new DraftChanges(original, [.. removed], Ids(picked.Where(t => t.Changed)), Ids(Choices.Where(t => !t.Picked && t.Changed)));
        return (draft, engine => engine.SaveForm(draft, changes, made));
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

    private async Task<T?> Try<T>(Func<Engine, T> job, bool aside = false) where T : class
    {
        try
        {
            return await (aside ? worker.Aside(job) : worker.Run(job));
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
