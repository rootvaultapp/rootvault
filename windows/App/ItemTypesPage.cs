using System.Text;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Rootvault.Core;

namespace Rootvault.App;

/// <summary>The kinds a field can have, in the order of the lists that offer them.</summary>
internal static class FieldKinds
{
    public static readonly FieldType[] All = [FieldType.Text, FieldType.Secret, FieldType.Url, FieldType.Email, FieldType.Totp, FieldType.Multiline, FieldType.Bool, FieldType.Date];
    public static readonly string[] Names = ["Text", "Secret", "Web address", "Email", "One-time code", "Multi-line text", "Yes / No", "Date"];

    public static void Fill(ComboBox box, FieldType chosen = FieldType.Text)
    {
        foreach (var name in Names) box.Items.Add(name);
        box.SelectedIndex = Math.Max(0, Array.IndexOf(All, chosen));
    }

    public static FieldType Of(ComboBox box) => All[Math.Max(0, box.SelectedIndex)];
}

/// <summary>The item types of the vault: its own ones to make, change, delete and share, and the built-in ones.</summary>
internal sealed partial class ItemTypesPage : Sheet
{
    private readonly VaultSync sync;
    private readonly Files files;
    private readonly Action<string?> items;
    private readonly bool begun;
    private readonly StackPanel overview = Ui.Column(4), own = Ui.Column(4), builtin = Ui.Column(4), actions;
    private readonly TextBlock none = Ui.Note("None yet.");
    private readonly Button add, exportAll;
    private TypeForm? form;
    private string? shown; // What is on the page, to leave it alone when nothing changed.
    private int load;
    private bool saving;

    /// <param name="items">Goes to the items: to the form for a new one of this type, or with null just there.</param>
    /// <param name="add">Begin with the form for a new type; cancelling it leads back to the items.</param>
    internal ItemTypesPage(VaultWorker worker, VaultSync sync, Dialogs dialogs, Files files, Action<string?> items, bool add) : base(worker, dialogs, "Item types")
    {
        (this.sync, this.files, this.items, begun) = (sync, files, items, add);
        this.add = Ui.Button("NewType", "New item type…", () => Edit(null), accent: true);
        exportAll = Ui.Button("ExportTypes", "Export all…", () => Export(null), spoken: "Export all your item types");
        actions = Ui.Row(this.add, Ui.Button("ImportTypes", "Import…", Import, spoken: "Import item types"), exportAll);
        actions.Margin = new Thickness(0, 8, 0, 0);
        overview.Children.Add(Ui.Section("Your item types"));
        overview.Children.Add(Ui.Note("Types with the fields you choose. They sync with the vault. A file to share them holds names, labels and kinds only, no items."));
        overview.Children.Add(none);
        overview.Children.Add(own);
        overview.Children.Add(actions);
        overview.Children.Add(Ui.Section("Built-in"));
        overview.Children.Add(builtin);
        Body.Children.Add(overview);
        if (add) Edit(null);
        sync.Changed += OnSync;
        Loaded += async (_, _) => await Load();
    }

    public override bool IsDirty => saving || form?.IsDirty == true;

    public override async Task<bool> MayLeave() =>
        !saving && (form?.IsDirty != true || await Dialogs.Ask("Discard the changes?", "You changed this item type and did not save it yet.", "Discard", danger: true) == true);

    public override void Forget()
    {
        sync.Changed -= OnSync;
        form?.Forget();
        form = null;
        base.Forget();
        overview.Children.Clear();
        own.Children.Clear();
        builtin.Children.Clear();
        shown = null;
    }

    private async void OnSync(bool ended) => await Load();

    private async Task Load()
    {
        var current = ++load;
        if (await Try(engine => engine.Templates()) is not { } types || current != load) return;
        var writable = !sync.View.ReadOnly;
        var now = $"{writable}\n{string.Join('\n', types.Select(t => $"{t.Id}\t{t.Name}\t{t.CheckPasswords}\t{string.Join('\t', t.Fields.Select(f => $"{f.Key}\t{f.Label}\t{f.Kind}"))}"))}";
        if (now == shown) return;
        shown = now;
        own.Children.Clear();
        builtin.Children.Clear();
        foreach (var type in types) (type.Builtin ? builtin : own).Children.Add(Card(type, writable));
        none.Visibility = Ui.Shown(own.Children.Count == 0);
        exportAll.Visibility = Ui.Shown(own.Children.Count > 1);
        foreach (var button in actions.Children.OfType<Button>().Where(b => b != exportAll)) button.IsEnabled = writable;
    }

    private Grid Card(TemplateView type, bool writable)
    {
        StackPanel? buttons = null;
        if (!type.Builtin)
        {
            buttons = Ui.Row(Ui.Button("ExportType", "Export…", () => Export(type), spoken: $"Export the item type {type.Name}"));
            if (writable)
            {
                buttons.Children.Insert(0, Ui.Button("NewOfType", "New item", () => items(type.Id), spoken: $"New item of the type {type.Name}"));
                buttons.Children.Add(Ui.Button("EditType", "Edit…", () => Edit(type), spoken: $"Edit the item type {type.Name}"));
                buttons.Children.Add(Ui.Button("DeleteType", "Delete…", () => Delete(type), spoken: $"Delete the item type {type.Name}"));
            }
        }
        var card = Ui.Card(type.Name, string.Join(", ", type.Fields.Select(f => f.Label)), buttons);
        card.Tag = type.Id;
        return card;
    }

    private void Edit(TemplateView? type)
    {
        Quiet();
        form = new TypeForm(type, Save, async () =>
        {
            if (!await MayLeave() || Gone) return;
            if (type == null && begun) items(null);
            else CloseForm(type?.Id);
        });
        overview.Visibility = Visibility.Collapsed;
        Body.Children.Add(form);
    }

    private void CloseForm(string? id, string to = "EditType")
    {
        if (form == null) return;
        Body.Children.Remove(form);
        form.Forget();
        form = null;
        overview.Visibility = Visibility.Visible;
        Focus(id, to);
    }

    /// <summary>The button the user came from, which may have been drawn again.</summary>
    private void Focus(string? id, string to = "EditType")
    {
        var card = own.Children.OfType<Grid>().FirstOrDefault(c => c.Tag as string == id);
        var button = card?.Children.OfType<StackPanel>().SelectMany(p => p.Children.OfType<Button>()).FirstOrDefault(b => b.Name == to) ?? add;
        overview.UpdateLayout();
        button.Focus(FocusState.Programmatic);
    }

    private async void Save()
    {
        if (saving || form is not { } edited) return;
        if (edited.Problem() is { } wrong)
        {
            Fail(wrong);
            return;
        }
        Quiet();
        saving = true;
        var (name, fields, checks) = (edited.TypeName, edited.Fields(), edited.Checks);
        var id = await Try(engine => engine.SaveItemType(edited.Id, name, fields, checks));
        saving = false;
        if (id == null) return;
        await Changed();
        if (Gone) return;
        if (begun && edited.Id == null)
        {
            // Whoever comes from the menu for new items wants one of this type.
            form = null;
            edited.Forget();
            items(id);
            return;
        }
        CloseForm(id, edited.Id == null ? "NewOfType" : "EditType");
        Tell("Saved.");
    }

    private async void Delete(TemplateView type)
    {
        if (await Dialogs.Ask($"Delete the item type “{type.Name}”?", "Items of this type keep their fields.", "Delete", danger: true) != true || Gone) return;
        if (!await Do(engine => engine.RemoveItemType(type.Id))) return;
        await Changed();
        if (!Gone) Focus(null);
    }

    /// <summary>Show the change at once and bring it to the store.</summary>
    private async Task Changed()
    {
        if (await Try(engine => engine.LocalView()) is not { } view) return;
        sync.Update(view);
        sync.Start();
        await Load();
    }

    /// <param name="type">Null for all of them.</param>
    private async void Export(TemplateView? type)
    {
        Quiet();
        if (await Try(engine => engine.ExportItemTypes(type != null ? [type.Id] : [.. engine.Templates().Where(t => !t.Builtin).Select(t => t.Id)])) is not { } file) return;
        if (await files.Save(file.FileName, "Item types", ".json") is not { } path || Gone) return;
        if (await SmallFile.Write(path, Encoding.UTF8.GetBytes(file.Json)) is { } problem) Fail(problem);
        else Tell($"Saved as {Path.GetFileName(path)}.");
    }

    private async void Import()
    {
        Quiet();
        if (await files.Open(".json", "*") is not { } path || Gone) return;
        var (bytes, problem) = await SmallFile.Read(path, "This is not a file with item types.");
        if (Gone) return;
        if (bytes == null)
        {
            Fail(problem!);
            return;
        }
        if (await Try(engine => engine.ImportItemTypes(bytes)) is not { } summary) return;
        await Changed();
        Tell(summary);
    }
}

/// <summary>The form for one item type.</summary>
internal sealed partial class TypeForm : UserControl
{
    private sealed record Row(string? Key, TextBox Label, ComboBox Kind, Button Up, Button Down, Grid Card);

    private readonly TextBox name = new() { Name = "TypeName", Header = "Name of the item type", IsSpellCheckEnabled = false };
    private readonly StackPanel list = Ui.Column(4);
    private readonly ToggleSwitch checks = new() { Name = "CheckPasswords", OnContent = "", OffContent = "", MinWidth = 0 };
    private readonly List<Row> rows = [];
    private readonly string before;

    public string? Id { get; }
    public string TypeName => name.Text.Trim();
    public bool Checks => checks.IsOn;
    public bool IsDirty => State() != before;

    public TypeForm(TemplateView? type, Action save, Action leave)
    {
        Id = type?.Id;
        name.Text = type?.Name ?? "";
        checks.IsOn = type?.CheckPasswords ?? true;
        AutomationProperties.SetName(checks, "Check passwords");
        foreach (var field in type?.Fields ?? []) Add(field.Key, field.Label, field.Kind);
        if (type == null) Add(null, "", FieldType.Text);
        before = State();
        var add = Ui.Button("AddTypeField", "Add a field", () =>
        {
            var row = Add(null, "", FieldType.Text);
            list.UpdateLayout();
            row.Label.Focus(FocusState.Programmatic);
        });
        add.Margin = new Thickness(0, 4, 0, 12);
        var buttons = Ui.Row(Ui.Button("SaveType", "Save", save, accent: true), Ui.Button("CancelType", "Cancel", leave));
        buttons.Margin = new Thickness(0, 20, 0, 0);
        Content = Ui.Column(4,
            Ui.Section(type == null ? "New item type" : $"Edit “{type.Name}”"),
            name,
            Ui.Section("Fields"),
            Ui.Note("Removing a field here does not delete its values in existing items."),
            list, add,
            Ui.Card("Check passwords", "Watchtower reports weak, reused, old and breached passwords of this type. Switch it off for PINs and codes of physical devices.", checks),
            buttons);
        Loaded += (_, _) => name.Focus(FocusState.Programmatic);
    }

    public void Forget()
    {
        Content = null;
        rows.Clear();
        list.Children.Clear();
        name.Text = "";
    }

    private string State() => string.Join('\n', [name.Text, checks.IsOn, .. rows.Select(r => $"{r.Key}\t{r.Label.Text}\t{r.Kind.SelectedIndex}")]);

    private Row Add(string? key, string label, FieldType kind)
    {
        var text = new TextBox { Name = "TypeFieldName", Text = label, PlaceholderText = "Name of the field", IsSpellCheckEnabled = false, VerticalAlignment = VerticalAlignment.Center };
        var kinds = new ComboBox { Name = "TypeFieldKind", VerticalAlignment = VerticalAlignment.Center };
        FieldKinds.Fill(kinds, kind);
        Row row = null!;
        Button Icon(string id, string glyph, Action run)
        {
            var button = new Button { Name = id, Padding = new Thickness(8), Content = new FontIcon { Glyph = glyph, FontSize = 14 } };
            button.Click += (_, _) => run();
            return button;
        }
        var up = Icon("FieldUp", "\uE70E", () => Move(row, -1));
        var down = Icon("FieldDown", "\uE70D", () => Move(row, 1));
        var remove = Icon("FieldRemove", "\uE711", () =>
        {
            var at = rows.IndexOf(row);
            rows.Remove(row);
            Order();
            if (rows.Count > 0) rows[Math.Min(at, rows.Count - 1)].Label.Focus(FocusState.Programmatic);
        });
        var card = Ui.Card(text, Ui.Row(kinds, up, down, remove));
        row = new Row(key, text, kinds, up, down, card);
        rows.Add(row);
        void Name()
        {
            var called = text.Text.Trim() is { Length: > 0 } typed ? typed : "the new field";
            AutomationProperties.SetName(text, "Name of the field");
            AutomationProperties.SetName(kinds, $"Kind of {called}");
            foreach (var (button, what) in new[] { (up, "Move up"), (down, "Move down"), (remove, "Remove") })
            {
                AutomationProperties.SetName(button, $"{what}: {called}");
                ToolTipService.SetToolTip(button, what);
            }
        }
        text.TextChanged += (_, _) => Name();
        Name();
        Order();
        return row;
    }

    private void Move(Row row, int step)
    {
        var at = rows.IndexOf(row);
        rows.RemoveAt(at);
        rows.Insert(at + step, row);
        Order();
        list.UpdateLayout();
        var button = step < 0 ? row.Up : row.Down;
        (button.IsEnabled ? button : step < 0 ? row.Down : row.Up).Focus(FocusState.Programmatic);
    }

    private void Order()
    {
        list.Children.Clear();
        for (var i = 0; i < rows.Count; i++)
        {
            (rows[i].Up.IsEnabled, rows[i].Down.IsEnabled) = (i > 0, i < rows.Count - 1);
            list.Children.Add(rows[i].Card);
        }
    }

    /// <summary>A field that was added and left empty does not count.</summary>
    public TypeFieldSpec[] Fields() => [.. rows.Where(r => r.Key != null || r.Label.Text.Trim().Length > 0).Select(r => new TypeFieldSpec(r.Key, r.Label.Text.Trim(), FieldKinds.Of(r.Kind)))];

    public string? Problem()
    {
        if (TypeName.Length == 0)
        {
            name.Focus(FocusState.Programmatic);
            return "Enter a name for the item type.";
        }
        if (rows.Find(r => r.Key != null && r.Label.Text.Trim().Length == 0) is { } empty)
        {
            empty.Label.Focus(FocusState.Programmatic);
            return "Enter a name for the field, or remove it.";
        }
        return Fields().Length == 0 ? "Add at least one field." : null;
    }
}
