using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Rootvault.Core;

namespace Rootvault.App;

/// <summary>The tags of the vault: add, rename, recolor and delete them, and show their items.</summary>
internal sealed partial class TagsPage : Sheet
{
    private readonly VaultSync sync;
    private readonly Action<string> show;
    private readonly Button add;
    private readonly TextBlock note = Ui.Note("");
    private readonly StackPanel list = Ui.Column(4);
    private TagView[]? shown;
    private bool writable;
    private int load;

    /// <param name="show">Goes to the items with this tag (its id).</param>
    internal TagsPage(VaultWorker worker, VaultSync sync, Dialogs dialogs, Action<string> show) : base(worker, dialogs, "Tags")
    {
        (this.sync, this.show) = (sync, show);
        add = Ui.Button("NewTag", "New tag…", Add, accent: true);
        note.Name = "TagsNote";
        add.Margin = new Thickness(0, 8, 0, 12);
        Body.Children.Add(note);
        Body.Children.Add(add);
        Body.Children.Add(list);
        sync.Changed += OnSync;
        Loaded += async (_, _) => await Load();
    }

    public override void Forget()
    {
        sync.Changed -= OnSync;
        base.Forget();
        list.Children.Clear();
        shown = null;
    }

    private async void OnSync(bool ended) => await Load();

    private async Task Load()
    {
        var current = ++load;
        if (await Try(engine => engine.Tags()) is not { } tags || current != load) return;
        var may = !sync.View.ReadOnly;
        if (shown != null && may == writable && shown.SequenceEqual(tags)) return;
        (shown, writable) = (tags, may);
        add.Visibility = Ui.Shown(may);
        note.Text = tags.Length == 0 ? "No tags yet. Add one here or in the form of an item." : "A tag looks the same on every device. When you rename or recolor it, all its items follow.";
        list.Children.Clear();
        foreach (var tag in tags) list.Children.Add(Card(tag));
    }

    private Grid Card(TagView tag)
    {
        var count = Ui.Note(tag.Items == 1 ? "1 item" : $"{tag.Items} items");
        count.VerticalAlignment = VerticalAlignment.Center;
        var actions = Ui.Row(Ui.Button("ShowTag", "Show items", () => show(tag.Id), spoken: $"Show the items with the tag {tag.Name}"));
        if (writable)
        {
            actions.Children.Add(Ui.Button("EditTag", "Edit…", () => Edit(tag), spoken: $"Edit the tag {tag.Name}"));
            actions.Children.Add(Ui.Button("DeleteTag", "Delete…", () => Delete(tag), spoken: $"Delete the tag {tag.Name}"));
        }
        var row = new Flow { Gap = 10, VerticalAlignment = VerticalAlignment.Center };
        row.Children.Add(new TagChip(tag.Name, tag.Color, large: true));
        row.Children.Add(count);
        var card = Ui.Card(row, actions);
        card.Tag = tag.Id;
        return card;
    }

    private async void Add()
    {
        if (await Try(engine => engine.NextTagColor()) is not { } color) return;
        string? id = null;
        if (await TagDialog.Ask(Dialogs, "New tag", "", color, "Add", (name, picked) => Save(null, name, engine => id = engine.AddTag(name, picked)))) await Changed(id);
    }

    private async void Edit(TagView tag)
    {
        if (await TagDialog.Ask(Dialogs, "Edit the tag", tag.Name, tag.Color, "Save", (name, color) => Save(tag, name, engine => engine.UpdateTag(tag.Id, name, color)))) await Changed(tag.Id);
    }

    /// <summary>The message when that is not possible, else null.</summary>
    private Task<string?> Save(TagView? tag, string name, Action<Engine> job) =>
        (TagDialog.Problem(name, shown?.Where(t => t.Id != tag?.Id).Select(t => t.Name) ?? [])) is { } wrong ? Task.FromResult<string?>(wrong) : Attempt(job);

    private async void Delete(TagView tag)
    {
        var text = tag.Items switch
        {
            0 => "No item has it.",
            1 => "One item loses this tag. The item itself stays.",
            var n => $"{n} items lose this tag. The items themselves stay.",
        };
        if (await Dialogs.Ask($"Delete the tag “{tag.Name}”?", text, "Delete", danger: true) != true || Gone) return;
        if (await Do(engine => engine.RemoveTag(tag.Id))) await Changed(null);
    }

    /// <summary>Show the change at once and bring it to the store.</summary>
    private async Task Changed(string? id)
    {
        if (await Try(engine => engine.LocalView()) is not { } view) return;
        Quiet();
        sync.Update(view);
        sync.Start();
        await Load();
        // The button the dialog came from was drawn again.
        var card = list.Children.OfType<Grid>().FirstOrDefault(c => c.Tag as string == id);
        var button = card?.Children.OfType<StackPanel>().SelectMany(p => p.Children.OfType<Button>()).FirstOrDefault(b => b.Name == "EditTag") ?? add;
        list.UpdateLayout();
        button.Focus(FocusState.Programmatic);
    }
}
