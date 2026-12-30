using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Rootvault.Core;
using Windows.System;
using Windows.UI.ViewManagement;
using DispatcherQueueTimer = Microsoft.UI.Dispatching.DispatcherQueueTimer;

namespace Rootvault.App;

public sealed partial class ItemRow(ItemSummary item, TagView[] tags)
{
    public string Id => item.Id;
    public string Title => item.Title;
    public string Subtitle => (item.Subtitle.Length > 0 ? item.Subtitle : item.TemplateName) + (item.Trashed ? " · in the trash" : item.Archived ? " · in the archive" : "");

    // Not public: the XAML compiler cannot handle the records of the core.
    internal TagView[] Tags => tags;

    /// <summary>What screen readers say for the row.</summary>
    public override string ToString() => $"{Title}, {Subtitle}{(tags.Length == 0 ? "" : $", {(tags.Length == 1 ? "tag" : "tags")}: {string.Join(", ", tags.Select(t => t.Name))}")}";

    internal bool LooksLike(ItemRow other) => Id == other.Id && Title == other.Title && Subtitle == other.Subtitle
        && tags.Select(t => (t.Name, t.Color)).SequenceEqual(other.Tags.Select(t => (t.Name, t.Color)));
}

/// <summary>
/// The open vault: search and items on the left, the selected item on the right. The item form
/// and an item's history take the place of both.
/// </summary>
internal sealed partial class VaultPage : UserControl, IPage
{
    private static readonly ItemFilterSpec Active = new(true, false, false, [], [], false);

    private readonly VaultWorker worker;
    private readonly VaultSync sync;
    private readonly Dialogs dialogs;
    private readonly Files files;
    private readonly Func<string, string, string?> copy;
    private readonly Action newType;
    private readonly DispatcherQueueTimer seconds;
    private ItemFilterSpec filter = Active;
    private FilterChoices choices = new([], []);
    private FoundItems? found;
    private int search;
    private string? shown;
    private ItemDetail? item;
    private ulong? mark; // Of the item on screen, see Engine::item_mark.
    private bool filling;
    private bool opening;
    private bool asked; // The user waits for this sync.
    private bool jumping; // Another page chose the item.

    internal string VaultName => sync.View.Name;

    /// <param name="security">Goes to where alerts are settled.</param>
    /// <param name="devices">Goes to where devices are approved.</param>
    /// <param name="newType">Goes to the form for a new item type.</param>
    internal VaultPage(VaultWorker worker, VaultSync sync, Dialogs dialogs, Files files, Func<string, string, string?> copy, Action security, Action devices, Action newType)
    {
        (this.worker, this.sync, this.dialogs, this.files, this.copy, this.newType) = (worker, sync, dialogs, files, copy, newType);
        InitializeComponent();
        ShowAlerts.Click += (_, _) => security();
        ShowRequests.Click += (_, _) => devices();
        seconds = DispatcherQueue.CreateTimer();
        seconds.Interval = TimeSpan.FromSeconds(1);
        seconds.Tick += OnTick;
        AddKey(VirtualKey.F, VirtualKeyModifiers.Control, () => Search.Focus(FocusState.Keyboard));
        AddKey(VirtualKey.F, VirtualKeyModifiers.Control | VirtualKeyModifiers.Shift, () => FilterFlyout.ShowAt(FilterButton));
        AddKey(VirtualKey.N, VirtualKeyModifiers.Control, () => OpenNew("login"));
        AddKey(VirtualKey.E, VirtualKeyModifiers.Control, Edit);
        AddKey(VirtualKey.H, VirtualKeyModifiers.Control, OpenHistory);
        AddKey(VirtualKey.F5, VirtualKeyModifiers.None, SyncNow);
        AddKey(VirtualKey.B, VirtualKeyModifiers.Control, () => CopyField("user name", f => f.Key is "username" or "email"));
        AddKey(VirtualKey.C, VirtualKeyModifiers.Control | VirtualKeyModifiers.Shift, () => CopyField("password", f => f.Key == "password"));
        AddKey(VirtualKey.T, VirtualKeyModifiers.Control, () => CopyField("one-time code", f => f.Kind == FieldType.Totp));
        AddKey(VirtualKey.U, VirtualKeyModifiers.Control, OpenFirstPage);
        KeyboardAcceleratorPlacementMode = KeyboardAcceleratorPlacementMode.Hidden;
        sync.Changed += OnSyncChanged;
        ShowState();
        Loaded += async (_, _) =>
        {
            if (Layer.Content == null) Search.Focus(FocusState.Programmatic);
            await Find();
            await Renew();
            if (!jumping) return;
            jumping = false;
            if (Items.SelectedItem is not { } row) return;
            Items.ScrollIntoView(row);
            FocusItem();
        };
        Unloaded += (_, _) => HideSecrets();
    }

    private bool Writable => !sync.View.ReadOnly;

    /// <summary>The page's keys rest while something else is open over the list.</summary>
    private void AddKey(VirtualKey key, VirtualKeyModifiers modifiers, Action run)
    {
        var accelerator = new KeyboardAccelerator { Key = key, Modifiers = modifiers };
        accelerator.Invoked += (_, args) =>
        {
            if (Layer.Content != null || dialogs.IsOpen) return;
            args.Handled = true;
            run();
        };
        KeyboardAccelerators.Add(accelerator);
    }

    // ---- sync and warnings

    private void OnSync(object sender, RoutedEventArgs e) => SyncNow();

    private void SyncNow()
    {
        asked = true;
        sync.Start(asked: true);
    }

    private async void OnSyncChanged(bool ended)
    {
        ShowState();
        if (!ended) return;
        if (asked)
        {
            asked = false;
            Announce(SyncText);
        }
        if (Layer.Content != null) return; // The list is filled again when the form closes.
        await Find();
        await Renew();
    }

    private void ShowState()
    {
        var view = sync.View;
        var warning = Alert(view);
        // Set only what is new: screen readers read an InfoBar when it opens.
        if (Warning.Message != warning.Text)
        {
            Warning.IsOpen = false;
            Warning.Title = warning.Title;
            Warning.Message = warning.Text;
            ShowAlerts.Visibility = Shown(view.Alerts.Length > 0);
            Warning.IsOpen = warning.Text.Length > 0;
        }
        var waiting = view.PendingRequests switch
        {
            0 => "",
            1 => "A device waits for your approval.",
            var n => $"{n} devices wait for your approval.",
        };
        if (Requests.Message != waiting)
        {
            Requests.IsOpen = false;
            Requests.Message = waiting;
            Requests.IsOpen = waiting.Length > 0;
        }

        var kept = view.Unsynced ? " Your changes are saved on this computer and wait for the upload." : " You see the copy on this computer.";
        var before = SyncText.Text;
        SyncText.Text = sync switch
        {
            { ShowsRunning: true } => "Syncing…",
            { Problem: not null, Offline: true } => $"Offline: the vault's store cannot be reached.{kept}",
            { Problem: { } problem } => $"Sync failed: {problem.TrimEnd('.')}.{kept}",
            { Done: { } done } when !view.Unsynced => $"Synced {(done.Date == DateTime.Today ? $"at {done:t}" : $"on {Dates.Moment(done)}")}",
            _ => view.Unsynced ? "Changes wait for the upload." : "Not synced yet.",
        };
        var failed = sync.Problem != null && !sync.ShowsRunning;
        // A style, not a brush: it follows a change of the theme while the app runs.
        SyncText.Style = (Style)Application.Current.Resources[failed && !sync.Offline ? "Problem" : "Note"];
        ToolTipService.SetToolTip(SyncText, failed ? sync.Problem : null);
        SyncIcon.Glyph = failed ? "\uE7BA" : "\uE895";
        SyncIcon.Visibility = Shown(!sync.ShowsRunning);
        SyncRing.Visibility = Shown(sync.ShowsRunning);
        SyncRing.IsActive = sync.ShowsRunning;
        if (failed && SyncText.Text != before && !before.StartsWith("Syncing", StringComparison.Ordinal)) Announce(SyncText);

        NewButton.IsEnabled = Writable;
        ShowActions();
    }

    private static (string Title, string Text) Alert(VaultView view)
    {
        if (view.Status == VaultStatus.Revoked) return ("Removed from the vault", "This computer was removed from the vault. Its copy is read-only.");
        if (view.Alerts.Length > 0)
        {
            var text = string.Join("\n", view.Alerts.Select(a => a.Message));
            if (view.Alerts.Any(a => a.Kind == AlertKind.Fork)) text += "\nTwo devices changed the list of devices at the same time.";
            if (view.ReadOnly) text += "\nThe vault is read-only until this is settled under Security.";
            return (view.Alerts.Length == 1 ? "Security alert" : $"{view.Alerts.Length} security alerts", text);
        }
        if (view.NeedsUpdate) return ("Update needed", "A newer version of Rootvault changed this vault. Update Rootvault to edit it here.");
        return view.ReadOnly ? ("Read-only", "This vault cannot be changed here.") : ("", "");
    }

    // ---- the list

    private async void OnSearch(AutoSuggestBox sender, AutoSuggestBoxTextChangedEventArgs args) => await Find();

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

    private void OnListKey(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key != VirtualKey.Delete || item == null || !Writable) return;
        e.Handled = true;
        if (item.TrashNote == null) OnTrash(sender, e);
        else OnPurge(sender, e);
    }

    private async Task Find()
    {
        var current = ++search;
        var query = Search.Text;
        var wanted = filter;
        if (await Try(engine => Tuple.Create(engine.FindItems(query, wanted), engine.FilterChoices(), engine.ItemTags())) is not { } result || current != search) return;
        (found, choices, var tagged) = result;
        // A tag or type that is gone would hide everything without a way to pick it off.
        var tags = wanted.Tags.Where(id => choices.Tags.Any(t => t.Id == id)).ToArray();
        var types = wanted.Types.Where(id => choices.Types.Any(t => t.Id == id)).ToArray();
        if (tags.Length < wanted.Tags.Length || types.Length < wanted.Types.Length)
        {
            await SetFilter(wanted with { Tags = tags, Types = types });
            return;
        }
        ShowFilter();

        var rows = found.Items.Select(i => new ItemRow(i, TagsOf(i.Id, tagged, choices.Tags))).ToList();
        filling = true;
        // A list that is the same stays, with its place and the focus: a sync comes every 30 seconds.
        if (Items.ItemsSource is not List<ItemRow> old || old.Count != rows.Count || !old.Zip(rows).All(p => p.First.LooksLike(p.Second)))
        {
            var focused = Items.FocusState != FocusState.Unfocused || (XamlRoot is { } root && FocusManager.GetFocusedElement(root) is ListViewItem);
            Items.ItemsSource = rows;
            if (focused) Items.Focus(FocusState.Programmatic);
        }
        else
        {
            rows = old;
        }
        Items.SelectedItem = rows.Find(r => r.Id == shown);
        filling = false;
        if (Items.SelectedItem == null) ClearItem();

        Empty.Visibility = Shown(rows.Count == 0);
        if (rows.Count > 0) return;
        string[] elsewhere = [.. new[]
        {
            (found.ElsewhereActive, "outside of the archive and the trash"),
            (found.ElsewhereArchived, "in the archive"),
            (found.ElsewhereTrash, "in the trash"),
        }.Where(x => x.Item1 > 0).Select(x => $"{x.Item1} {x.Item2}")];
        var everything = query.Length == 0 && IsDefault(filter);
        ShowElsewhere.Visibility = Shown(elsewhere.Length > 0);
        Nothing.Text = elsewhere.Length > 0 ? $"Nothing found here, but {string.Join(" and ", elsewhere)}." : everything ? "This vault is empty." : "Nothing found.";
        Announce(Nothing);
    }

    /// <summary>With their colors, which an item does not tell.</summary>
    private static TagView[] TagsOf(string item, Dictionary<string, string[]> tagged, TagView[] all) =>
        tagged.TryGetValue(item, out var ids) ? [.. ids.Select(id => Array.Find(all, t => t.Id == id)).OfType<TagView>()] : [];

    private async void OnShowElsewhere(object sender, RoutedEventArgs e)
    {
        if (found == null) return;
        Search.Focus(FocusState.Programmatic); // The button goes away.
        await SetFilter(filter with
        {
            Active = filter.Active || found.ElsewhereActive > 0,
            Archived = filter.Archived || found.ElsewhereArchived > 0,
            Trash = filter.Trash || found.ElsewhereTrash > 0,
        });
    }

    // ---- filters

    private static bool IsDefault(ItemFilterSpec f) => f is { Active: true, Archived: false, Trash: false, Tags.Length: 0, Types.Length: 0 };

    /// <summary>All items with a tag, for the page of the tags.</summary>
    internal void ShowTag(string id)
    {
        Search.Text = "";
        filter = Active with { Archived = true, Tags = [id] };
    }

    /// <summary>One item, for the pages that lead to it. The page goes on screen right after this.</summary>
    internal void ShowItem(string id, bool archived)
    {
        ClearItem();
        (shown, mark, jumping) = (id, null, true);
        Message.IsOpen = false;
        Search.Text = "";
        filter = Active with { Archived = archived };
    }

    private Task SetFilter(ItemFilterSpec changed)
    {
        filter = changed;
        return Find();
    }

    private void OnFilterOpening(object sender, object e)
    {
        (ShowActive.IsChecked, ShowArchive.IsChecked, ShowTrash.IsChecked) = (filter.Active, filter.Archived, filter.Trash);
        TagMode.SelectedIndex = filter.AllTags ? 1 : 0;
        FillChoices(TagChoices, choices.Tags.Select(t => (t.Id, t.Name, (FrameworkElement)new TagChip(t.Name, t.Color))), filter.Tags, picked => filter with { Tags = picked });
        FillChoices(TypeChoices, choices.Types.Select(t => (t.Id, t.Name, (FrameworkElement)Ui.Text(t.Name))), filter.Types, picked => filter with { Types = picked });
        TagFilter.Visibility = Shown(choices.Tags.Length > 0);
        TypeFilter.Visibility = Shown(choices.Types.Length > 0);
    }

    private void FillChoices(StackPanel panel, IEnumerable<(string Id, string Name, FrameworkElement Look)> all, string[] picked, Func<string[], ItemFilterSpec> change)
    {
        panel.Children.Clear();
        foreach (var (id, name, look) in all)
        {
            var box = new CheckBox { Content = look, Tag = id, IsChecked = picked.Contains(id) };
            AutomationProperties.SetName(box, name);
            box.Click += async (_, _) => await SetFilter(change([.. panel.Children.OfType<CheckBox>().Where(b => b.IsChecked == true).Select(b => (string)b.Tag)]));
            panel.Children.Add(box);
        }
    }

    private void OnFilterClosed(object sender, object e)
    {
        TagChoices.Children.Clear();
        TypeChoices.Children.Clear();
    }

    private async void OnFilterState(object sender, RoutedEventArgs e) =>
        await SetFilter(filter with { Active = ShowActive.IsChecked == true, Archived = ShowArchive.IsChecked == true, Trash = ShowTrash.IsChecked == true });

    private async void OnTagMode(object sender, SelectionChangedEventArgs e)
    {
        var all = TagMode.SelectedIndex == 1;
        if (TagMode.SelectedIndex >= 0 && all != filter.AllTags) await SetFilter(filter with { AllTags = all });
    }

    private async void OnResetFilter(object sender, RoutedEventArgs e)
    {
        FilterFlyout.Hide();
        Search.Focus(FocusState.Programmatic); // The link goes away.
        await SetFilter(Active);
    }

    private void ShowFilter()
    {
        FilterSummary.Visibility = Shown(!IsDefault(filter));
        string[] states = [.. new[] { (filter.Active, "Active"), (filter.Archived, "Archive"), (filter.Trash, "Trash") }.Where(s => s.Item1).Select(s => s.Item2)];
        string[] parts =
        [
            states.Length is 0 or 3 ? "Everything" : string.Join(", ", states),
            string.Join(" or ", choices.Types.Where(t => filter.Types.Contains(t.Id)).Select(t => t.Name)),
        ];
        FilterTags.Tags = [.. choices.Tags.Where(t => filter.Tags.Contains(t.Id))];
        var tagged = FilterTags.Tags.Length switch
        {
            0 => "",
            1 => ", with the tag",
            _ => filter.AllTags ? ", with all of these tags" : ", with any of these tags",
        };
        FilterText.Text = $"Showing: {string.Join(" · ", parts.Where(p => p.Length > 0))}{tagged}";
    }

    // ---- the item

    private async void OnSelect(object sender, SelectionChangedEventArgs e)
    {
        if (filling) return;
        Message.IsOpen = false;
        if (Items.SelectedItem is ItemRow row) await Open(row.Id);
        else ClearItem();
    }

    private async Task Open(string id)
    {
        shown = id;
        if (await Try(engine => Tuple.Create(engine.Item(id), engine.ItemMark(id), engine.ItemTags(), engine.Tags())) is not { } result || shown != id) return;
        var same = item?.Id == id;
        (item, mark, var tagged, var tags) = result;
        ItemTitle.Text = item.Title;
        ItemTags.Tags = TagsOf(id, tagged, tags);
        ItemKind.Text = string.Join(" · ", new[]
        {
            item.TemplateName,
            item.Archived ? "in the archive" : "",
            item.TrashNote == null ? "" : $"in the trash, deleted for good {item.TrashNote}",
        }.Where(s => s.Length > 0));
        Fields.Show(item.Fields.Select(f => new FieldRow(f.Key, f.Label, f.Kind, f.Sensitive ? null : f.Value ?? "", Fetch, CopyValue) { Extra = PageOf(f) is { } page ? ("Open", () => OpenPage(page)) : null }));
        ShowActions();
        if (!same) Scroller.ChangeView(null, 0, null, true);
        Detail.Visibility = Visibility.Visible;
        Hint.Visibility = Visibility.Collapsed;
    }

    /// <summary>Draw the item again if a sync or a change here made it different.</summary>
    private async Task Renew()
    {
        if (shown is not { } id) return;
        if (await Try(engine => Tuple.Create(engine.ItemMark(id))) is not { } now || shown != id || now.Item1 == mark) return;
        if (now.Item1 == null) ClearItem();
        else await Open(id);
    }

    private void ShowActions()
    {
        if (item == null) return;
        var trashed = item.TrashNote != null;
        EditButton.Visibility = ArchiveButton.Visibility = TrashButton.Visibility = Shown(Writable && !trashed);
        RestoreButton.Visibility = PurgeButton.Visibility = Shown(Writable && trashed);
        HistoryButton.Visibility = Shown(item.HasHistory);
        ArchiveButton.Label = item.Archived ? "Unarchive" : "Archive";
        Conflict.IsOpen = item.Conflict;
        ConflictSeen.Visibility = Shown(Writable && !trashed);
        FitCommands();
    }

    private void OnCommandsSize(object sender, SizeChangedEventArgs e) => FitCommands();

    /// <summary>
    /// Only icons when there is no room for the texts (a small window, large text). The bar would
    /// hide buttons instead, without a sign that there are more.
    /// </summary>
    private void FitCommands()
    {
        var scale = new UISettings().TextScaleFactor;
        // Icon and margins, and a generous width for each letter.
        var needed = Commands.PrimaryCommands.OfType<AppBarButton>().Where(b => b.Visibility == Visibility.Visible).Sum(b => 44 + 7 * scale * b.Label.Length);
        Commands.DefaultLabelPosition = needed <= Commands.ActualWidth ? CommandBarDefaultLabelPosition.Right : CommandBarDefaultLabelPosition.Collapsed;
    }

    /// <summary>A secret's value, or the current code of a one-time password; null when that failed.</summary>
    private async Task<string?> Fetch(FieldRow field)
    {
        if (shown is not { } id) return null;
        string? value;
        if (field.Kind == FieldType.Totp)
        {
            var code = await Try(engine => engine.Totp(id, field.Key));
            field.SetTime(code?.SecondsLeft ?? 0);
            value = code?.Code;
        }
        else
        {
            value = await Try(engine => engine.FieldValue(id, field.Key));
        }
        if (Fields.Rows.Contains(field))
        {
            if (field.Kind == FieldType.Totp) seconds.Start();
            return value;
        }
        // Another item is on screen by now.
        SecretText.Wipe(value);
        return null;
    }

    private void OnSecond()
    {
        var codes = Fields.Rows.Where(f => f.Kind == FieldType.Totp && f.IsRevealed).ToList();
        if (codes.Count == 0) seconds.Stop();
        foreach (var code in codes) code.Tick();
    }

    private void CopyField(string what, Func<FieldRow, bool> which)
    {
        if (item == null) return;
        if (Fields.Rows.FirstOrDefault(which) is { } field) field.Copy();
        else Show(InfoBarSeverity.Informational, $"This item has no {what}.");
    }

    private void CopyValue(string what, string value)
    {
        if (copy(what, value) is { } done) Show(InfoBarSeverity.Success, done);
        else Show(InfoBarSeverity.Error, "Another program is using the clipboard. Try again.");
    }

    private static Uri? PageOf(FieldView field) => field is { Kind: FieldType.Url, Value: { } value } ? WebAddress.Page(value) : null;

    private void OpenFirstPage()
    {
        if (item == null) return;
        if (item.Fields.Select(PageOf).FirstOrDefault(p => p != null) is { } page) OpenPage(page);
        else Show(InfoBarSeverity.Informational, "This item has no web address.");
    }

    private async void OpenPage(Uri page)
    {
        if (!await Launcher.LaunchUriAsync(page) && item != null) Show(InfoBarSeverity.Error, "Windows could not open the browser.");
    }

    private void OnTick(DispatcherQueueTimer sender, object args) => OnSecond();

    private void HideSecrets() => Fields.HideSecrets();

    // ---- changes

    /// <summary>Change something in the vault, show the result and bring it to the store.</summary>
    private async Task<bool> Change(Action<Engine> job, string done)
    {
        var view = await Try(engine =>
        {
            job(engine);
            return engine.LocalView();
        });
        if (view == null) return false;
        await Changed(view);
        if (done.Length > 0) Show(InfoBarSeverity.Success, done);
        return true;
    }

    private async Task Changed(VaultView view)
    {
        sync.Update(view);
        sync.Start();
        await Find();
        await Renew();
    }

    /// <summary>A browser saved something in the vault.</summary>
    internal async void OnChangedOutside()
    {
        if (await Try(engine => engine.LocalView()) is not { } view) return;
        sync.Update(view);
        sync.Start();
        if (Layer.Content != null) return; // The list is filled again when the form closes.
        await Find();
        await Renew();
    }

    private async void OnArchive(object sender, RoutedEventArgs e)
    {
        if (item is not { Id: var id, Archived: var archived }) return;
        if (await Change(engine => engine.SetArchived(id, !archived), archived ? "Taken out of the archive." : "Moved to the archive.")) FocusList();
    }

    private async void OnTrash(object sender, RoutedEventArgs e)
    {
        if (item is not { Id: var id }) return;
        if (await Change(engine => engine.DeleteItem(id), "Moved to the trash. Show it with the filter “Trash” to restore it within 30 days.")) FocusList();
    }

    private async void OnRestore(object sender, RoutedEventArgs e)
    {
        if (item is not { Id: var id }) return;
        if (await Change(engine => engine.RestoreItem(id), "Restored.")) FocusList();
    }

    private async void OnPurge(object sender, RoutedEventArgs e)
    {
        if (item is not { Id: var id, Title: var title }) return;
        if (await dialogs.Ask($"Delete “{title}” for good?", "The item and its earlier values disappear on every device. This cannot be undone.", "Delete", danger: true) != true) return;
        if (await Change(engine => engine.PurgeItem(id), "Deleted for good.")) FocusList();
    }

    private async void OnConflictSeen(object sender, RoutedEventArgs e)
    {
        if (item is { Id: var id }) await Change(engine => engine.AckConflict(id), "");
    }

    /// <summary>The button that was pressed may be gone together with the item.</summary>
    private void FocusList()
    {
        if (Items.Items.Count > 0) Items.Focus(FocusState.Programmatic);
        else Search.Focus(FocusState.Programmatic);
    }

    // ---- the form and the history

    private async void OnNewOpening(object sender, object e)
    {
        NewMenu.Items.Clear();
        foreach (var type in await Try(engine => engine.Templates()) ?? [])
        {
            var choice = new MenuFlyoutItem { Text = type.Name };
            choice.Click += (_, _) => OpenNew(type.Id);
            NewMenu.Items.Add(choice);
        }
        NewMenu.Items.Add(new MenuFlyoutSeparator());
        var another = new MenuFlyoutItem { Text = "New item type…" };
        another.Click += (_, _) => newType();
        NewMenu.Items.Add(another);
    }

    internal void OpenNew(string typeId) => OpenForm(engine =>
    {
        var type = engine.Templates().First(t => t.Id == typeId);
        return new ItemForm(null, type, type.Id, type.Name, null, engine.Tags());
    });

    private void OnEdit(object sender, RoutedEventArgs e) => Edit();

    private void Edit()
    {
        if (item is not { TrashNote: null } edited) return;
        OpenForm(engine =>
        {
            var type = Array.Find(engine.Templates(), t => t.Id == edited.Template);
            var opening = engine.ItemForEdit(edited.Id);
            return new ItemForm(edited.Id, type, edited.Template, edited.TemplateName, opening, opening.Tags);
        });
    }

    private async void OpenForm(Func<Engine, ItemForm> read)
    {
        if (opening || !Writable) return;
        opening = true;
        var form = await Try(read);
        opening = false;
        if (form == null) return;
        var editor = new ItemEditor(worker, dialogs, files, form, copy);
        editor.Leaving += async () =>
        {
            if (!await MayLeave()) return;
            FocusItem();
            // Tags can be changed from within the form.
            await Find();
            await Renew();
        };
        editor.Changed += () => sync.Start();
        editor.Saved += async id =>
        {
            CloseLayer();
            if (form.Item == null)
            {
                // The new item has to be in the list to stay on screen.
                shown = id;
                Search.Text = "";
                filter = Active;
            }
            if (await Try(engine => engine.LocalView()) is not { } view) return;
            await Changed(view);
            if (form.Item == null) await Open(id);
            Items.ScrollIntoView(Items.SelectedItem);
            Show(InfoBarSeverity.Success, "Saved.");
            FocusItem();
        };
        ShowLayer(editor);
    }

    private void OnHistory(object sender, RoutedEventArgs e) => OpenHistory();

    private async void OpenHistory()
    {
        if (opening || item is not { HasHistory: true } of) return;
        opening = true;
        var history = await Try(engine => engine.ItemHistory(of.Id));
        opening = false;
        if (history == null) return;
        var view = new HistoryView(worker, of.Id, of.Title, history, [.. of.Fields.Where(f => f.Kind == FieldType.Date).Select(f => f.Key)], Writable, of.TrashNote != null, copy);
        view.Leaving += async () =>
        {
            CloseLayer();
            FocusItem();
            await Find();
            await Renew();
        };
        view.Restored += async done =>
        {
            CloseLayer();
            FocusItem();
            await Change(_ => { }, done);
        };
        ShowLayer(view);
    }

    private void ShowLayer(UserControl view)
    {
        HideSecrets();
        Message.IsOpen = false;
        Layer.Content = view;
        Layer.Visibility = Visibility.Visible;
        Browser.Visibility = Visibility.Collapsed;
    }

    internal void CloseLayer()
    {
        (Layer.Content as ItemEditor)?.Forget();
        (Layer.Content as HistoryView)?.Forget();
        Layer.Content = null;
        Layer.Visibility = Visibility.Collapsed;
        Browser.Visibility = Visibility.Visible;
    }

    private void FocusItem()
    {
        if (item != null && EditButton.Visibility == Visibility.Visible) EditButton.Focus(FocusState.Programmatic);
        else FocusList();
    }

    /// <summary>There is a form with changes that are not saved.</summary>
    public bool IsDirty => Layer.Content is ItemEditor { IsDirty: true };

    /// <summary>
    /// Close the form or the history to go somewhere else. Asks when there are changes; false
    /// means to stay.
    /// </summary>
    public async Task<bool> MayLeave()
    {
        if (Layer.Content is ItemEditor { IsDirty: true } editor)
        {
            var save = await dialogs.Ask("Save the changes?", "You changed this item and did not save it yet.", "Save", "Don't save");
            // Null also when it was locked meanwhile.
            if (save == null || !ReferenceEquals(Layer.Content, editor)) return false;
            if (save == true) return await editor.Save();
        }
        CloseLayer();
        return true;
    }

    // ---- the lock, calls and messages

    /// <summary>For the lock: nothing of the vault may stay in the page, also when it is not on screen.</summary>
    public void Forget()
    {
        search++; // Discards a search that is still running.
        sync.Changed -= OnSyncChanged;
        seconds.Tick -= OnTick; // The garbage collector cannot see that only the page itself needs the timer.
        FilterFlyout.Hide();
        NewMenu.Hide();
        CloseLayer();
        ClearItem();
        Items.ItemsSource = null;
        OnFilterClosed(this, this);
        FilterTags.Tags = [];
        (found, choices) = (null, new([], []));
        Search.Text = Nothing.Text = FilterText.Text = SyncText.Text = Message.Message = Warning.Message = Requests.Message = "";
    }

    /// <summary>What opening the vault had to say.</summary>
    internal void Tell(string notice) => Show(InfoBarSeverity.Informational, notice);

    private void ClearItem()
    {
        shown = null;
        item = null;
        seconds.Stop();
        Fields.Show([]);
        ItemTitle.Text = ItemKind.Text = "";
        ItemTags.Tags = [];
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
        // Closed first: screen readers read a message when it opens.
        Message.IsOpen = false;
        Message.Severity = severity;
        Message.Message = text;
        Message.IsOpen = true;
    }

    private static void Announce(TextBlock text) =>
        FrameworkElementAutomationPeer.CreatePeerForElement(text)?.RaiseAutomationEvent(AutomationEvents.LiveRegionChanged);

    private static Visibility Shown(bool yes) => yes ? Visibility.Visible : Visibility.Collapsed;
}
