using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Rootvault.Core;

namespace Rootvault.App;

/// <summary>The earlier values of an item's title and fields.</summary>
internal sealed partial class HistoryView : UserControl
{
    private readonly VaultWorker worker;
    private readonly string id;
    private readonly Func<string, string, string?> copy;
    private readonly bool writable;
    private readonly HashSet<string> dates;
    private readonly List<FieldList> lists = [];
    private bool busy;

    internal event Action? Leaving;
    /// <summary>An earlier value is the current one again; the text says so.</summary>
    internal event Action<string>? Restored;

    /// <param name="dates">The keys of the fields that hold a date.</param>
    /// <param name="writable">False for a read-only vault and in the trash: any edit takes an item out of it.</param>
    internal HistoryView(VaultWorker worker, string id, string title, ItemHistory[] history, HashSet<string> dates, bool writable, bool trashed, Func<string, string, string?> copy)
    {
        (this.worker, this.id, this.copy, this.dates, this.writable) = (worker, id, copy, dates, writable && !trashed);
        InitializeComponent();
        Heading.Text = $"History of {title}";
        if (trashed) Remark.Text = "The values this item had before, newest first. Restore the item from the trash to use one again.";
        foreach (var group in history)
        {
            Groups.Children.Add(new TextBlock { Text = group.Label, Style = (Style)Application.Current.Resources["Section"] });
            var list = new FieldList();
            AutomationProperties.SetName(list, group.Label);
            list.Show(group.Entries.Select(entry => Row(group, entry)));
            lists.Add(list);
            Groups.Children.Add(list);
        }
        Loaded += (_, _) => BackButton.Focus(FocusState.Programmatic);
    }

    internal void Forget()
    {
        foreach (var list in lists) list.Show([]);
        lists.Clear();
        Groups.Children.Clear();
        Heading.Text = Message.Message = "";
    }

    private FieldRow Row(ItemHistory group, ItemVersion entry)
    {
        var time = Times.Text(entry.Time);
        var label = entry.Current ? $"Current · {time}" : entry.Lost ? $"{time} · lost against a change on another device at the same time" : time;
        var value = entry.Removed ? "(removed)" : entry.Sensitive ? null : entry.Value ?? "";
        var kind = !entry.Removed && group.Key is { } key && dates.Contains(key) ? FieldType.Date : FieldType.Text;
        return new FieldRow(entry.Version, label, kind, value, row => Fetch(group.Key, row), (_, secret) => Copy(group.Label, secret), $"{group.Label} from {time}")
        {
            Missing = entry.Removed || value is "",
            Extra = writable && !entry.Current ? ("Use again", () => PutBack(group, entry)) : null,
        };
    }

    private async Task<string?> Fetch(string? key, FieldRow row)
    {
        if (key == null) return null;
        var value = await Try(e => e.ItemHistoryValue(id, key, row.Key));
        if (lists.Any(l => l.Rows.Contains(row))) return value;
        SecretText.Wipe(value);
        return null;
    }

    private async void PutBack(ItemHistory group, ItemVersion entry)
    {
        if (busy) return;
        busy = true;
        var done = await Try(e =>
        {
            e.PutBack(id, group.Key, entry.Version);
            return "";
        });
        busy = false;
        if (done != null) Restored?.Invoke($"{group.Label}: the earlier value is back.");
    }

    private void Copy(string what, string value)
    {
        if (copy(what, value) is { } done) Show(InfoBarSeverity.Success, done);
        else Show(InfoBarSeverity.Error, "Another program is using the clipboard. Try again.");
    }

    private void OnBack(object sender, RoutedEventArgs e) => Leaving?.Invoke();

    private void OnBackKey(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs args)
    {
        args.Handled = true;
        Leaving?.Invoke();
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

    private void Show(InfoBarSeverity severity, string text)
    {
        Message.IsOpen = false;
        Message.Severity = severity;
        Message.Message = text;
        Message.IsOpen = true;
    }
}
