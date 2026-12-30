using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Rootvault.Core;

namespace Rootvault.App;

/// <summary>
/// What the online check for data breaches found in the open vault. It stays in memory until the
/// vault is closed or locked, also while another page is on screen.
/// </summary>
internal sealed class Breaches
{
    public AuditGroup? Found { get; private set; }
    public bool Checking { get; private set; }
    /// <summary>What to say about the last check, once.</summary>
    public (string Text, bool Failed)? News { get; set; }

    public event Action? Changed;

    public async void Check(VaultWorker worker)
    {
        if (Checking) return;
        Checking = true;
        Changed?.Invoke();
        try
        {
            // Beside the other calls: the vault stays usable while the network is slow.
            Found = await worker.Aside(engine => engine.BreachCheck());
            var count = Found.Findings.Length;
            News = (count switch
            {
                0 => "No password was found in known breaches.",
                1 => "1 password was found in known breaches.",
                _ => $"{count} passwords were found in known breaches.",
            }, false);
        }
        catch (OperationCanceledException)
        {
        }
        catch (RvException e)
        {
            News = ($"The check for data breaches failed: {Errors.Text(e)}", true);
        }
        finally
        {
            Checking = false;
        }
        Changed?.Invoke();
    }
}

/// <summary>Watchtower (design.md §12): passwords and items that need attention.</summary>
internal sealed partial class WatchtowerPage : Sheet
{
    private const string Asks = "Online, with Have I Been Pwned: only the first 5 characters of each password's SHA-1 hash leave this computer.";

    private readonly VaultSync sync;
    private readonly Breaches breaches;
    private readonly Action<string, bool> show;
    private readonly TextBlock summary = Ui.Note(""), state = Ui.Note(Asks);
    private readonly Button check;
    private readonly StackPanel groups = Ui.Column(4);
    private uint passwords;
    private string? shown; // What is on the page, to leave it alone when nothing changed.
    private int load;

    /// <param name="show">Goes to an item (its id, and whether it is in the archive).</param>
    internal WatchtowerPage(VaultWorker worker, VaultSync sync, Dialogs dialogs, Breaches breaches, Action<string, bool> show) : base(worker, dialogs, "Watchtower")
    {
        (this.sync, this.breaches, this.show) = (sync, breaches, show);
        (summary.Name, state.Name) = ("WatchtowerSummary", "BreachState");
        check = Ui.Button("CheckBreaches", "Check…", Check, spoken: "Check for data breaches");
        check.IsEnabled = false;
        var online = Ui.Card(Ui.Column(2, Ui.Text("Check for data breaches"), state), check);
        online.Margin = new Thickness(0, 12, 0, 0);
        Body.Children.Add(summary);
        Body.Children.Add(online);
        Body.Children.Add(groups);
        sync.Changed += OnSync;
        breaches.Changed += OnBreaches;
        Loaded += async (_, _) =>
        {
            ShowNews();
            await Load();
        };
    }

    public override void Forget()
    {
        sync.Changed -= OnSync;
        breaches.Changed -= OnBreaches;
        base.Forget();
        groups.Children.Clear();
        shown = null;
    }

    private async void OnSync(bool ended) => await Load();

    private async void OnBreaches()
    {
        ShowNews();
        await Load();
    }

    private void ShowNews()
    {
        if (breaches.News is not { } news) return;
        breaches.News = null;
        Tell(news.Text, news.Failed ? InfoBarSeverity.Error : InfoBarSeverity.Success);
    }

    private async Task Load()
    {
        var current = ++load;
        if (await Try(engine => Tuple.Create(engine.Audit(), engine.FindItems("", new ItemFilterSpec(true, true, false, [], [], false)).Items, engine.Templates())) is not { } result || current != load) return;
        var (audit, items, types) = result;
        passwords = audit.Passwords;
        check.IsEnabled = !breaches.Checking && passwords > 0;
        check.Content = breaches.Checking ? "Checking…" : breaches.Found == null ? "Check…" : "Check again…";
        state.Text = breaches.Found == null ? Asks : $"Checked since you opened the vault. {Asks}";

        var archived = items.ToDictionary(i => i.Id, i => i.Archived);
        List<AuditGroup> found = [.. audit.Groups];
        if (breaches.Found is { } online)
        {
            // Items that went into the trash since, or whose type is left out now, are settled.
            var checks = types.Where(t => t.CheckPasswords).Select(t => t.Id).ToHashSet();
            var still = items.Where(i => checks.Contains(i.Template)).Select(i => i.Id).ToHashSet();
            var left = online.Findings.Where(f => still.Contains(f.Item)).ToArray();
            if (left.Length > 0) found.Insert(0, online with { Findings = left });
        }
        summary.Text = $"{Count(audit.Items, "item")} and {Count(audit.Passwords, "password")} checked on this computer. {(found.Count == 0 ? "Nothing to report." : "Select a finding to open its item.")}";

        var now = string.Join('\n', found.SelectMany(g => g.Findings.Select(f => $"{g.Title}\t{f.Item}\t{f.Title}\t{f.Detail}")));
        if (now == shown) return;
        shown = now;
        groups.Children.Clear();
        foreach (var group in found)
        {
            groups.Children.Add(Ui.Section($"{group.Title} ({group.Findings.Length})"));
            var advice = Ui.Note(group.Advice);
            advice.Margin = new Thickness(0, 0, 0, 4);
            groups.Children.Add(advice);
            groups.Children.Add(new FindingList([.. group.Findings.Select(f => new FindingRow(f with { Detail = Dates.Finding(f.Detail) }, () => show(f.Item, archived.GetValueOrDefault(f.Item))))]).Named(group.Title));
        }
    }

    private static string Count(uint count, string what) => count == 1 ? $"1 {what}" : $"{count} {what}s";

    private async void Check()
    {
        var text = $"Rootvault asks Have I Been Pwned about {Count(passwords, "password")}. It sends only the first 5 characters of each password's SHA-1 hash and compares the answers on this computer.";
        if (await Dialogs.Ask("Check for data breaches?", text, "Check") != true || Gone) return;
        Quiet();
        breaches.Check(Worker);
    }
}
