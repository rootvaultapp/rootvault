using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Rootvault.Core;

namespace Rootvault.App;

/// <summary>The part of the settings for new versions.</summary>
internal sealed partial class UpdateSettings : UserControl
{
    private readonly Updater updater;
    private readonly Action install;
    private readonly TextBlock status = Ui.Live(Ui.Note(""));
    private readonly Button check;
    private readonly StackPanel news = Ui.Column(4);
    private ProgressBar bar = new();
    private TextBlock received = new();
    private readonly DispatcherQueueTimer timer;
    private string shown = "";

    /// <param name="install">Install what is downloaded.</param>
    /// <param name="tell">Shows a problem on the page.</param>
    internal UpdateSettings(Updater updater, Action install, Action<string> tell)
    {
        this.updater = updater;
        this.install = install;
        status.Name = "UpdateStatus";
        check = Ui.Button("CheckUpdates", "Check now", () => _ = updater.Check(), spoken: "Check for updates now");
        timer = DispatcherQueue.CreateTimer();
        timer.Interval = TimeSpan.FromMilliseconds(200);
        timer.Tick += (_, _) => ShowProgress();

        var version = Ui.Column(2, Ui.Text($"Version {Installation.Version.Number}"), status);
        version.VerticalAlignment = VerticalAlignment.Center;
        var page = Ui.Column(4, Ui.Section("Updates"));
        Content = page;
        if (!updater.CanUpdate)
        {
            status.Text = !Installation.IsInstalled
                ? "This copy was not put here by the installer, so it does not look for new versions and does not replace itself. Get a new one the way you got this one."
                : "This build cannot update itself: it does not know the key that new versions are signed with.";
            page.Children.Add(Ui.Card(version));
            return;
        }
        var toggle = new ToggleSwitch { Name = "AutomaticUpdates", IsOn = updater.Automatic, MinWidth = 0, OnContent = "", OffContent = "" }.Named("Look for new versions once a day");
        toggle.Toggled += (_, _) => { if (updater.SetAutomatic(toggle.IsOn) is { } problem) tell(problem); };
        page.Children.Add(Ui.Card(version, check));
        page.Children.Add(news);
        page.Children.Add(Ui.Card("Look for new versions once a day", "While Rootvault runs. The server sees your IP address and the time. Rootvault sends it nothing else: no identifier, not which version you have, nothing about how you use it. Nothing is installed without you.", toggle));
        Loaded += (_, _) =>
        {
            updater.Changed += Show;
            Show();
        };
        Unloaded += (_, _) =>
        {
            updater.Changed -= Show;
            timer.Stop();
        };
    }

    private void Show()
    {
        var before = status.Text;
        status.Text = Status();
        status.Style = (Style)Application.Current.Resources[updater.Problem.Length > 0 ? "Problem" : "Note"];
        if (before.Length > 0 && before != status.Text) Ui.Announce(status);
        check.IsEnabled = !updater.Checking && updater.Download == null && !updater.IsReady;

        // Rebuilt only when something else is to be shown: the button may have the focus.
        var state = $"{updater.Known?.Build} {updater.Download != null} {updater.IsReady}";
        if (state != shown)
        {
            shown = state;
            news.Children.Clear();
            if (updater.Known is { } update) news.Children.Add(News(update));
        }
        if (updater.Download != null) timer.Start();
        else timer.Stop();
        ShowProgress();
    }

    private string Status()
    {
        if (updater.Checking) return "Asking the server…";
        var last = updater.Checked is { } time ? $"Last checked {Dates.Moment(time)}." : "Not checked yet.";
        if (updater.Problem.Length > 0) return $"{updater.Problem} {last}";
        if (!updater.Published) return updater.Checked == null ? "There is no update information on the server yet." : $"There is no update information on the server at the moment. {last}";
        // A server that hides new versions looks like one that has none. Only the date can tell.
        if (updater.Checked is { } old && DateTime.Now - old > TimeSpan.FromDays(14)) return $"{last} That is a while ago, so there may be a newer version.";
        return updater.Known == null && updater.Checked != null ? $"This is the newest version. {last}" : last;
    }

    private Grid News(Update update)
    {
        updater.Seen(update);
        var text = Ui.Column(8, Ui.Column(2,
            Named(Ui.Text($"Rootvault {update.Version}"), "UpdateVersion"),
            Ui.Note($"From {Dates.Show(DateOnly.FromDateTime(Times.Local(update.Published)))}, {update.Size / 1e6:0} MB")));
        if (update.Changes.Length > 0) text.Children.Add(Named(Ui.Text(Changes(update, int.MaxValue)), "UpdateChanges"));
        if (updater.Download != null)
        {
            bar = new ProgressBar { Name = "UpdateProgress" }.Named("Download");
            received = Named(Ui.Note(""), "UpdateReceived");
            received.VerticalAlignment = VerticalAlignment.Center;
            text.Children.Add(bar);
            text.Children.Add(Ui.Row(Ui.Button("StopUpdate", "Stop", updater.Stop, spoken: "Stop the download"), received));
        }
        else if (!update.Fits)
        {
            text.Children.Add(Ui.Note("It needs a newer version of Windows than this computer has."));
        }
        else
        {
            text.Children.Add(Ui.Note("Rootvault closes for the installation and starts again, locked."));
            text.Children.Add(updater.IsReady ? Ui.Button("InstallUpdate", "Install now", install, accent: true) : Ui.Button("GetUpdate", "Download and install", () => _ = updater.Get(), accent: true));
        }
        return Ui.Card(text);
    }

    private static TextBlock Named(TextBlock text, string name)
    {
        text.Name = name;
        return text;
    }

    /// <summary>A line each.</summary>
    internal static string Changes(Update update, int most)
    {
        var lines = update.Changes.Take(most).Select(c => $"• {c}");
        return string.Join('\n', update.Changes.Length > most ? lines.Append($"• and {update.Changes.Length - most} more") : lines);
    }

    private void ShowProgress()
    {
        if (updater is not { Download: { } download, Known: { } update }) return;
        var done = download.Received();
        bar.Value = 100.0 * done / update.Size;
        bar.IsIndeterminate = done == 0;
        received.Text = $"{done / 1e6:0} of {update.Size / 1e6:0} MB";
    }
}
