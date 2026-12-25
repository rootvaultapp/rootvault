using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Rootvault.Core;

namespace Rootvault.App;

/// <summary>The part of the settings for the browser extension.</summary>
internal sealed partial class BrowserSettings : UserControl
{
    private readonly BrowserConnection connection;
    private readonly Dialogs dialogs;
    private readonly TextBlock status = Ui.Live(Ui.Note(""));
    private readonly StackPanel browsers = Ui.Column(4);
    private readonly StackPanel keys = Ui.Column(4);
    private readonly TextBox key = new() { Name = "BrowserKey", Header = "Registry key", PlaceholderText = @"HKCU\Software\MyBrowser\NativeMessagingHosts", IsSpellCheckEnabled = false, IsTextPredictionEnabled = false };
    private readonly TextBlock keyResult = Ui.Live(Ui.Note(""));
    private string shown = "";
    private int load;

    /// <param name="turn">Saves the choice and applies it.</param>
    internal BrowserSettings(BrowserConnection connection, Dialogs dialogs, bool on, Action<bool> turn)
    {
        (this.connection, this.dialogs) = (connection, dialogs);
        (status.Name, keyResult.Name) = ("BrowserStatus", "BrowserKeyResult");
        var toggle = new ToggleSwitch { Name = "BrowserExtension", IsOn = on, MinWidth = 0, OnContent = "", OffContent = "" }.Named("Browser extension");
        toggle.Toggled += (_, _) => turn(toggle.IsOn);
        var text = Ui.Column(2, Ui.Text("Browser extension"), status);
        text.VerticalAlignment = VerticalAlignment.Center;

        var add = Ui.Button("AddBrowserKey", "Add", AddKey, spoken: "Add the registry key");
        add.VerticalAlignment = VerticalAlignment.Bottom;
        var row = new Grid { ColumnSpacing = 8 };
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        Grid.SetColumn(add, 1);
        row.Children.Add(key);
        row.Children.Add(add);
        var others = new Expander
        {
            Name = "OtherBrowsers",
            Header = "Other Chromium-based browsers",
            HorizontalAlignment = HorizontalAlignment.Stretch,
            HorizontalContentAlignment = HorizontalAlignment.Stretch,
            Content = Ui.Column(8,
                Ui.Note("Firefox, Chrome, Edge, Brave, Vivaldi, Chromium and most browsers built from them are set up by themselves. A Chromium-based browser that is not looks for Rootvault in a registry key of its own. Add that key here."),
                row, keyResult, keys),
        };

        Content = Ui.Column(4,
            Ui.Section("Browser extension"),
            Ui.Note("Lets the Rootvault extension in your browsers fill and save logins of the open vault. You allow each browser once; it gets a login only when you pick it there."),
            Ui.Card(text, toggle),
            browsers,
            others);
        Loaded += async (_, _) =>
        {
            connection.Changed += OnChanged;
            OnChanged();
            await Load();
        };
        Unloaded += (_, _) => connection.Changed -= OnChanged;
    }

    private async void OnChanged()
    {
        var now = connection.On ? connection.Status : "Off.";
        // Empty while it is being switched on: the line stays until there is something to say.
        if (now.Length > 0 && now != status.Text)
        {
            var before = status.Text;
            status.Text = now;
            status.Style = (Style)Application.Current.Resources[connection.Failed ? "Problem" : "Note"];
            if (before.Length > 0) Ui.Announce(status);
        }
        await Load();
    }

    private async Task Load()
    {
        var current = ++load;
        var (allowed, added) = await connection.Ask(link => (link.Browsers(), link.Keys()));
        if (current != load) return;
        var now = $"{string.Join('\n', allowed.Select(b => $"{b.Id} {b.Added} {b.Name}"))}\n\n{string.Join('\n', added)}";
        if (now == shown) return;
        shown = now;
        browsers.Children.Clear();
        foreach (var browser in allowed)
        {
            var remove = Ui.Button("RemoveBrowser", "Remove…", () => Remove(browser), spoken: $"Remove {browser.Name}");
            browsers.Children.Add(Ui.Card(browser.Name, $"Allowed {Times.Text(browser.Added * 1000)}", remove));
        }
        keys.Children.Clear();
        foreach (var known in added)
        {
            keys.Children.Add(Ui.Card(Ui.Text(known), Ui.Button("RemoveBrowserKey", "Remove", () => RemoveKey(known), spoken: $"Remove {known}")));
        }
    }

    private async void Remove(AllowedBrowser browser)
    {
        if (await dialogs.Ask($"Remove “{browser.Name}”?", "It cannot ask for logins any more until you allow it again.", "Remove", danger: true) != true) return;
        try
        {
            await connection.Ask(link =>
            {
                link.Forget(browser.Id);
                return true;
            });
        }
        catch (RvException e)
        {
            status.Text = Errors.Text(e);
            Ui.Announce(status);
        }
        await Load();
    }

    private async void AddKey()
    {
        var typed = key.Text;
        var active = connection.On;
        try
        {
            keyResult.Text = await connection.Ask(link => link.AddKey(typed, active));
            key.Text = "";
        }
        catch (RvException e)
        {
            keyResult.Text = Errors.Text(e);
        }
        Ui.Announce(keyResult);
        await Load();
    }

    private async void RemoveKey(string known)
    {
        try
        {
            await connection.Ask(link =>
            {
                link.RemoveKey(known);
                return true;
            });
            keyResult.Text = "";
        }
        catch (RvException e)
        {
            keyResult.Text = Errors.Text(e);
            Ui.Announce(keyResult);
        }
        key.Focus(FocusState.Programmatic);
        await Load();
    }
}
