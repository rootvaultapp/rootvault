using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Controls;

namespace Rootvault.App;

/// <summary>The parts the pages made in code are put together from. Names become automation ids.</summary>
internal static class Ui
{
    public static TextBlock Text(string text, string? style = null)
    {
        // Never as markup: names come from other devices and from the store.
        var block = new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap };
        if (style != null) block.Style = (Style)Application.Current.Resources[style];
        block.TextWrapping = TextWrapping.Wrap;
        return block;
    }

    public static TextBlock Note(string text) => Text(text, "Note");

    public static TextBlock Section(string text) => Text(text, "Section");

    /// <summary>Screen readers read it when it changes, see <see cref="Announce"/>.</summary>
    public static TextBlock Live(TextBlock text)
    {
        AutomationProperties.SetLiveSetting(text, AutomationLiveSetting.Polite);
        return text;
    }

    public static void Announce(TextBlock text) =>
        FrameworkElementAutomationPeer.CreatePeerForElement(text)?.RaiseAutomationEvent(AutomationEvents.LiveRegionChanged);

    /// <param name="spoken">What screen readers say, where the text alone does not tell which one it is.</param>
    public static Button Button(string name, string text, Action click, bool accent = false, string? spoken = null)
    {
        var button = new Button { Name = name, Content = text };
        if (accent) button.Style = (Style)Application.Current.Resources["AccentButtonStyle"];
        if (spoken != null) AutomationProperties.SetName(button, spoken);
        button.Click += (_, _) => click();
        return button;
    }

    public static StackPanel Column(double spacing, params UIElement[] children) => Fill(new StackPanel { Spacing = spacing }, children);

    /// <summary>Next to each other.</summary>
    public static StackPanel Row(params UIElement[] children) => Fill(new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 }, children);

    private static StackPanel Fill(StackPanel panel, UIElement[] children)
    {
        foreach (var child in children) panel.Children.Add(child);
        return panel;
    }

    /// <summary>A frame with something on the left and, if given, something to click on the right.</summary>
    public static Grid Card(UIElement content, FrameworkElement? action = null)
    {
        var card = new Grid { Style = (Style)Application.Current.Resources["Card"] };
        card.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        card.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        card.Children.Add(content);
        if (action != null)
        {
            action.VerticalAlignment = VerticalAlignment.Center;
            Grid.SetColumn(action, 1);
            card.Children.Add(action);
        }
        return card;
    }

    /// <summary>A card with a title and a smaller line below.</summary>
    public static Grid Card(string title, string detail, FrameworkElement? action = null)
    {
        var text = Column(2, Text(title));
        if (detail.Length > 0) text.Children.Add(Note(detail));
        text.VerticalAlignment = VerticalAlignment.Center;
        return Card(text, action);
    }

    public static Visibility Shown(bool yes) => yes ? Visibility.Visible : Visibility.Collapsed;
}

/// <summary>What the window has to know about the page it shows.</summary>
internal interface IPage
{
    /// <summary>For the lock and for leaving: nothing of the vault and no typed secret may stay.</summary>
    void Forget();

    /// <summary>There is something the user would lose by leaving.</summary>
    bool IsDirty => false;

    /// <summary>Ask when there is something to lose.</summary>
    Task<bool> MayLeave() => Task.FromResult(true);

    /// <summary>Show a message on the page.</summary>
    void Tell(string text, InfoBarSeverity severity = InfoBarSeverity.Success, bool stays = false);
}

internal static class Naming
{
    /// <summary>What screen readers call an element whose content is more than a text.</summary>
    public static T Named<T>(this T element, string name) where T : FrameworkElement
    {
        AutomationProperties.SetName(element, name);
        return element;
    }
}

/// <summary>What the user has to know about the two ways to protect and open this computer.</summary>
internal static class Protection
{
    public const string Tpm = "The TPM is a chip of this computer. Bound to it, a copy of Rootvault's data is useless on another computer, and the chip blocks trying one unlock secret after another. What you unlock with stays the same.";
    public const string WayBack = "If the TPM breaks or is cleared, this computer cannot open its vaults any more. Then pair it again from another device, or use a paper backup.";
    public const string Hello = "The Windows PIN, your face or your finger then opens Rootvault on this computer. Anyone who knows the Windows PIN can open it too.";
}
