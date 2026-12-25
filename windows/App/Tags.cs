using Microsoft.UI;
using Microsoft.UI.System;
using Microsoft.UI.Text;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Shapes;
using Rootvault.Core;
using Windows.Foundation;
using Color = Windows.UI.Color;

namespace Rootvault.App;

/// <summary>The name of a tag on its color. With high contrast it has the colors of the system.</summary>
internal sealed partial class TagChip : Grid
{
    private static ThemeSettings? theme;
    private readonly TextBlock text = new() { VerticalAlignment = VerticalAlignment.Center, FontWeight = FontWeights.SemiBold };
    private readonly Color color;

    /// <summary>Once, before the first chip.</summary>
    public static void Follow(WindowId window) => theme = ThemeSettings.CreateForWindowId(window);

    /// <param name="large">For the place where the tags stand out: larger, and a long name wraps.</param>
    public TagChip(string name, string color, bool large = false)
    {
        this.color = TagColors.Of(color);
        text.Text = name;
        text.FontSize = large ? 14 : 12;
        text.TextWrapping = large ? TextWrapping.Wrap : TextWrapping.NoWrap;
        text.TextTrimming = TextTrimming.CharacterEllipsis;
        text.IsTextTrimmedChanged += (_, _) => ToolTipService.SetToolTip(this, text.IsTextTrimmed ? name : null);
        AutomationProperties.SetName(text, $"Tag: {name}");
        Padding = large ? new Thickness(12, 4, 12, 5) : new Thickness(8, 1, 8, 2);
        CornerRadius = new CornerRadius(large ? 14 : 10);
        BorderThickness = new Thickness(1);
        VerticalAlignment = VerticalAlignment.Center;
        HorizontalAlignment = HorizontalAlignment.Left;
        Children.Add(text);
        Paint();
        Loaded += (_, _) =>
        {
            Paint();
            if (theme != null) theme.Changed += OnTheme;
        };
        Unloaded += (_, _) => { if (theme != null) theme.Changed -= OnTheme; };
    }

    private void OnTheme(ThemeSettings sender, object args) => DispatcherQueue.TryEnqueue(Paint);

    private void Paint()
    {
        if (theme?.HighContrast == true)
        {
            Background = System("SystemColorWindowColorBrush");
            BorderBrush = text.Foreground = System("SystemColorWindowTextColorBrush");
            return;
        }
        var on = TagColors.TextOn(color);
        Background = new SolidColorBrush(color);
        text.Foreground = new SolidColorBrush(on);
        // So that a color like the page's still has an edge.
        BorderBrush = new SolidColorBrush(Color.FromArgb(64, on.R, on.G, on.B));
    }

    private static Brush System(string name) => (Brush)Application.Current.Resources[name];
}

/// <summary>Puts its children next to each other and goes on in the next line when one is full.</summary>
public partial class Flow : Panel
{
    public double Gap { get; set; } = 6;

    protected override Size MeasureOverride(Size availableSize)
    {
        foreach (var child in Children) child.Measure(new Size(availableSize.Width, double.PositiveInfinity));
        return Place(availableSize.Width, null);
    }

    protected override Size ArrangeOverride(Size finalSize)
    {
        Place(finalSize.Width, (child, where) => child.Arrange(where));
        return finalSize;
    }

    private Size Place(double width, Action<UIElement, Rect>? arrange)
    {
        double y = 0, widest = 0;
        for (var first = 0; first < Children.Count;)
        {
            // As many as fit, but one at least.
            double x = 0, height = 0;
            var next = first;
            for (; next < Children.Count; next++)
            {
                var size = Children[next].DesiredSize;
                // Rounding must not break a line that fitted when it was measured.
                if (next > first && x + size.Width > width + 0.5) break;
                x += size.Width + Gap;
                height = Math.Max(height, size.Height);
            }
            x = 0;
            for (; first < next; first++)
            {
                var size = Children[first].DesiredSize;
                arrange?.Invoke(Children[first], new Rect(x, y, Math.Min(size.Width, Math.Max(0, width)), height));
                x += size.Width + Gap;
            }
            widest = Math.Max(widest, x - Gap);
            y += height + Gap;
        }
        return new Size(Math.Min(widest, width), Math.Max(0, y - Gap));
    }
}

/// <summary>The tags of an item.</summary>
public sealed partial class TagChips : Flow
{
    private TagView[] tags = [];

    /// <summary>See <see cref="TagChip"/>.</summary>
    public bool Large { get; set; }

    /// <summary>For the template of the list.</summary>
    public ItemRow? Row
    {
        get => null;
        set => Tags = value?.Tags ?? [];
    }

    internal TagView[] Tags
    {
        get => tags;
        set
        {
            if (tags.SequenceEqual(value)) return;
            tags = value;
            Children.Clear();
            foreach (var tag in tags) Children.Add(new TagChip(tag.Name, tag.Color, Large));
            Visibility = Ui.Shown(tags.Length > 0);
        }
    }

    public TagChips() => Visibility = Visibility.Collapsed;

    /// <summary>A group with a name for screen readers, where it has one; in the list the row says the tags.</summary>
    protected override AutomationPeer? OnCreateAutomationPeer() =>
        AutomationProperties.GetName(this).Length > 0 ? new FrameworkElementAutomationPeer(this) : base.OnCreateAutomationPeer();
}

/// <summary>Choose a color: one of the palette, each with its name, or any other.</summary>
internal sealed partial class TagColorChooser : UserControl
{
    private readonly RadioButtons choices = new() { Name = "TagColors", MaxColumns = 3 };
    private readonly ColorPicker own = new()
    {
        Name = "OwnColor",
        IsAlphaEnabled = false,
        IsColorPreviewVisible = false,
        IsColorChannelTextInputVisible = false,
        IsHexInputVisible = true,
        Visibility = Visibility.Collapsed,
        HorizontalAlignment = HorizontalAlignment.Left,
    };

    /// <summary>Another color was picked.</summary>
    public event Action? Changed;

    public TagColorChooser(string color)
    {
        foreach (var known in TagColors.Palette)
        {
            var text = Ui.Row(Dot(known.Color), Ui.Text(known.Label));
            choices.Items.Add(new RadioButton { Content = text, MinWidth = 100 }.Named(known.Label));
        }
        choices.Items.Add(new RadioButton { Content = Ui.Text("Custom"), MinWidth = 100 }.Named("Custom color"));
        own.Color = TagColors.Of(color);
        var picked = Array.FindIndex(TagColors.Palette, c => c.Name == color);
        choices.SelectedIndex = picked >= 0 ? picked : TagColors.Palette.Length;
        own.Visibility = Ui.Shown(picked < 0);
        choices.SelectionChanged += (_, _) =>
        {
            var index = choices.SelectedIndex;
            if (index < 0) return; // Between two choices.
            own.Visibility = Ui.Shown(index == TagColors.Palette.Length);
            // The own color starts from the one that was picked last.
            if (index < TagColors.Palette.Length) own.Color = TagColors.Palette[index].Color;
            Changed?.Invoke();
        };
        own.ColorChanged += (_, _) => { if (own.Visibility == Visibility.Visible) Changed?.Invoke(); };
        // Not the header of the choices: in a dialog it keeps the color of the light theme.
        AutomationProperties.SetName(choices, "Color");
        Content = Ui.Column(8, Ui.Text("Color"), choices, own);
    }

    /// <summary>A name of the palette or #rrggbb.</summary>
    public string Value => choices.SelectedIndex is >= 0 and var i && i < TagColors.Palette.Length ? TagColors.Palette[i].Name : TagColors.Hex(own.Color);

    /// <summary>What to call a color in words.</summary>
    public static string Label(string color) => TagColors.Palette.FirstOrDefault(c => c.Name == color).Label ?? color;

    public static Ellipse Dot(Color color) => new()
    {
        Width = 16,
        Height = 16,
        VerticalAlignment = VerticalAlignment.Center,
        Fill = new SolidColorBrush(color),
        Stroke = new SolidColorBrush(Color.FromArgb(96, 128, 128, 128)),
    };
}

/// <summary>The form for one tag.</summary>
internal static class TagDialog
{
    /// <summary>
    /// Ask for the name and the color and stay open until <paramref name="save"/> took them. It
    /// returns the message for the user when it did not.
    /// </summary>
    public static Task<bool> Ask(Dialogs dialogs, string title, string name, string color, string yes, Func<string, string, Task<string?>> save)
    {
        var box = new TextBox { Name = "TagNameBox", Header = "Name", Text = name, IsSpellCheckEnabled = false, IsTextPredictionEnabled = false };
        box.Loaded += (_, _) => box.SelectAll();
        var chooser = new TagColorChooser(color);
        var preview = new ContentControl { IsTabStop = false };
        void Draw() => preview.Content = box.Text.Trim() is { Length: > 0 } typed ? new TagChip(typed, chooser.Value, large: true) : null;
        box.TextChanged += (_, _) => Draw();
        chooser.Changed += Draw;
        Draw();
        // A height of its own, so that nothing moves when the name is empty.
        var frame = new Grid { MinHeight = 32, Children = { preview } };
        return dialogs.AskForm(title, Ui.Column(12, box, frame, chooser), yes, () => save(box.Text.Trim(), chooser.Value));
    }

    /// <summary>What is wrong with a name, by the rules of the core; null when it is fine.</summary>
    public static string? Problem(string name, IEnumerable<string> others) =>
        others.Any(o => string.Equals(o, name, StringComparison.OrdinalIgnoreCase)) ? $"There is already a tag named “{name}”."
        : name.Length == 0 || name.Contains(',') || name.EnumerateRunes().Count() > 40 ? "Tag names have 1 to 40 characters and no commas." : null;
}
