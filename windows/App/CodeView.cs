using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Rootvault.Core;

namespace Rootvault.App;

/// <summary>
/// The code two devices compare: nine emoji and 15 letters that say the same. Screen readers
/// get the emoji by name.
/// </summary>
internal sealed partial class CodeView : UserControl
{
    internal CodeView(PairingCode code)
    {
        var names = code.Emojis.Select(EmojiNames.Of).ToArray();
        var grid = new Grid { Name = "CodeGrid", RowSpacing = 4, ColumnSpacing = 4, HorizontalAlignment = HorizontalAlignment.Left, Padding = new Thickness(4), CornerRadius = new CornerRadius(8) };
        // Light in the dark theme too: some emoji are nearly black (ant, plug, glasses).
        grid.Background = new SolidColorBrush(Windows.UI.Color.FromArgb(255, 0xF3, 0xF3, 0xF3));
        for (var i = 0; i < 3; i++)
        {
            grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(56) });
        }
        for (var i = 0; i < code.Emojis.Length; i++)
        {
            var cell = new TextBlock { Text = code.Emojis[i], FontSize = 32, Foreground = new SolidColorBrush(Microsoft.UI.Colors.Black), HorizontalAlignment = HorizontalAlignment.Center };
            AutomationProperties.SetName(cell, names[i]);
            AutomationProperties.SetAutomationId(cell, $"Emoji{i + 1}");
            AutomationProperties.SetPositionInSet(cell, i + 1);
            AutomationProperties.SetSizeOfSet(cell, code.Emojis.Length);
            Grid.SetRow(cell, i / 3);
            Grid.SetColumn(cell, i % 3);
            grid.Children.Add(cell);
        }
        var letters = new TextBlock { Name = "CodeLetters", Text = code.Letters, FontFamily = new("Consolas"), IsTextSelectionEnabled = true };
        AutomationProperties.SetName(letters, $"The same as letters: {string.Join(' ', code.Letters.AsEnumerable())}");
        Content = Ui.Column(8, grid, letters);
        Margin = new Thickness(0, 8, 0, 8);
        // One stop for the keyboard that reads the whole code, row by row.
        IsTabStop = true;
        UseSystemFocusVisuals = true;
        AutomationProperties.SetName(this, "Code: " + string.Join("; ", names.Chunk(3).Select(row => string.Join(", ", row))));
        AutomationProperties.SetAutomationId(this, "Code");
    }
}
