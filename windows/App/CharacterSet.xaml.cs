using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;

namespace Rootvault.App;

/// <summary>Whether the generator uses a set of characters, and how many of them.</summary>
public sealed partial class CharacterSet : UserControl
{
    public CharacterSet() => InitializeComponent();

    public event EventHandler? Changed;

    public string Label
    {
        get => Caption.Text;
        set
        {
            Caption.Text = value;
            AutomationProperties.SetName(Mode, value);
            AutomationProperties.SetName(Count, $"Number of: {value}");
        }
    }

    internal bool IsOn => Mode.SelectedIndex > 0;

    /// <summary>How many exactly; null: at least one.</summary>
    internal uint? Exactly => Mode.SelectedIndex == 2 ? (uint)Count.Value : null;

    internal void Set(bool on, uint? exactly)
    {
        if (exactly is { } count) Count.Value = count;
        Mode.SelectedIndex = !on ? 0 : exactly == null ? 1 : 2;
    }

    private void OnMode(object sender, SelectionChangedEventArgs e)
    {
        // Called by InitializeComponent too, before everything is there.
        if (Count == null) return;
        Count.Visibility = Mode.SelectedIndex == 2 ? Visibility.Visible : Visibility.Collapsed;
        Changed?.Invoke(this, EventArgs.Empty);
    }

    private void OnCount(NumberBox sender, NumberBoxValueChangedEventArgs args)
    {
        if (SettingsPage.Number(sender, args) != null) Changed?.Invoke(this, EventArgs.Empty);
    }
}
