using Microsoft.UI.Xaml.Controls;

namespace Rootvault.App;

/// <summary>Values one below the other, each with its buttons.</summary>
public sealed partial class FieldList : UserControl
{
    private List<FieldRow> rows = [];

    public FieldList() => InitializeComponent();

    internal IReadOnlyList<FieldRow> Rows => rows;

    /// <summary>Show other rows; the secrets of the old ones go.</summary>
    internal void Show(IEnumerable<FieldRow> values)
    {
        HideSecrets();
        rows = [.. values];
        List.ItemsSource = rows;
    }

    internal void HideSecrets()
    {
        foreach (var row in rows) row.SetRevealed(null);
    }
}
