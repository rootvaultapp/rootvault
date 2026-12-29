using Microsoft.UI.Xaml.Controls;
using Rootvault.Core;

namespace Rootvault.App;

/// <summary>One thing the Watchtower found, and the way to its item.</summary>
public sealed partial class FindingRow
{
    private readonly AuditFinding finding;
    private readonly Action open;

    internal FindingRow(AuditFinding finding, Action open) => (this.finding, this.open) = (finding, open);

    public string Title => finding.Title;
    public string Detail => finding.Detail;
    public string Spoken => finding.Detail.Length > 0 ? $"{finding.Title}, {finding.Detail}" : finding.Title;

    public void Open() => open();
}

/// <summary>The findings of one check, each a button that leads to the item.</summary>
public sealed partial class FindingList : UserControl
{
    internal FindingList(List<FindingRow> rows)
    {
        InitializeComponent();
        List.ItemsSource = rows;
    }
}
