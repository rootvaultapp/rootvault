using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Rootvault.Core;

namespace Rootvault.App;

/// <summary>A page in one column with a message above it. Its content is made in code.</summary>
internal abstract partial class Sheet : UserControl, IPage
{
    private readonly InfoBar message = new() { Name = "Message", Margin = new Thickness(24, 12, 24, 0), MaxWidth = 720, HorizontalAlignment = HorizontalAlignment.Stretch };
    private readonly ProgressBar progress = new() { Name = "Progress", IsIndeterminate = true, Visibility = Visibility.Collapsed };
    private readonly ScrollViewer scroll;

    protected VaultWorker Worker { get; }
    protected Dialogs Dialogs { get; }
    protected StackPanel Body { get; } = new() { Spacing = 4 };

    /// <summary>The page was left or the app locked: do not show what still comes.</summary>
    protected bool Gone { get; private set; }

    protected Sheet(VaultWorker worker, Dialogs dialogs, string title)
    {
        (Worker, Dialogs) = (worker, dialogs);
        var heading = Ui.Text(title, "TitleTextBlockStyle");
        heading.Name = "PageTitle";
        AutomationProperties.SetHeadingLevel(heading, Microsoft.UI.Xaml.Automation.Peers.AutomationHeadingLevel.Level1);
        AutomationProperties.SetName(progress, "Working");
        var column = Ui.Column(4, heading, Body);
        (column.MaxWidth, column.Padding, column.HorizontalAlignment) = (720, new Thickness(24), HorizontalAlignment.Stretch);
        // The grid centers the column; a ScrollViewer places a child with a MaxWidth off center.
        scroll = new ScrollViewer { Content = new Grid { Children = { column } } };
        // Above the part that scrolls, so that it is seen from the end of a long form too.
        var frame = new Grid();
        foreach (var height in new[] { GridLength.Auto, GridLength.Auto, new GridLength(1, GridUnitType.Star) }) frame.RowDefinitions.Add(new RowDefinition { Height = height });
        Grid.SetRow(message, 1);
        Grid.SetRow(scroll, 2);
        frame.Children.Add(progress);
        frame.Children.Add(message);
        frame.Children.Add(scroll);
        Content = frame;
    }

    public virtual void Forget()
    {
        Gone = true;
        message.Message = "";
        Body.Children.Clear();
    }

    public virtual bool IsDirty => false;

    public virtual Task<bool> MayLeave() => Task.FromResult(true);

    protected void Busy(bool yes) => progress.Visibility = Ui.Shown(yes);

    protected void Tell(string text, InfoBarSeverity severity = InfoBarSeverity.Success)
    {
        if (Gone) return;
        // Closed first: screen readers read it when it opens.
        message.IsOpen = false;
        message.Severity = severity;
        message.Message = text;
        message.IsOpen = text.Length > 0;
    }

    protected void Fail(string text) => Tell(text, InfoBarSeverity.Error);

    protected void Quiet() => message.IsOpen = false;

    /// <summary>The user goes on with something else: an error of before says nothing about it.</summary>
    protected void QuietError()
    {
        if (message.Severity == InfoBarSeverity.Error) Quiet();
    }

    /// <summary>The result, or null after an error (which is shown) or a lock.</summary>
    protected async Task<T?> Try<T>(Func<Engine, T> job) where T : class
    {
        try
        {
            var result = await Worker.Run(job);
            return Gone ? null : result;
        }
        catch (OperationCanceledException)
        {
        }
        catch (RvException e)
        {
            Fail(Errors.Text(e));
        }
        return null;
    }

    protected async Task<bool> Do(Action<Engine> job) => await Try(engine =>
    {
        job(engine);
        return "";
    }) != null;

    /// <summary>For a dialog that stays open: the message when it did not work, else null.</summary>
    protected async Task<string?> Attempt(Action<Engine> job)
    {
        try
        {
            await Worker.Run(engine =>
            {
                job(engine);
                return true;
            });
        }
        catch (OperationCanceledException)
        {
        }
        catch (RvException e)
        {
            return Errors.Text(e);
        }
        return null;
    }
}
