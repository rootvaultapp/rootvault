using Rootvault.Core;
using System.Runtime.InteropServices;
using Microsoft.UI;
using Microsoft.Windows.Storage.Pickers;

namespace Rootvault.App;

/// <summary>Windows' dialogs for a folder, a file or a printer. A lock closes them and drops the answer.</summary>
internal sealed partial class Files(nint window)
{
    private const uint CloseMessage = 0x0010; // WM_CLOSE

    private int closed;
    private bool open;

    private WindowId Id => Win32Interop.GetWindowIdFromWindow(window);

    public Task<string?> Folder() => Ask(async () => (await new FolderPicker(Id).PickSingleFolderAsync())?.Path);

    /// <param name="types">File name extensions with the dot; none for all files.</param>
    public Task<string?> Open(params string[] types) => Ask(async () =>
    {
        var picker = new FileOpenPicker(Id);
        foreach (var type in types.DefaultIfEmpty("*")) picker.FileTypeFilter.Add(type);
        return (await picker.PickSingleFileAsync())?.Path;
    });

    public Task<string?> Save(string name, string description, string type) => Ask(async () =>
    {
        var picker = new FileSavePicker(Id) { SuggestedFileName = Path.GetFileNameWithoutExtension(name), DefaultFileExtension = type };
        picker.FileTypeChoices.Add(description, [type]);
        return (await picker.PickSaveFileAsync())?.Path;
    });

    /// <summary>Windows' print dialog. It blocks the thread it runs on, so it gets one of its own.</summary>
    public Task<Printer?> ChoosePrinter(bool letter) => Ask(() =>
    {
        var answer = new TaskCompletionSource<Printer?>(TaskCreationOptions.RunContinuationsAsynchronously);
        var thread = new Thread(() =>
        {
            try
            {
                answer.SetResult(Printer.Choose(window, letter));
            }
            catch (Exception e)
            {
                answer.SetException(e);
            }
        }) { IsBackground = true };
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        return answer.Task;
    });

    /// <summary>Null when the user cancelled or the app locked.</summary>
    private async Task<T?> Ask<T>(Func<Task<T?>> show) where T : class
    {
        if (open) return null;
        open = true;
        var before = closed;
        try
        {
            var picked = await show();
            if (before == closed) return picked;
            (picked as IDisposable)?.Dispose();
            return null;
        }
        catch (COMException)
        {
            return null;
        }
        finally
        {
            // Windows' dialogs load parts of other programs into this process, which can undo it.
            Bridge.RenewHardening();
            open = false;
        }
    }

    public void Close()
    {
        closed++;
        if (open && GetLastActivePopup(window) is var dialog && dialog != window) PostMessageW(dialog, CloseMessage, 0, 0);
    }

    [LibraryImport("user32.dll")]
    private static partial nint GetLastActivePopup(nint window);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool PostMessageW(nint window, uint message, nuint wide, nint @long);
}
