using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Rootvault.Core;

namespace Rootvault.App;

/// <summary>
/// This computer asked to join a vault. Through the storage it shows the code and looks whether
/// another device approved; with files it writes the request and reads the answer. The request
/// stays when the user goes elsewhere or locks.
/// </summary>
internal sealed partial class JoinView : Sheet
{
    private const int MaxFile = 1 << 20;

    private readonly bool file;
    private readonly Files files;
    private readonly Action<Joined> joined;
    private readonly Action given;
    private readonly TextBlock state = Ui.Live(Ui.Note(""));
    private readonly Button save, open, accept;
    private readonly StackPanel answer = Ui.Column(12);
    private StoreForm? store;
    private byte[]? signin;
    private bool busy;

    /// <param name="given">The user cancelled the request, and it is gone.</param>
    internal JoinView(VaultWorker worker, Dialogs dialogs, Files files, Opened.Joining join, Action<Joined> joined, Action given, Action back)
        : base(worker, dialogs, join.File ? "Join with files" : "Waiting for approval")
    {
        (file, this.files, this.joined, this.given) = (join.File, files, joined, given);
        state.Name = "JoinState";
        save = Ui.Button("SaveRequest", "Save the request file…", SaveRequest);
        open = Ui.Button("OpenSignin", "Open the sign-in file…", OpenSignin);
        accept = Ui.Button("CheckSignin", "Continue", CheckSignin, accent: true);
        if (file) Body.Children.Add(Ui.Text("1. Save the request file and bring it to a device that already uses the vault. There, open Devices and choose “Approve a request file”. It must show exactly this code:"));
        else Body.Children.Add(Ui.Text(join.Code == null
            ? "This computer was approved and is waiting for its first copy of the vault."
            : "On a device that already uses this vault, open Devices and approve this computer. Check that it shows exactly this code:"));
        if (join.Code != null) Body.Children.Add(new CodeView(join.Code));
        if (file)
        {
            Body.Children.Add(save);
            var second = Ui.Text("2. The other device makes a sign-in file. Bring it back here and open it.");
            second.Margin = new Thickness(0, 20, 0, 8);
            Body.Children.Add(second);
            Body.Children.Add(open);
            answer.Margin = new Thickness(0, 20, 0, 0);
            Body.Children.Add(answer);
        }
        Body.Children.Add(state);
        var note = Ui.Note("The request stays when you go to another page or lock Rootvault: open the vault again to go on.");
        note.Margin = new Thickness(0, 20, 0, 8);
        Body.Children.Add(note);
        Body.Children.Add(Ui.Row(Ui.Button("BackToVaults", "Back to the vaults", back), Ui.Button("CancelJoin", "Cancel the request…", Cancel)));
        Loaded += (_, _) =>
        {
            if (file) save.Focus(FocusState.Programmatic);
            else _ = Wait();
        };
    }

    public override void Forget()
    {
        store?.Forget();
        signin = null;
        base.Forget();
    }

    private void Say(string text)
    {
        if (Gone || state.Text == text) return;
        state.Text = text;
        Ui.Announce(state);
    }

    private async Task Wait()
    {
        while (!Gone)
        {
            try
            {
                var result = await Worker.Run(engine => engine.PollJoin());
                if (Gone) return;
                if (result != null)
                {
                    joined(result);
                    return;
                }
                Say("Looking for the approval every few seconds. This page goes on by itself.");
            }
            catch (OperationCanceledException)
            {
                return;
            }
            catch (RvException.Offline e)
            {
                Say($"The storage cannot be reached; Rootvault keeps trying. {Errors.Text(e)}");
            }
            catch (RvException e)
            {
                // Waiting does not help here.
                if (Gone) return;
                Say("");
                Fail(Errors.Text(e));
                return;
            }
            await Task.Delay(2000);
        }
    }

    private async void Cancel()
    {
        if (busy) return;
        if (await Dialogs.Ask("Cancel the request?", "This computer does not join the vault then. You can ask again at any time.", "Cancel the request", danger: true) != true || Gone) return;
        busy = true;
        Busy(true);
        try
        {
            await Worker.Run(engine =>
            {
                engine.CancelJoin();
                // Nothing else is on this computer when that was its first vault.
                if (engine.Vaults().Length == 0) engine.UndoSetup();
                return true;
            });
            if (!Gone) given();
        }
        catch (OperationCanceledException)
        {
        }
        catch (RvException e)
        {
            Fail(Errors.Text(e));
        }
        finally
        {
            busy = false;
            Busy(false);
        }
    }

    // ---- with files

    private async void SaveRequest()
    {
        if (await files.Save("rootvault-new-device.txt", "Request file", ".txt") is not { } path) return;
        if (await Try(engine => engine.JoinRequest().Bytes) is not { } bytes) return;
        if (await SmallFile.Write(path, bytes) is { } problem) Fail(problem);
        else Tell("The request file is saved. It holds no secret.");
    }

    private async void OpenSignin()
    {
        if (await files.Open(".txt", "*") is not { } path) return;
        Quiet();
        var (bytes, problem) = await SmallFile.Read(path);
        if (Gone) return;
        if (bytes == null)
        {
            Fail(problem!);
            return;
        }
        // What it says about the storage only fills in the form; the check comes with Continue.
        if (await Try(engine => engine.SigninFileStore(bytes)) is not { } location) return;
        signin = bytes;
        store?.Forget();
        store = new StoreForm(Worker, Dialogs, files, "The same folder as on the other device, for example the one a sync tool keeps up to date here.");
        store.KindChanged += QuietError;
        store.Suggest(location);
        answer.Children.Clear();
        answer.Children.Add(Ui.Text("3. Where does this computer find the vault?"));
        answer.Children.Add(Ui.Note(location.Length == 0
            ? "Enter the storage the vault's other devices use."
            : $"The other device uses {Bridge.FriendlyLocation(location)}. The file holds no login: enter the one for this computer."));
        answer.Children.Add(store);
        answer.Children.Add(accept);
        store.Focus(FocusState.Programmatic);
    }

    private async void CheckSignin()
    {
        if (busy || signin is not { } bytes || store is not { } form) return;
        busy = true;
        Busy(true);
        Quiet();
        accept.IsEnabled = false;
        StorePlace? place = null;
        try
        {
            if ((place = await form.Place()) is not { } where) return;
            var code = await Worker.Run(engine => engine.OpenSigninAt(bytes, where));
            if (Gone) return;
            Busy(false);
            if (await Dialogs.Ask("Compare the second code", "Does the device that approved the request show exactly this code?", "They match, join", danger: true, more: new CodeView(code)) != true)
            {
                Tell("This computer did not join. If the codes differ, the file did not come from your device.", InfoBarSeverity.Warning);
                return;
            }
            Busy(true);
            var result = await Worker.Run(engine => engine.ConfirmSignin());
            if (!Gone) joined(result);
        }
        catch (OperationCanceledException)
        {
        }
        catch (RvException e)
        {
            Fail(Errors.Text(e));
        }
        finally
        {
            StoreForm.Wipe(place);
            busy = false;
            accept.IsEnabled = true;
            Busy(false);
        }
    }

    /// <summary>The request and sign-in files, which hold no plain secrets.</summary>
    internal static class SmallFile
    {
        public static async Task<string?> Write(string path, byte[] bytes)
        {
            try
            {
                await File.WriteAllBytesAsync(path, bytes);
                return null;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                return $"The file could not be written: {e.Message}";
            }
        }

        public static async Task<(byte[]? Bytes, string? Problem)> Read(string path)
        {
            try
            {
                if (new FileInfo(path).Length > MaxFile) return (null, "This is not a file of Rootvault for pairing devices.");
                return (await File.ReadAllBytesAsync(path), null);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                return (null, $"The file could not be read: {e.Message}");
            }
        }
    }
}
