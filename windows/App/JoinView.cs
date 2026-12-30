using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Rootvault.Core;

namespace Rootvault.App;

/// <summary>
/// This computer asked to join a vault. Through the storage it shows the code and looks whether
/// another device approved. Without the storage it shows the request as a QR code and scans the
/// answer, or does both with files. The request stays when the user goes elsewhere or locks.
/// </summary>
internal sealed partial class JoinView : Sheet
{
    private readonly bool file;
    private readonly Files files;
    private readonly Action<Joined> joined;
    private readonly Action given;
    private readonly TextBlock state = Ui.Live(Ui.Note(""));
    private readonly Button scan, save, open, accept;
    private readonly StackPanel request = Ui.Column(4), answer = Ui.Column(12);
    private StoreForm? store;
    private byte[]? signin; // The answer: of a sign-in file, or
    private bool scanned; // of a QR code.
    private bool busy;

    /// <param name="given">The user cancelled the request, and it is gone.</param>
    internal JoinView(VaultWorker worker, Dialogs dialogs, Files files, Opened.Joining join, Action<Joined> joined, Action given, Action back)
        : base(worker, dialogs, join.File ? "Join with QR codes or files" : "Waiting for approval")
    {
        (file, this.files, this.joined, this.given) = (join.File, files, joined, given);
        state.Name = "JoinState";
        scan = Ui.Button("ScanAnswer", "Scan the answer…", ScanAnswer, accent: true);
        save = Ui.Button("SaveRequest", "Save the request file…", SaveRequest);
        open = Ui.Button("OpenSignin", "Open the sign-in file…", OpenSignin);
        accept = Ui.Button("CheckSignin", "Continue", CheckSignin, accent: true);
        if (file)
        {
            Body.Children.Add(Ui.Text("1. On a device that already uses the vault, open Devices and choose “Scan a new device's QR code”. Hold this screen in front of its camera until it has read every part."));
            request.Margin = new Thickness(0, 8, 0, 8);
            Body.Children.Add(request);
            Body.Children.Add(Ui.Text("2. After the master password it shows an answer. Scan it here with this computer's camera."));
            scan.Margin = new Thickness(0, 8, 0, 0);
            Body.Children.Add(scan);
            Body.Children.Add(Ui.Section("Without a camera on one of the devices"));
            Body.Children.Add(Ui.Text("1. Save the request file and bring it to the other device. There, open Devices and choose “Approve a request file”. It must show exactly this code:"));
        }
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
            if (file) ShowRequest();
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

    // ---- with QR codes

    private async void ShowRequest()
    {
        if (request.Children.Count > 0 || await Try(engine => engine.JoinRequest().Frames) is not { } parts || request.Children.Count > 0) return;
        request.Children.Add(new QrCodeView(parts));
    }

    private async void ScanAnswer()
    {
        if (busy) return;
        Quiet();
        if (await QrScan.Ask(Dialogs, "Scan the answer", "Hold the answer the other device shows in front of this computer's camera until every part is read.", "Use the files instead.", QrScan.Payload) is not { } payload || Gone) return;
        await Finish(payload, null);
    }

    /// <param name="place">Where this computer finds the vault, when the answer names a folder of the other device.</param>
    private async Task Finish(byte[] payload, StorePlace? place)
    {
        busy = true;
        Busy(true);
        try
        {
            var result = await Worker.Run(engine => engine.FinishQrAt(payload, place));
            if (Gone) return;
            if (result is QrJoin.Joined done) joined(done.JoinedValue);
            else if (result is QrJoin.NeedsFolder at) AskPlace(payload, true, at.Location, $"The other device keeps the vault in {at.Location}. Choose the same folder on this computer, or enter the storage it is in.");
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

    private void AskPlace(byte[] from, bool code, string location, string note)
    {
        (signin, scanned) = (from, code);
        store?.Forget();
        store = new StoreForm(Worker, Dialogs, files, "The same folder as on the other device, for example the one a sync tool keeps up to date here.");
        store.KindChanged += QuietError;
        store.Suggest(location, folder: code);
        answer.Children.Clear();
        answer.Children.Add(Ui.Text("3. Where does this computer find the vault?"));
        answer.Children.Add(Ui.Note(note));
        answer.Children.Add(store);
        answer.Children.Add(accept);
        answer.UpdateLayout();
        store.Focus(FocusState.Programmatic);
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
        var (bytes, problem) = await SmallFile.Read(path, SmallFile.NoPairing);
        if (Gone) return;
        if (bytes == null)
        {
            Fail(problem!);
            return;
        }
        // What it says about the storage only fills in the form; the check comes with Continue.
        if (await Try(engine => engine.SigninFileStore(bytes)) is not { } location) return;
        AskPlace(bytes, false, location, location.Length == 0
            ? "Enter the storage the vault's other devices use."
            : $"The other device uses {Bridge.FriendlyLocation(location)}. The file holds no login: enter the one for this computer.");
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
            if (scanned)
            {
                await Finish(bytes, where);
                return;
            }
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
}
