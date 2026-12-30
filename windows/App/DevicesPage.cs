using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Rootvault.Core;

namespace Rootvault.App;

/// <summary>The devices of the open vault: who asks to join, who is in, and how that changed.</summary>
internal sealed partial class DevicesPage : Sheet
{
    private const string Compare = "Approve a device only if it shows exactly the same code. A different code means someone else made the request.";

    private readonly VaultSync sync;
    private readonly Files files;
    private readonly Button paper;
    private readonly StackPanel requests = Ui.Column(8), members = Ui.Column(4);
    private readonly TextBlock none = Ui.Live(Ui.Note(""));
    private readonly Button byFile, byCode;
    private readonly ListView history = new() { Name = "History", SelectionMode = ListViewSelectionMode.None };
    private string shown = ""; // What is on the page, to leave it alone when nothing changed.
    private int load;
    private bool saving; // A sign-in file is not written yet; without it the new device cannot get in.

    /// <param name="makePaper">Goes to the page that makes a paper backup.</param>
    /// <param name="notice">What the page before has to say.</param>
    internal DevicesPage(VaultWorker worker, VaultSync sync, Dialogs dialogs, Files files, Action makePaper, string? notice) : base(worker, dialogs, "Devices")
    {
        (this.sync, this.files) = (sync, files);
        none.Name = "NoRequests";
        byCode = Ui.Button("ScanDevice", "Scan a new device's QR code…", ScanDevice);
        byFile = Ui.Button("ApproveFile", "Approve a request file…", ApproveFile);
        paper = Ui.Button("MakePaper", "Make one…", makePaper, spoken: "Make a paper backup");
        AutomationProperties.SetName(history, "History of the devices");
        Body.Children.Add(Ui.Section("Waiting for approval"));
        Body.Children.Add(none);
        Body.Children.Add(requests);
        var ways = new Flow { Gap = 8 };
        ways.Children.Add(byCode);
        ways.Children.Add(byFile);
        Body.Children.Add(Ui.Card(Ui.Column(8,
            Ui.Column(2, Ui.Text("A device that cannot reach the vault's storage yet"), Ui.Note("On it choose “Join a vault with QR codes or files”. Scan the code it shows with this computer's camera, or bring its request file here and take the sign-in file back.")),
            ways)));
        Body.Children.Add(Ui.Section("Devices of this vault"));
        Body.Children.Add(members);
        Body.Children.Add(Ui.Section("Paper backup"));
        Body.Children.Add(Ui.Card("A way back in without any device", "If you lose all devices of this vault, only a paper backup gets you back in: a printed sheet that can add a new device.", paper));
        Body.Children.Add(Ui.Section("History"));
        Body.Children.Add(Ui.Note("Every change of the devices and the master password, newest first."));
        Body.Children.Add(history);
        sync.Changed += OnSync;
        if (notice != null) Tell(notice);
        Loaded += async (_, _) => await Load();
    }

    public override void Forget()
    {
        sync.Changed -= OnSync;
        history.ItemsSource = null;
        base.Forget();
    }

    public override async Task<bool> MayLeave() => !saving
        || await Dialogs.Ask("Give up the sign-in file?", "The device was added to the vault, but it cannot finish without this file. If you give up, remove the device and start again.", "Give up", danger: true) == true;

    public override bool IsDirty => saving;

    private async void OnSync(bool ended)
    {
        if (ended) await Load();
    }

    private async Task Load()
    {
        var current = ++load;
        if (shown.Length == 0) none.Text = "Looking…";
        if (await Try(engine => Tuple.Create(engine.Members(), engine.DeviceHistory())) is not { } known || current != load) return;
        // From the store, which may be slow or away; the rest is on this computer.
        DeviceRequest[]? waiting = null;
        var problem = "";
        try
        {
            waiting = await Worker.Run(engine => engine.PendingRequests());
        }
        catch (OperationCanceledException)
        {
            return;
        }
        catch (RvException e)
        {
            problem = $"The requests cannot be read: {Errors.Text(e)}";
        }
        if (Gone || current != load) return;
        var writable = !sync.View.ReadOnly;
        var now = string.Join('\n', [writable, problem, .. (waiting ?? []).Select(r => r.Id), "", .. known.Item1.Select(m => m.Id + m.Name + string.Join('\n', m.Paper?.Hints ?? [])), known.Item2.FirstOrDefault()?.Hash ?? ""]);
        if (now == shown) return;
        shown = now;
        Fill(waiting ?? [], problem, known.Item1, known.Item2, writable);
    }

    private void Fill(DeviceRequest[] waiting, string problem, Member[] devices, DeviceChange[] changes, bool writable)
    {
        var before = none.Text;
        none.Text = problem.Length > 0 ? problem
            : waiting.Length == 0 ? "No device is waiting. A new device asks through the same storage this vault uses."
            : Compare;
        if (before.Length > 0 && none.Text != before) Ui.Announce(none);
        byCode.IsEnabled = byFile.IsEnabled = paper.IsEnabled = writable;
        requests.Children.Clear();
        foreach (var r in waiting)
        {
            var approve = Ui.Button("Approve", "Approve…", () => Approve(r), accent: true, spoken: $"Approve {r.Name}");
            var reject = Ui.Button("Reject", "Reject…", () => Reject(r), spoken: $"Reject {r.Name}");
            approve.IsEnabled = reject.IsEnabled = writable;
            requests.Children.Add(Ui.Card(Ui.Column(4, Ui.Text(r.Name, "BodyStrongTextBlockStyle"), new CodeView(r.Code), Ui.Row(approve, reject))));
        }
        members.Children.Clear();
        foreach (var m in devices)
        {
            Button? remove = null;
            if (!m.ThisDevice)
            {
                remove = Ui.Button("RemoveDevice", "Remove…", () => Remove(m), spoken: $"Remove {m.Name}");
                remove.IsEnabled = writable;
            }
            var about = m.Paper is { } sheet ? $"Paper backup, made {Times.Text(m.Added)} by {m.AddedBy}; {sheet.Summary}" : $"Added {Times.Text(m.Added)} by {m.AddedBy}";
            var text = Ui.Column(2, Ui.Text(m.ThisDevice ? $"{m.Name} (this computer)" : m.Name), Ui.Note(about));
            foreach (var hint in m.Paper?.Hints ?? []) text.Children.Add(Ui.Text(hint, "Problem"));
            text.VerticalAlignment = VerticalAlignment.Center;
            members.Children.Add(Ui.Card(text, remove));
        }
        history.ItemsSource = changes.Select(c => $"{(c.Time is { } time ? $"{Times.Text(time)} · " : "")}{c.Text} (block {c.Height} · {c.Hash})").ToList();
    }

    private async void Approve(DeviceRequest request)
    {
        var done = await Dialogs.AskSecrets(
            $"Approve “{request.Name}”",
            $"It will be able to read and change everything in this vault. {Compare}",
            ["Master password"], "Approve",
            values => Attempt(engine => engine.ApproveRequest(request.Id, values[0])),
            more: new CodeView(request.Code));
        if (!done || Gone) return;
        Tell($"“{request.Name}” is a device of this vault now.");
        await Changed();
    }

    private async void Reject(DeviceRequest request)
    {
        if (await Dialogs.Ask($"Reject “{request.Name}”?", "The request is deleted. The device can ask again.", "Reject", danger: true) != true || Gone) return;
        if (!await Do(engine => engine.RejectRequest(request.Id))) return;
        Tell("The request is deleted.");
        await Changed();
    }

    private async void Remove(Member member)
    {
        var done = await Dialogs.AskSecrets(
            $"Remove “{member.Name}”",
            member.Paper != null ? "The sheet no longer opens the vault. Someone who already used it may still hold a copy of the entries: change the passwords if it was stolen."
            : "The device loses access to everything saved from now on. It may still hold a copy of what it has seen: change the passwords it knew if it was lost or stolen.",
            ["Master password"], "Remove",
            values => Attempt(engine => engine.Revoke(member.Id, values[0])));
        if (!done || Gone) return;
        Tell($"“{member.Name}” was removed from the vault.");
        await Changed();
    }

    private async Task Changed()
    {
        await Load();
        sync.Start();
    }

    /// <summary>The camera sees the new device itself, so there is no code to compare.</summary>
    private async void ScanDevice()
    {
        Quiet();
        if (await QrScan.Ask(Dialogs, "Scan the new device's code", "On the new device choose “Join a vault with QR codes or files”. Hold its screen in front of this computer's camera until every part is read.", "Use the request file instead.", QrScan.Payload) is not { } request || Gone) return;
        if (await Try(_ => Bridge.InspectRequest(request)) is not { } info) return;
        string[]? answer = null;
        var done = await Dialogs.AskSecrets(
            $"Approve “{info.Name}”",
            "It will be able to read and change everything in this vault. Approve it only if this is the device whose code you have just scanned.",
            ["Master password"], "Approve",
            values => Attempt(engine => answer = engine.ApproveRequestQr(request, values[0])));
        if (!done || Gone || answer == null) return;
        await Dialogs.Ask("Answer for the new device",
            $"“{info.Name}” is a device of this vault now. On it, choose “Scan the answer” and hold it in front of this code until it has read every part.",
            "Done", close: "",
            more: Ui.Column(8, new QrCodeView(answer), Ui.Note("The code holds the login of the vault's storage: show it only to the new device. Without it the device cannot finish. If you close this too early, remove the device and start again.")));
        if (Gone) return;
        Tell($"“{info.Name}” is a device of this vault now.");
        await Changed();
    }

    private async void ApproveFile()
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
        if (await Try(_ => Bridge.InspectRequest(bytes)) is not { } info) return;
        SigninFile? answer = null;
        var done = await Dialogs.AskSecrets(
            $"Approve “{info.Name}”",
            "It will be able to read and change everything in this vault. Does the new device show exactly this code? If not, the file did not come from it.",
            ["Master password"], "Approve",
            values => Attempt(engine => answer = engine.ApproveRequestFile(bytes, values[0])),
            more: new CodeView(info.Code));
        if (!done || Gone || answer == null) return;
        saving = true;
        // Until it is saved or given up.
        while (true)
        {
            if (await files.Save("rootvault-signin.txt", "Sign-in file", ".txt") is { } to)
            {
                if (await SmallFile.Write(to, answer.Bytes) is not { } failed) break;
                Fail(failed);
            }
            if (Gone) return;
            if (await MayLeave())
            {
                saving = false;
                if (!Gone) await Changed();
                return;
            }
            if (Gone) return;
        }
        saving = false;
        if (Gone) return;
        Tell($"“{info.Name}” is a device of this vault now. It still needs the sign-in file.", stays: true);
        await Dialogs.Ask("Take the sign-in file to the new device", "After opening the file, the new device shows a second code. It must be exactly this one:", "Done", more: new CodeView(answer.Code));
        if (!Gone) await Changed();
    }
}
