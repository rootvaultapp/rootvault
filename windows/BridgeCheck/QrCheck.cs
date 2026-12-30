using System.Diagnostics;
using Rootvault.App;
using Rootvault.Core;

namespace Rootvault.BridgeCheck;

/// <summary>
/// Pairing with QR codes, a paper backup and a Wi-Fi network from a code. Pictures stand in for
/// the camera; a real one is never switched on here.
/// </summary>
internal static class QrCheck
{
    private const string Master = "pw";

    public static void Run(string temp, Action<bool, string> check)
    {
        Console.WriteLine("QR codes");
        var folder = Directory.CreateDirectory(Path.Combine(temp, "qr")).FullName;
        string At(string name) => Path.Combine(folder, name);
        var store = Directory.CreateDirectory(At("store")).FullName;
        using var first = new Engine(At("first"), true);
        first.Setup(true, Master);
        first.CreateVaultAt(new StorePlace.Address(store, "", ""), "Codes", "PC", Master);
        first.SaveItem(new Draft(null, "login", "Mail", [new DraftField("password", "secret", null)], []));
        first.Sync();

        using var second = new Engine(At("second"), true);
        second.Setup(false, "pin");
        second.JoinWithoutStore("Laptop");
        var clock = Stopwatch.StartNew();
        var asked = second.JoinRequest();
        Pictures.Draw(At("screen"), asked.Frames);
        var request = Film(At("screen"));
        check(request.AsSpan().SequenceEqual(asked.Bytes), $"the camera reads the request of a new device ({asked.Frames.Length} parts, {clock.ElapsedMilliseconds} ms with drawing them)");
        check(Bridge.InspectRequest(request).Name == "Laptop", "it says who asks");
        check(Fails(() => first.ApproveRequestQr(request, "wrong")) && first.Members().Length == 1, "a wrong master password approves nothing");
        var answer = first.ApproveRequestQr(request, Master);
        first.Sync();
        Pictures.Draw(At("screen"), answer);
        var payload = Film(At("screen"));
        check(second.FinishQrAt(payload, null) is QrJoin.NeedsFolder { Location: var named } && named == Bridge.FriendlyLocation(store), $"the answer ({answer.Length} parts) names a folder of the other device, so it asks where that is here");
        check(Fails(() => second.FinishQrAt(payload, new StorePlace.Address(Directory.CreateDirectory(At("empty")).FullName, "", ""))), "a folder without the vault is refused");
        check(second.FinishQrAt(payload, new StorePlace.Address(store, "", "")) is QrJoin.Joined { JoinedValue.View.Items.Length: 1 } && second.Members().Length == 2, "with the folder the new device is in");
        using var third = new Engine(At("third"), true);
        third.Setup(false, "pin");
        third.JoinWithoutStore("Thief");
        check(Fails(() => third.FinishQrAt(payload, new StorePlace.Address(store, "", ""))), "the answer is worth nothing for another device");

        first.CreatePaper(new PaperForm("Paper", PaperKey.None, false, null), Master);
        var sheet = Bridge.ReadQrPicture(Pictures.Page(first.PaperPdf(false), 0));
        first.DiscardPaper();
        check(Bridge.IsPaperCode(sheet) && !Bridge.IsPaperCode(asked.Frames[0]), "the code of a paper backup is read from a picture of the page, and told from others");
        third.PaperStart();
        check(third.PaperScan(sheet) is PaperNext.Store or PaperNext.Found, "it is as good as the typed one");

        const string Wifi = "WIFI:T:WPA;S:Käse\\;Netz;P:pass\\\\word;H:true;;";
        check(Bridge.ParseWifiQr(Bridge.ReadQrPicture(Pictures.Png(Wifi))) is { Ssid: "Käse;Netz", Password: "pass\\word", Security: "WPA/WPA2 Personal", Hidden: true }, "the code of a Wi-Fi network");
        check(Fails(() => Bridge.ParseWifiQr("https://example.org")) && Fails(() => Bridge.ReadQrPicture("%PDF"u8.ToArray())), "another code and a file that is no picture are refused");
        check(Of(At("nowhere")).List().Result.Length == 0, "without a camera the list is empty");
        var stopped = new CancellationTokenSource();
        var running = Of(At("screen")).Run(new CameraInfo("", ""), _ => stopped.Cancel(), stopped.Token);
        check(running.Wait(5000), "a stopped camera ends");
        Memory(At("screen"), check);
    }

    private static Cameras Of(string folder)
    {
        Environment.SetEnvironmentVariable("ROOTVAULT_CAMERA_SOURCE", folder);
        try
        {
            return Cameras.Of();
        }
        finally
        {
            Environment.SetEnvironmentVariable("ROOTVAULT_CAMERA_SOURCE", null);
        }
    }

    /// <summary>What the scan dialog does with the pictures of the camera.</summary>
    private static byte[] Film(string folder)
    {
        using var parts = new QrScanner();
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        byte[]? all = null;
        Of(folder).Run(new CameraInfo("", ""), frame =>
        {
            if (Bridge.ReadQrFrame((uint)frame.Width, (uint)frame.Height, (uint)frame.Width, frame.Pixels) is not { } text) return;
            all ??= parts.Push(text);
            if (all != null) stop.Cancel();
        }, stop.Token).Wait();
        return all ?? throw new InvalidOperationException($"the camera saw only {parts.Progress()}");
    }

    private static void Memory(string folder, Action<bool, string> check)
    {
        long Use(int rounds)
        {
            var file = File.ReadAllBytes(Directory.GetFiles(folder)[0]);
            for (var i = 0; i < rounds; i++) Bridge.ReadQrPicture(file);
            GC.Collect();
            return Process.GetCurrentProcess().PrivateMemorySize64;
        }
        var before = Use(20);
        var after = Use(100);
        check(after - before < 16 << 20, $"reading pictures keeps memory level ({before >> 20} MiB, then {after >> 20})");
    }

    private static bool Fails(Action action)
    {
        try
        {
            action();
            return false;
        }
        catch (RvException)
        {
            return true;
        }
    }
}
