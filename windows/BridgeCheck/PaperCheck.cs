using System.Text;
using System.Text.RegularExpressions;
using Rootvault.App;
using Rootvault.Core;
using Windows.Data.Pdf;
using Windows.Storage;

namespace Rootvault.BridgeCheck;

/// <summary>Paper backups as the app makes, prints, reads and revokes them.</summary>
internal static partial class PaperCheck
{
    private const string Master = "pw";
    private const string PdfPrinter = "Microsoft Print to PDF";

    private static Action<bool, string> check = (_, _) => { };
    private static string temp = "";

    public static void Run(string folder, Action<bool, string> report)
    {
        check = report;
        temp = Directory.CreateDirectory(Path.Combine(folder, "paper")).FullName;
        Console.WriteLine("paper backups");
        using var engine = Ready("first", Master);
        var store = Folder("store");
        engine.CreateVaultAt(At(store), "Papers", "PC", Master);
        engine.SaveItem(new Draft(null, "login", "Mail", [new DraftField("password", "välue 🔑", null)], []));
        engine.Sync();
        Make(engine, store);
        Split(engine, store);
        PrintTo(engine);
    }

    private static StorePlace At(string folder) => new StorePlace.Address(folder, "", "");

    private static string Folder(string name) => Directory.CreateDirectory(Path.Combine(temp, name)).FullName;

    private static Engine Ready(string name, string secret, bool master = true)
    {
        var engine = new Engine(Path.Combine(temp, name), true);
        engine.Setup(master, secret);
        return engine;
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

    private static void Make(Engine engine, string store)
    {
        var form = new PaperForm(engine.PaperDefaults().Name, PaperKey.Sheet, true, null);
        check(form.Name.Length > 0 && engine.PaperDefaults().Note is { Length: > 0 }, "it says before that a folder of this computer is not on the sheet");
        check(Bridge.PaperRisk(form) is { Ok: true, Text.Length: > 0 } && !Bridge.PaperRisk(form with { Split = new PaperSplit(3, 2) }).Ok, "what a found sheet is worth, and what is wrong with the form");
        check(Fails(() => engine.CreatePaper(form, "wrong")) && engine.Members().Length == 1, "a wrong master password makes none");
        var made = engine.CreatePaper(form, Master);
        var pdf = engine.PaperPdf(false);
        check(made is { Pages: 1, Key.Length: > 19, Reminder: { } reminder } && reminder.Contains(made.Key) && pdf.AsSpan().StartsWith("%PDF-"u8) && !Encoding.Latin1.GetString(pdf).Contains(made.Key), "the key is on screen only, not in the PDF");
        engine.CheckPaperKey(made.Key!.ToLowerInvariant());
        check(Fails(() => engine.CheckPaperKey(made.Key[..^1] + (made.Key[^1] == 'A' ? 'B' : 'A'))), "a key that was written down wrong is noticed");
        engine.ForgetPaper();
        check(Fails(() => engine.PaperPdf(false)), "afterwards it cannot be printed again");
        var member = engine.Members().Single(m => m.Paper != null);
        check(member.Name == form.Name && member.Paper!.Summary.Length > 0, $"it is in the list of devices: {member.Paper!.Summary} ({string.Join(" ", member.Paper.Hints)})");

        // On a computer that has nothing yet.
        using var second = Ready("second", "pin", false);
        check(second.PaperStart() is PaperNext.Sheets { Status: "" }, "restoring starts with the sheet");
        check(Fails(() => second.PaperReadPdf("%PDF-1.4 something else"u8.ToArray())), "another PDF is refused");
        check(second.PaperReadPdf(pdf) is PaperNext.Unlock { Key: true, Password: true }, "the PDF is read, and asks for its key and password");
        check(Fails(() => second.PaperUnlock(made.Key, "wrong")), "a wrong password opens nothing");
        check(second.PaperUnlock(made.Key, Master) is PaperNext.Store, "then it asks where the vault is");
        check(Fails(() => second.PaperReachAt(At(Folder("elsewhere")))), "an empty folder is not the vault");
        check(second.PaperReachAt(At(store)) is PaperNext.Found { Name: "Papers", Items: 1, Problem: null, LastChange.Length: > 0 }, "it shows what it found before anything is written");
        check(Fails(() => second.PaperJoin("Laptop", "wrong")) && second.Vaults().Length == 0, "joining needs the current master password");
        var joined = second.PaperJoin("Laptop", Master);
        check(joined.View.Items.Length == 1 && second.Members().Length == 3, $"the computer is in ({joined.Message})");

        // The master password is lost: the entries go into another vault.
        using var third = Ready("third", "new pw");
        third.PaperStart();
        third.PaperReadPdf(pdf);
        third.PaperUnlock(made.Key, Master);
        third.PaperReachAt(At(store));
        var copy = third.PaperCopyAt(At(Folder("copy")), "Copy", "Laptop", "new pw");
        check(copy.View is { Name: "Copy", Items.Length: 1 } && third.Members().Length == 1, $"or its entries are in a new vault ({copy.Message})");

        // Giving up on the first start.
        using var fourth = Ready("fourth", "pin", false);
        fourth.PaperStart();
        fourth.PaperReadPdf(pdf);
        fourth.PaperStart();
        check(fourth.UndoSetup() && !fourth.IsSetUp(), "giving up leaves nothing");

        engine.Sync();
        engine.Revoke(member.Id, Master);
        check(engine.Members().All(m => m.Paper == null), "a removed sheet is not in the list any more");
        using var fifth = Ready("fifth", "pin", false);
        fifth.PaperStart();
        fifth.PaperReadPdf(pdf);
        fifth.PaperUnlock(made.Key, Master);
        check(Fails(() =>
        {
            fifth.PaperReachAt(At(store));
            fifth.PaperJoin("Thief", Master);
        }), "and opens the vault no more");
    }

    private static void Split(Engine engine, string store)
    {
        var made = engine.CreatePaper(new PaperForm("Split", PaperKey.None, false, new PaperSplit(2, 3)), Master);
        check(made is { Pages: 3, Key: null, Reminder: null }, "a backup on three sheets without a key");
        var codes = Codes(engine.PaperPdf(true));
        check(codes.Length == 3 && codes.All(c => Bridge.PaperTyping(c) is { Complete: true, Ok: true }), "each has a code to type");
        var broken = codes[0].ToCharArray();
        broken[3] = broken[3] == 'A' ? 'B' : 'A';
        check(Bridge.PaperTyping(new string(broken)) is { Ok: false, Text.Length: > 0 } wrong && !Bridge.PaperTyping(codes[0][..40]).Complete, $"a typing mistake shows at once ({Bridge.PaperTyping(new string(broken)).Text})");
        using var second = Ready("typed", "pin", false);
        second.PaperStart();
        check(second.PaperTyped(codes[2]) is PaperNext.Sheets { Status.Length: > 0 } status, "after one sheet it asks for another");
        check(second.PaperTyped(codes[0]) is PaperNext.Store && second.PaperReachAt(At(store)) is PaperNext.Found, "two of them are enough");
        engine.DiscardPaper();
        check(engine.Members().All(m => m.Name != "Split"), "a discarded backup is taken out again");
    }

    /// <summary>The codes to type, as they stand on the pages of a split backup: 9 lines each.</summary>
    private static string[] Codes(byte[] pdf) => [.. CodeLine().Matches(Encoding.Latin1.GetString(pdf)).Select(m => m.Value).Chunk(9).Select(lines => string.Join('\n', lines))];

    [GeneratedRegex("(?:[A-Z0-9]{5} ){4}[A-Z0-9]{5}")]
    private static partial Regex CodeLine();

    private static void PrintTo(Engine engine)
    {
        using var printer = Printer.Named(PdfPrinter);
        if (printer == null)
        {
            Console.WriteLine($"  --   printing is not tested: there is no “{PdfPrinter}” here");
            return;
        }
        engine.CreatePaper(new PaperForm("Printed", PaperKey.Separate, true, null), Master);
        var pdf = engine.PaperPdf(false);
        engine.DiscardPaper();
        var output = Path.Combine(temp, "printed.pdf");
        printer.Draw(pdf, "Rootvault bridge check", output).Wait();
        // The spooler writes it, a moment later.
        PdfDocument? document = null;
        for (var i = 0; i < 100 && document == null; i++)
        {
            Thread.Sleep(100);
            try
            {
                if (new FileInfo(output) is { Exists: true, Length: > 0 }) document = PdfDocument.LoadFromFileAsync(StorageFile.GetFileFromPathAsync(output).GetAwaiter().GetResult()).GetAwaiter().GetResult();
            }
            catch (Exception e) when (e is IOException or System.Runtime.InteropServices.COMException or UnauthorizedAccessException)
            {
                // Not finished yet.
            }
        }
        check(document is { PageCount: 2 }, $"both pages are printed ({(File.Exists(output) ? new FileInfo(output).Length : 0) >> 10} KiB)");
        if (Environment.GetEnvironmentVariable("ROOTVAULT_TEST_PRINTED") is { Length: > 0 } keep) File.Copy(output, keep, true);
    }
}
