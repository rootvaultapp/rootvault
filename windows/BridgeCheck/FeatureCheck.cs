using Rootvault.App;
using Rootvault.Core;

namespace Rootvault.BridgeCheck;

/// <summary>What the pages besides the items do: web addresses, Watchtower, item types, Travel Mode.</summary>
internal static class FeatureCheck
{
    private const string Master = "pw";

    private static Action<bool, string> check = (_, _) => { };
    private static string temp = "";

    public static void Run(string folder, Action<bool, string> report)
    {
        check = report;
        temp = Directory.CreateDirectory(Path.Combine(folder, "features")).FullName;
        Addresses();
        Watchtower();
        Types();
        Travel();
    }

    private static string Folder(string name) => Directory.CreateDirectory(Path.Combine(temp, name)).FullName;

    private static Engine Ready(string name)
    {
        var engine = new Engine(Path.Combine(temp, name), true);
        engine.Setup(true, Master);
        engine.CreateVaultAt(new StorePlace.Address(Folder(name + " store"), "", ""), name, "PC", Master);
        return engine;
    }

    private static void Addresses()
    {
        Console.WriteLine("web addresses");
        (string Value, string? Opens)[] cases =
        [
            ("https://example.org/a?b=c d#e", "https://example.org/a?b=c%20d#e"),
            (" HTTP://example.org ", "http://example.org/"),
            ("example.org/x", "https://example.org/x"),
            ("192.0.2.1:8080", "https://192.0.2.1:8080/"),
            ("https://alice@example.org/", "https://alice@example.org/"),
            ("https://bücher.example/", "https://bücher.example/"),
            ("", null),
            ("the router", null),
            ("file:///C:/Windows/System32/calc.exe", null),
            (@"C:\Windows\System32\calc.exe", null),
            (@"\\server\share\x.exe", null),
            ("//server/share", null),
            ("javascript:alert(1)", null),
            ("mailto:alice@example.org", null),
            ("ms-settings:display", null),
            ("search-ms://query", null),
            ("https://", null),
            ("https://example.org/\nx", null),
        ];
        var wrong = cases.Where(c => WebAddress.Page(c.Value)?.AbsoluteUri is var got && got != c.Opens && !(got != null && c.Opens != null && new Uri(c.Opens).AbsoluteUri == got)).ToArray();
        check(wrong.Length == 0, $"only web pages are opened, nothing that starts a program ({string.Join(", ", wrong.Select(c => $"{c.Value} → {WebAddress.Page(c.Value)?.AbsoluteUri}"))})");
    }

    private static void Watchtower()
    {
        Console.WriteLine("watchtower");
        using var engine = Ready("watchtower");
        string Login(string title, string password, string url = "https://example.org") =>
            engine.SaveItem(new Draft(null, "login", title, [new DraftField("password", password, null), new DraftField("url", url, null)], []));
        check(engine.Audit() is { Groups.Length: 0, Items: 0, Passwords: 0 }, "an empty vault has nothing to report");
        var weak = Login("Weak", "abc123");
        Login("Fine", "correct horse battery staple orbit");
        var twice = new[] { Login("Twice", "walnut ferry copper dusk"), Login("Twice too", "walnut ferry copper dusk", "http://example.org") };
        var audit = engine.Audit();
        string[] With(string item) => [.. audit.Groups.Where(g => g.Findings.Any(f => f.Item == item)).Select(g => g.Title)];
        check(audit is { Items: 4, Passwords: 4 } && With(weak).Length > 0 && twice.All(t => With(t).Length > 0) && audit.Groups.All(g => g is { Breached: false, Title.Length: > 0, Advice.Length: > 0 }),
            $"weak and reused passwords are found ({string.Join("; ", audit.Groups.Select(g => $"{g.Title}: {string.Join(", ", g.Findings.Select(f => f.Title))}"))})");
        engine.DeleteItem(weak);
        audit = engine.Audit();
        check(With(weak).Length == 0, "nothing about items in the trash");
        var pins = engine.SaveItemType(null, "Door", [new TypeFieldSpec(null, "Password", FieldType.Secret)], false);
        engine.SaveItem(new Draft(null, pins, "Shed", [new DraftField("password", "1234", null)], []));
        check(engine.Audit().Groups.SelectMany(g => g.Findings).All(f => f.Title != "Shed"), "nor about a type that is left out");
    }

    private static void Travel()
    {
        Console.WriteLine("travel mode");
        var home = Path.Combine(temp, "Main-7431");
        var store = new StorePlace.Address(Folder("Main-7431 store"), "", "");
        using var engine = Ready("Main-7431");
        engine.SaveItem(new Draft(null, "note", "Secret", [], []));
        var open = engine.View().LocalId;
        engine.CreateVaultAt(new StorePlace.Address(Folder("small store"), "", ""), "Small", "PC", "small pw");
        engine.OpenVault(open);
        engine.Sync();
        string[] Files() => [.. Directory.GetFiles(home, "*", SearchOption.AllDirectories).Select(f => Path.GetRelativePath(home, f)).Order()];
        string? Fails(Action action)
        {
            try
            {
                action();
                return null;
            }
            catch (RvException e)
            {
                return Errors.Text(e);
            }
        }
        check(Bridge.TravelChecklist().Length > 3, "there is a list of what to do before");
        check(Fails(() => engine.EnterTravel("wrong", "trip", "trip")) != null && Fails(() => engine.EnterTravel(Master, Master, Master)) != null && engine.View().Name == "Main-7431", "a wrong master password or the old unlock secret changes nothing");
        engine.EnterTravel(Master, "trip", "trip");
        check(engine.Vaults().Single().Name == "Small" && Fails(() => engine.View()) != null, "the vault is gone, the other one stays");
        var files = Files();
        check(!files.Any(f => f.Contains(open)) && files.All(f => System.Text.Encoding.Latin1.GetString(File.ReadAllBytes(Path.Combine(home, f))) is var text && !text.Contains("Main-7431") && !text.Contains(open)), $"no file of Rootvault names it ({string.Join(", ", files)})");
        engine.Lock();
        check(Fails(() => engine.Unlock(Master)) != null, "the old secret unlocks no more");
        engine.Unlock("trip");
        check(engine.StartVault() is var last && last != open, "nor is it the vault used last");

        // An installation that never travelled answers the same.
        using var other = Ready("travel-other");
        var never = Fails(() => other.ReturnFromTravelAt(store, "wrong"));
        check(never != null && Fails(() => engine.ReturnFromTravelAt(store, "wrong")) == never, $"without its master password nobody can tell ({never})");
        check(engine.ReturnFromTravelAt(store, Master) is Opened.Vault { View: { Name: "Main-7431", Items.Length: 1 } } && engine.Members().Length == 1 && engine.Vaults().Length == 2, "with it the vault is back, as the same device");
        check(Fails(() => other.ReturnFromTravelAt(store, Master)) != null, "and only here");
    }

    private static void Types()
    {
        Console.WriteLine("item types");
        using var engine = Ready("types");
        TemplateView? Own(string name) => engine.Templates().SingleOrDefault(t => !t.Builtin && t.Name == name);
        var id = engine.SaveItemType(null, "Café 🔑", [new TypeFieldSpec(null, "Wi-Fi password", FieldType.Secret), new TypeFieldSpec(null, "Opened", FieldType.Date)], true);
        var fields = Own("Café 🔑")!.Fields;
        check(fields.Length == 2 && fields[0].Kind == FieldType.Secret && fields.All(f => f.Key.Length > 0), "a type of one's own");
        var item = engine.SaveItem(new Draft(null, id, "Corner", [new DraftField(fields[0].Key, "latte", null)], []));
        engine.SaveItemType(id, "Coffee shop", [new TypeFieldSpec(fields[1].Key, "Since", FieldType.Date), new TypeFieldSpec(null, "Owner", FieldType.Text)], false);
        check(Own("Coffee shop") is { CheckPasswords: false, Fields: [{ Label: "Since" }, { Label: "Owner" }] } && engine.FieldValue(item, fields[0].Key) == "latte", "changed: other fields in another order, and a field that was removed keeps its values");
        var file = engine.ExportItemTypes([id]);
        check(file.FileName.EndsWith(".rootvault-type.json", StringComparison.Ordinal) && !file.Json.Contains("latte") && !file.Json.Contains("Corner"), $"a file to share holds no items ({file.FileName})");
        var bytes = System.Text.Encoding.UTF8.GetBytes(file.Json);
        using var other = Ready("types-other");
        var summary = other.ImportItemTypes(bytes);
        check(other.Templates().Single(t => !t.Builtin) is { Name: "Coffee shop", Fields.Length: 2 }, $"another vault takes it ({summary})");
        summary = other.ImportItemTypes(bytes);
        check(other.Templates().Count(t => !t.Builtin) == 1, $"and only once ({summary})");
        var refused = false;
        try
        {
            other.ImportItemTypes("{\"some\": 1}"u8.ToArray());
        }
        catch (RvException)
        {
            refused = true;
        }
        check(refused, "any other file is refused");
        engine.RemoveItemType(id);
        check(Own("Coffee shop") == null && engine.FieldValue(item, fields[0].Key) == "latte", "items of a deleted type keep their fields");
    }
}
