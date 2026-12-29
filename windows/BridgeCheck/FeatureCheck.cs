using Rootvault.App;
using Rootvault.Core;

namespace Rootvault.BridgeCheck;

/// <summary>What the pages besides the items do: Watchtower, web addresses.</summary>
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
    }
}
