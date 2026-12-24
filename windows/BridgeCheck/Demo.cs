using Rootvault.Core;

namespace Rootvault.BridgeCheck;

/// <summary>A test installation with made-up logins.</summary>
internal static class Demo
{
    public static void Make(string folder, string password)
    {
        var home = Path.Combine(folder, "home");
        using var engine = new Engine(home, false);
        if (engine.IsSetUp()) throw new InvalidOperationException($"{home} is already set up");
        engine.Setup(true, password);
        Vault(engine, folder, "Personal", password);
        Item(engine, "login", "Example <Mail> & Co", ["Work"], ("username", "alice@example.org"), ("password", "correct horse battery staple"), ("url", "https://mail.example.org/login"), ("totp", "JBSWY3DPEHPK3PXP"), ("notes", "Recovery codes are in the safe.\nSecond line."));
        Item(engine, "login", "Müller & Söhne 🔐", ["Bank & Money"], ("username", "jürgen.weiß"), ("password", "Pässwört-🔑-ß"), ("url", "https://shop.example.net"));
        Item(engine, "login", "Router", [], ("username", "admin"), ("password", "0O1lI|5S8B"), ("url", "http://192.0.2.1"));
        Item(engine, "card", "Visa", ["Bank & Money"], ("cardholder", "Alice Example"), ("number", "4111 1111 1111 1111"));
        Item(engine, "note", "Wi-Fi at home", [], ("notes", "SSID: example\nKey: see the router"));
        for (var i = 1; i <= 40; i++) Item(engine, "login", $"Forum {i:00}", [], ("username", $"alice{i}"), ("password", $"forum password {i}"), ("url", $"https://forum{i}.example.com"));
        engine.SetArchived(Item(engine, "login", "Old newsletter", [], ("username", "alice"), ("password", "unused")), true);
        Vault(engine, folder, "Travel", password);
        Item(engine, "login", "Hotel", [], ("username", "alice"), ("password", "room 12"));
        engine.Lock();
        Console.WriteLine(home);
    }

    private static void Vault(Engine engine, string folder, string name, string password)
    {
        var store = Directory.CreateDirectory(Path.Combine(folder, "store-" + name)).FullName;
        engine.CreateVault(store, "", "", name, "Test PC", password);
    }

    private static string Item(Engine engine, string template, string title, string[] tags, params (string Name, string Value)[] fields) =>
        engine.SaveItem(new Draft(null, template, title, fields.Select(f => new DraftField(f.Name, f.Value, null)).ToArray(), tags));
}
