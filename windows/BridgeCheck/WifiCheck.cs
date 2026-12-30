using Rootvault.Core;

namespace Rootvault.BridgeCheck;

/// <summary>
/// The vault's Wi-Fi networks in Windows. A list in a file stands in for Windows: the real
/// networks of a computer are neither read nor changed here.
/// </summary>
internal static class WifiCheck
{
    public static void Run(string temp, Action<bool, string> check)
    {
        Console.WriteLine("Wi-Fi networks");
        var folder = Directory.CreateDirectory(Path.Combine(temp, "wifi")).FullName;
        var list = Path.Combine(folder, "list.txt");
        Environment.SetEnvironmentVariable("ROOTVAULT_WIFI_LIST", list);
        try
        {
            var store = Directory.CreateDirectory(Path.Combine(folder, "store")).FullName;
            using var engine = new Engine(Path.Combine(folder, "home"), true);
            engine.Setup(true, "pw");
            engine.CreateVault(store, "", "", "Networks", "PC", "pw");
            var home = Network(engine, null, "Home", "first-password");
            check(engine.WifiSync() is { On: false, Saved.Length: 0 } && engine.RunWifiSync(false) is { Changes: null, Problems.Length: 0 }, "off until somebody switches it on");
            check(engine.SetWifiSync(true).Problems is [{ Length: > 0 } none], $"without a Wi-Fi adapter it says so ({(engine.WifiSync().Text)})");
            File.WriteAllText(list, "shared\tOffice\t<WLANProfile><name>Office</name></WLANProfile>\n");
            var run = engine.RunWifiSync(true);
            check(run is { Changes.Length: > 0, Problems.Length: 0 } && Names(list) is ["own Home", "shared Office"], $"a network of the vault is saved for this user ({run.Changes})");
            check(!File.ReadAllText(list).Contains("first-password") && engine.WifiSync() is { On: true, Saved: ["Home"] }, "the page can say which ones Rootvault saved");
            check(engine.RunWifiSync(false) is { Changes: null, Problems.Length: 0 }, "nothing happens while the vault stays the same");
            var before = File.ReadAllText(list);
            Network(engine, home, "Home", "second-password");
            run = engine.RunWifiSync(false);
            check(run.Changes != null && File.ReadAllText(list) != before && Names(list).Length == 2, $"a changed password goes to Windows ({run.Changes})");
            Network(engine, null, "Office", "another-password");
            run = engine.RunWifiSync(false);
            check(run.Problems.Length == 1 && run.Problems[0].Contains("Office") && Names(list) is ["own Home", "shared Office"], $"a network of all users stays as it is ({string.Join(" ", run.Problems)})");
            check(engine.RunWifiSync(false).Problems.Length == 0 && engine.WifiSync().Text.Contains("Office"), "that is told once, and stays on the page");
            engine.DeleteItem(home);
            run = engine.RunWifiSync(false);
            check(run.Changes != null && Names(list) is ["shared Office"], $"a deleted one is taken out of Windows again ({run.Changes})");
            Network(engine, null, "Guests", "third-password");
            engine.SetWifiSync(false);
            check(engine.RunWifiSync(true).Changes == null && Names(list) is ["shared Office"], "switched off, nothing goes to Windows");
        }
        finally
        {
            Environment.SetEnvironmentVariable("ROOTVAULT_WIFI_LIST", null);
        }
    }

    private static string Network(Engine engine, string? id, string name, string password) =>
        engine.SaveItem(new Draft(id, "wifi", name, [new DraftField("ssid", name, null), new DraftField("password", password, null), new DraftField("security", "WPA/WPA2 Personal", null)], []));

    private static string[] Names(string list) => [.. File.ReadAllLines(list).Select(line => string.Join(' ', line.Split('\t')[..2])).Order(StringComparer.Ordinal)];
}
