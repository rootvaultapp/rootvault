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
        using (var other = new Engine(Path.Combine(folder, "other"), false))
        {
            other.Setup(false, password);
            Devices.Join(engine, other, Path.Combine(folder, "store-Personal"), password, "Test laptop");
        }
        Vault(engine, folder, "Travel", password);
        Item(engine, "login", "Hotel", [], ("username", "alice"), ("password", "room 12"));
        // The vault used last, which opens after unlocking.
        engine.OpenVault(engine.Vaults().Single(v => v.Name == "Personal").LocalId);
        engine.Lock();
        Console.WriteLine(home);
    }

    /// <summary>What another device of the vault "Personal" does: set a field of an item, and sync.</summary>
    public static void Change(string folder, string password, string title, string field, string value)
    {
        using var other = new Engine(Path.Combine(folder, "other"), false);
        other.Unlock(password);
        other.OpenVault(other.Vaults().Single().LocalId);
        other.Sync();
        var item = other.FindItems(title, new ItemFilterSpec(true, true, true, [], [], false)).Items.Single();
        other.SetField(item.Id, field, value);
        if (other.Sync().SyncError is { } error) throw new InvalidOperationException(error);
    }

    /// <summary>What another device does to a tag: another name and color, and a sync.</summary>
    public static void ChangeTag(string folder, string password, string tag, string name, string color)
    {
        using var other = new Engine(Path.Combine(folder, "other"), false);
        other.Unlock(password);
        other.OpenVault(other.Vaults().Single().LocalId);
        other.Sync();
        other.UpdateTag(other.Tags().Single(t => t.Name == tag).Id, name, color);
        if (other.Sync().SyncError is { } error) throw new InvalidOperationException(error);
    }

    /// <summary>
    /// A fork in the vault "Personal": each device approves another new one without seeing what
    /// the other did. Only while the app does not run.
    /// </summary>
    public static void Fork(string folder, string password)
    {
        using var first = Open(folder, "home", password);
        using var second = Open(folder, "other", password);
        MakeFork(first, second, Path.Combine(folder, "store-Personal"), Path.Combine(folder, "fork"), password, false);
    }

    public static void MakeFork(Engine first, Engine second, string store, string folder, string master, bool fast)
    {
        using var tablet = new Engine(Path.Combine(folder, "tablet"), fast);
        using var phone = new Engine(Path.Combine(folder, "phone"), fast);
        foreach (var (engine, name) in new[] { (tablet, "Tablet"), (phone, "Phone") })
        {
            engine.Setup(false, "x");
            engine.JoinVault(store, "", "", name);
        }
        second.Sync();
        var (before, one) = (Path.Combine(folder, "before"), Path.Combine(folder, "one"));
        Devices.Copy(store, before);
        first.Sync();
        first.ApproveRequest(first.PendingRequests().Single(r => r.Name == "Tablet").Id, master);
        Directory.Move(store, one);
        Directory.Move(before, store);
        second.ApproveRequest(second.PendingRequests().Single(r => r.Name == "Phone").Id, master);
        Devices.Copy(one, store);
    }

    /// <summary>A new device asks to join a vault. Prints its code, as its screen would show it.</summary>
    public static void Ask(string home, string store, string name)
    {
        using var engine = new Engine(home, false);
        engine.Setup(false, "x");
        Console.WriteLine(((Opened.Joining)engine.JoinVault(store, "", "", name)).Code!.Letters);
    }

    /// <summary>The device with this home approves whoever asks to join its vault. Prints the codes.</summary>
    public static void Approve(string home, string password)
    {
        using var engine = new Engine(home, false);
        engine.Unlock(password);
        engine.OpenVault(engine.Vaults().First().LocalId);
        engine.Sync();
        foreach (var request in engine.PendingRequests())
        {
            engine.ApproveRequest(request.Id, password);
            Console.WriteLine(request.Code.Letters);
        }
    }

    /// <summary>A new device writes a request file. Prints its code.</summary>
    public static void Request(string home, string name, string file)
    {
        using var engine = new Engine(home, false);
        engine.Setup(false, "x");
        var request = engine.JoinWithoutStore(name);
        File.WriteAllBytes(file, request.Bytes);
        Console.WriteLine(request.Code.Letters);
    }

    /// <summary>The device with this home answers a request file with a sign-in file. Prints both codes.</summary>
    public static void Answer(string home, string password, string request, string signin)
    {
        using var engine = new Engine(home, false);
        engine.Unlock(password);
        engine.OpenVault(engine.Vaults().First().LocalId);
        engine.Sync();
        var bytes = File.ReadAllBytes(request);
        Console.WriteLine(Bridge.InspectRequest(bytes).Code.Letters);
        var answer = engine.ApproveRequestFile(bytes, password);
        File.WriteAllBytes(signin, answer.Bytes);
        Console.WriteLine(answer.Code.Letters);
    }

    /// <summary>A new device with this home shows its request as QR codes.</summary>
    public static void RequestQr(string home, string name, string screen)
    {
        using var engine = new Engine(home, false);
        engine.Setup(false, "x");
        engine.JoinWithoutStore(name);
        Pictures.Draw(screen, engine.JoinRequest().Frames);
    }

    /// <summary>The device with this home reads such a request, approves it and shows the answer.</summary>
    public static void AnswerQr(string home, string password, string seen, string shown)
    {
        using var engine = new Engine(home, false);
        engine.Unlock(password);
        engine.OpenVault(engine.Vaults().First().LocalId);
        engine.Sync();
        var request = Pictures.Read(seen);
        Console.WriteLine(Bridge.InspectRequest(request).Name);
        Pictures.Draw(shown, engine.ApproveRequestQr(request, password));
        engine.Sync();
    }

    /// <summary>The new device reads the answer. Prints the vault it is in now.</summary>
    public static void FinishQr(string home, string seen, string store)
    {
        using var engine = new Engine(home, false);
        engine.Unlock("x");
        engine.OpenVault(engine.Vaults().Single().LocalId);
        var done = (QrJoin.Joined)engine.FinishQrAt(Pictures.Read(seen), new StorePlace.Address(store, "", ""));
        Console.WriteLine($"{done.JoinedValue.View.Name}: {done.JoinedValue.View.Items.Length}");
    }

    private static Engine Open(string folder, string home, string password)
    {
        var engine = new Engine(Path.Combine(folder, home), false);
        engine.Unlock(password);
        engine.OpenVault(engine.Vaults().Single(v => v.Name == "Personal").LocalId);
        return engine;
    }

    private static void Vault(Engine engine, string folder, string name, string password)
    {
        var store = Directory.CreateDirectory(Path.Combine(folder, "store-" + name)).FullName;
        engine.CreateVault(store, "", "", name, "Test PC", password);
    }

    private static string Item(Engine engine, string template, string title, string[] tags, params (string Name, string Value)[] fields) =>
        engine.SaveItem(new Draft(null, template, title, fields.Select(f => new DraftField(f.Name, f.Value, null)).ToArray(), tags));
}
