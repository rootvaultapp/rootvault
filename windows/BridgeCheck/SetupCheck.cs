using Rootvault.App;
using Rootvault.Core;

namespace Rootvault.BridgeCheck;

/// <summary>Setting up, pairing, moving and leaving vaults, and settling a fork, as the app does it.</summary>
internal static class SetupCheck
{
    private const string Master = "pw";

    private static Action<bool, string> check = (_, _) => { };
    private static string temp = "";

    public static void Run(string folder, Action<bool, string> report)
    {
        check = report;
        temp = Directory.CreateDirectory(Path.Combine(folder, "setup")).FullName;
        First();
        Cloud();
        WithFiles();
        Devices_();
        LinksAndRemoval();
        ImportAndExport();
        foreach (var choice in new[] { "keep", "merge", "compromised" }) Fork(choice);
    }

    private static StorePlace At(string folder) => new StorePlace.Address(folder, "", "");

    private static string Folder(string name) => Directory.CreateDirectory(Path.Combine(temp, name)).FullName;

    private static Engine Ready(string name, string secret = Master, bool master = true)
    {
        var engine = new Engine(Path.Combine(temp, name), true);
        engine.Setup(master, secret);
        return engine;
    }

    private static T? Fails<T>(Action action) where T : RvException
    {
        try
        {
            action();
        }
        catch (T e)
        {
            return e;
        }
        catch (RvException e)
        {
            Console.WriteLine($"       got {e.GetType().Name} instead: {Errors.Text(e)}");
        }
        return null;
    }

    private static bool Same(PairingCode a, PairingCode b) => a.Letters == b.Letters && a.Emojis.SequenceEqual(b.Emojis);

    private static void First()
    {
        Console.WriteLine("first start");
        using var engine = new Engine(Path.Combine(temp, "first"), true);
        var missing = Path.Combine(temp, "first store", "new");
        check(Fails<RvException.Invalid>(() => engine.CheckPlace(At(Folder("empty")), true)) is { } none && none.msg.Contains("no vault here"), "joining an empty folder is explained before anything is written");
        engine.CheckPlace(At(missing), false);
        check(!engine.IsSetUp() && !Directory.Exists(missing), "looking at a place changes nothing");
        engine.Setup(true, Master);
        check(Fails<RvException>(() => engine.JoinVaultAt(At(Folder("empty")), "PC")) != null && engine.UndoSetup() && !engine.IsSetUp(), "a first vault that does not work leaves no keystore");
        engine.Setup(true, Master);
        check(engine.CreateVaultAt(At(missing), "First", "PC", Master) is Opened.Vault { View.Name: "First" } && engine.IsSetUp(), "the next try works, also in a folder that is not there yet");
        check(engine.UnlockInfo() is { Linked: true, MasterVault: "First" } && engine.UnlocksWithThisVault(), "it unlocks with the master password of that vault");
        check(Fails<RvException>(() => engine.CreateVaultAt(At(missing), "Again", "PC", Master)) == null, "the same place again opens the vault that is there");
    }

    private static void Cloud()
    {
        Console.WriteLine("Nextcloud and WebDAV (a server of this test, only on this computer)");
        using var server = new CloudServer(Path.Combine(temp, "cloud"));
        using var first = Ready("cloud-first");
        using var login = NextcloudLogin.Start(server.Address);
        check(login.LoginUrl().StartsWith(server.Address, StringComparison.Ordinal) && login.Poll() == null, "a login in the browser waits for the user");
        check(Fails<RvException.Invalid>(() => first.CheckPlace(new StorePlace.Nextcloud(login, "Rootvault"), false)) != null, "and cannot be used before");
        server.Approved = true;
        check(login.Poll() is { } account && account.Contains(CloudServer.User), "then it knows the account");
        var place = new StorePlace.Nextcloud(login, "Vaults/Mine & yours");
        first.CheckPlace(place, false);
        first.CreateVaultAt(place, "Cloud", "PC", Master);
        first.SaveItem(new Draft(null, "note", "Hello", [], []));
        check(first.Sync() is { SyncError: null, Unsynced: false } && first.StoreLogin() is { HasSecret: true, User: CloudServer.User }, "a vault in a folder of the account");

        using var second = Ready("cloud-second", "other", false);
        StorePlace typed(string password) => new StorePlace.NextcloudPassword(server.Address, CloudServer.User, password, "Vaults/Mine & yours");
        check(Fails<RvException.Auth>(() => second.CheckPlace(typed("wrong"), true)) != null, "a wrong app password is refused");
        second.CheckPlace(typed(CloudServer.AppPassword), true);
        var code = ((Opened.Joining)second.JoinVaultAt(typed(CloudServer.AppPassword), "Laptop")).Code!;
        check(second.PollJoin() == null, "a second device with an app password waits for approval");
        first.Sync();
        var request = first.PendingRequests().Single();
        check(Same(request.Code, code) && request.Name == "Laptop", "both show the same code");
        check(code.Emojis.All(e => EmojiNames.Of(e) is { Length: > 2 } name && name.All(char.IsAscii)), $"every emoji has a name for screen readers ({string.Join(", ", code.Emojis.Select(EmojiNames.Of))})");
        check(Fails<RvException.WrongPassword>(() => first.ApproveRequest(request.Id, "wrong")) != null && first.PendingRequests().Length == 1, "a wrong master password approves nobody");
        first.ApproveRequest(request.Id, Master);
        check(second.PollJoin() is { View.Name: "Cloud" } joined && joined.View.Items.Length == 1, "after the approval it has the vault");

        // Moving, and logging in again.
        var plain = new StorePlace.Address(server.WebDav + "/Elsewhere", CloudServer.User, CloudServer.AppPassword);
        check(first.MoveStore(plain).Contains("files copied") && first.StoreLocation().EndsWith("/Elsewhere", StringComparison.Ordinal), "a move to another WebDAV folder");
        check(first.MoveStore(plain) == "The login works and is saved.", "the same place again only logs in");
        check(Fails<RvException.Auth>(() => first.ChangeStoreSecret("wrong")) != null && first.Sync().SyncError == null, "a password that does not work is not kept");
        first.ChangeStoreSecret(CloudServer.AppPassword);
        var local = Folder("from cloud");
        first.MoveStore(At(local));
        check(Directory.Exists(Path.Combine(local, "chain")) && first.StoreLogin() is { HasSecret: false }, "a move into a folder");

        server.Dispose();
        check(Fails<RvException.Offline>(() => first.CheckPlace(plain, true)) != null, "a server that is away is RvException.Offline");
        check(second.Sync().SyncError != null && second.SyncIsOffline(), "the device that still uses it keeps its copy");
        check(Bridge.SshServer(new StorePlace.Sftp("nas.example.org", "2222", "alice", "x", "Vault")) == "sftp://alice@nas.example.org:2222/~/Vault"
            && Bridge.SshServer(new StorePlace.Sftp("nas.example.org", "", "alice", "", "Vault")) == null && Bridge.SshServer(plain) == null, "only SFTP with a password needs the server's key compared");
        check(Fails<RvException.Invalid>(() => first.CheckPlace(new StorePlace.Sftp("nas.example.org", "", "alice", "x", "Vault"), false)) != null, "and is not tried before that");
    }

    private static void WithFiles()
    {
        Console.WriteLine("joining with files");
        using var first = Ready("files-first");
        using var second = Ready("files-second", "other", false);
        var store = Folder("files store");
        first.CreateVaultAt(At(store), "Files", "PC", Master);
        var made = second.JoinWithoutStore("Laptop");
        var info = Bridge.InspectRequest(second.JoinRequest().Bytes);
        check(Same(info.Code, made.Code) && info.Name == "Laptop", "the request file shows the same code on both");
        check(Fails<RvException>(() => Bridge.InspectRequest([1, 2, 3])) != null, "any other file is refused");
        var answer = first.ApproveRequestFile(made.Bytes, Master);
        // Sync tools copy the store to the second computer.
        var copy = Path.Combine(temp, "files copy");
        Devices.Copy(store, copy);
        check(second.SigninFileStore(answer.Bytes) == store && second.SigninFileStore([1, 2, 3]).Length == 0, "the sign-in file names the other device's folder");
        check(Fails<RvException>(() => second.OpenSigninAt([.. answer.Bytes.Reverse()], At(copy))) != null, "a changed sign-in file is refused");
        check(Same(second.OpenSigninAt(answer.Bytes, At(copy)), answer.Code), "the second code is the same on both");
        check(second.ConfirmSignin().View.Name == "Files" && second.Members().Length == 2, "then it is in");
    }

    private static void Devices_()
    {
        Console.WriteLine("devices");
        using var first = Ready("devices-first");
        using var second = Ready("devices-second", "other", false);
        var store = Folder("devices store");
        first.CreateVaultAt(At(store), "Devices", "PC", Master);
        second.JoinVaultAt(At(store), "Unknown");
        first.Sync();
        first.RejectRequest(first.PendingRequests().Single().Id);
        check(first.PendingRequests().Length == 0 && first.Members().Length == 1, "a rejected request is gone");
        second.CancelJoin();
        check(second.Vaults().Length == 0 && second.UndoSetup() && !second.IsSetUp(), "a cancelled first join leaves nothing");
        second.Setup(false, "other");
        Devices.Join(first, second, store, Master, "Laptop");
        var member = first.Members().Single(m => !m.ThisDevice);
        check(member is { Name: "Laptop", AddedBy: "PC" } && first.DeviceHistory().Length == 2, "the second device is in the list and in the history");
        check(Fails<RvException.WrongPassword>(() => first.Revoke(member.Id, "wrong")) != null && first.Members().Length == 2, "a wrong master password removes nobody");
        first.Revoke(member.Id, Master);
        var view = second.Sync();
        check(first.Members().Length == 1 && view is { Status: VaultStatus.Revoked, ReadOnly: true }, "a removed device notices that and cannot change anything");

        // Secrets of this computer.
        check(Fails<RvException.Invalid>(() => first.ChangeSecurity(SecurityChange.NewUnlock, Master, "a", "b")) != null, "two different new secrets are refused");
        first.ChangeSecurity(SecurityChange.NewUnlock, Master, "pin", "pin");
        check(!first.UnlockIsMaster() && !first.UnlocksWithThisVault(), "a separate unlock secret");
        first.ChangeSecurity(SecurityChange.ChangeMaster, Master, "better", "better");
        first.Lock();
        first.Unlock("pin");
        first.OpenVault(first.Vaults().Single().LocalId);
        first.ChangeSecurity(SecurityChange.LinkMaster, "better", "", "");
        first.Lock();
        check(Fails<RvException.WrongPassword>(() => first.Unlock("pin")) != null, "the new master password unlocks after linking, the old secret does not");
        first.Unlock("better");
    }

    private static void LinksAndRemoval()
    {
        Console.WriteLine("several vaults");
        using var first = Ready("links-first");
        using var second = Ready("links-second", "other", false);
        var (own, family) = (Folder("own store"), Folder("family store"));
        first.CreateVaultAt(At(family), "Family", "PC", "family pw");
        first.CreateVaultAt(At(own), "Own", "PC", Master);
        var other = first.Links().Linkable.Single();
        check(Fails<RvException.WrongPassword>(() => first.CreateLink(other.LocalId, "wrong")) != null, "a link needs the other vault's master password");
        first.CreateLink(other.LocalId, "family pw");
        check(first.Links() is { Links: [{ Name: "Family", Here: true }], Linkable.Length: 0 }, "two vaults of one computer are linked");
        Devices.Join(first, second, own, Master, "Laptop");
        var link = second.Links().Links.Single();
        check(!link.Here && second.OpenLink(link.Id) == "Family" && second.Vaults().Length == 2 && second.View().Name == "Own", "the second device adds itself through the link, and the open vault stays open");
        second.RemoveLink(link.Id);
        check(second.Links().Links.Length == 0, "a link can be removed");
        var family2 = second.Vaults().Single(v => v.Name == "Family").LocalId;
        second.RemoveVault(family2);
        check(second.Vaults().Single().Name == "Own" && second.View().Name == "Own" && Directory.Exists(Path.Combine(family, "chain")), "a vault is removed from this computer, and its store stays");
        second.RemoveVault(second.View().LocalId);
        check(second.Vaults().Length == 0 && Fails<RvException>(() => second.View()) != null, "also the open one");

        // Another copy of a vault this computer has.
        var copy = Path.Combine(temp, "own copy");
        Devices.Copy(own, copy);
        check(first.JoinVaultAt(At(copy), "PC") is Opened.Copy { Name: "Own" } && first.ResolveCopy(true) is Opened.Vault && first.StoreLocation() == copy, "another copy of a vault asks, and can take the place of the old one");
    }

    private static void ImportAndExport()
    {
        Console.WriteLine("import and export");
        using var engine = Ready("export");
        engine.CreateVaultAt(At(Folder("export store")), "Out: 1/2", "PC", Master);
        engine.SaveItem(new Draft(null, "login", "Mail", [new DraftField("password", "välue 🔑", null)], ["Work"]));
        var folder = Folder("exports");
        var names = Enum.GetValues<ExportKind>().ToDictionary(k => k, k => Path.Combine(folder, engine.ExportName(k, "2026-12-25")));
        check(Path.GetFileName(names[ExportKind.Csv]) == "Out- 1-2-2026-12-25.csv", "the name of the file is one Windows takes");
        check(Fails<RvException.WrongPassword>(() => engine.ExportTo(names[ExportKind.Json], "wrong", "", null, ExportKind.Json, null)) != null && Directory.GetFiles(folder).Length == 0, "without the master password nothing is written");
        engine.ExportTo(names[ExportKind.Encrypted], Master, "", "Work", ExportKind.Encrypted, "file pw");
        engine.ExportTo(names[ExportKind.Json], Master, "", null, ExportKind.Json, null);
        engine.ExportTo(names[ExportKind.Csv], Master, "mail", null, ExportKind.Csv, null);
        check(Directory.GetFiles(folder).Length == 3 && !File.ReadAllText(names[ExportKind.Encrypted]).Contains("välue") && File.ReadAllText(names[ExportKind.Json]).Contains("välue"), "one file each, and only the encrypted one hides the password");
        foreach (var kind in Enum.GetValues<ExportKind>())
        {
            engine.CreateVaultAt(At(Folder($"import {kind}")), $"In {kind}", "PC", Master);
            var needed = engine.ImportNeedsPassphrase(names[kind]);
            if (needed) check(Fails<RvException>(() => engine.ImportFrom(names[kind], "wrong")) != null, "a wrong passphrase is refused");
            var message = engine.ImportFrom(names[kind], needed ? "file pw" : null);
            check(needed == (kind == ExportKind.Encrypted) && engine.View().Items.Length == 1, $"{kind}: {message}");
        }
    }

    private static void Fork(string choice)
    {
        Console.WriteLine($"a fork: {choice}");
        var name = $"fork-{choice}";
        using var first = Ready(name + "-first");
        using var second = Ready(name + "-second", "other", false);
        var store = Folder(name + " store");
        first.CreateVaultAt(At(store), "Forked", "PC", Master);
        Devices.Join(first, second, store, Master, "Laptop");
        Demo.MakeFork(first, second, store, Path.Combine(temp, name), Master, true);
        var view = first.Sync();
        var fork = first.Fork();
        check(view.ReadOnly && fork is { Branches.Length: 2 } && fork.Branches.All(b => b.Member), "two versions of the devices, and both devices see it");
        check(Fails<RvException>(() => first.DismissAlert(view.Alerts.Single(a => a.Kind == AlertKind.Fork).Id)) != null, "it cannot be dismissed");
        var mine = (uint)Array.FindIndex(fork!.Branches, b => b.Author == "PC");
        ForkResolution how = choice switch
        {
            "keep" => new ForkResolution.Keep(mine),
            "merge" => new ForkResolution.Merge(),
            _ => new ForkResolution.Compromised(),
        };
        var changed = how is ForkResolution.Compromised;
        check(Fails<RvException.WrongPassword>(() => first.ResolveFork(how, "wrong", changed ? "new pw" : "", changed ? "new pw" : "")) != null, "a wrong master password settles nothing");
        view = first.ResolveFork(how, Master, changed ? "new pw" : "", changed ? "new pw" : "");
        second.Sync();
        var names = first.Members().Select(m => m.Name).Order();
        string[] expected = choice switch
        {
            "keep" => ["Laptop", "PC", "Tablet"],
            "merge" => ["Laptop", "PC", "Phone", "Tablet"],
            _ => ["Laptop", "PC"],
        };
        check(!view.ReadOnly && names.SequenceEqual(expected) && second.Sync() is { ReadOnly: false }, $"settled for both devices ({string.Join(", ", names)})");
        if (!changed) return;
        first.Lock();
        first.Unlock("new pw");
        check(first.IsUnlocked(), "the new master password unlocks this computer");
    }
}
