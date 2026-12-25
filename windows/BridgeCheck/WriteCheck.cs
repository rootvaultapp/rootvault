using System.Diagnostics;
using Rootvault.App;
using Rootvault.Core;

namespace Rootvault.BridgeCheck;

/// <summary>What the app does to change a vault and to sync it with a second device over a folder.</summary>
internal static class WriteCheck
{
    private const string Master = "pw";
    private static readonly ItemFilterSpec Active = new(true, false, false, [], [], false);

    private static Action<bool, string> check = (_, _) => { };

    public static void Run(string temp, Action<bool, string> report)
    {
        check = report;
        Text();
        Generator();
        var folder = Path.Combine(temp, "write");
        var store = Directory.CreateDirectory(Path.Combine(folder, "store")).FullName;
        using var first = new Engine(Path.Combine(folder, "first"), true);
        using var second = new Engine(Path.Combine(folder, "second"), true);
        first.Setup(true, Master);
        first.CreateVault(store, "", "", "Shared", "PC", Master);
        second.Setup(false, "other");
        Devices.Join(first, second, store, Master, "Laptop");
        Items(first);
        Form(first);
        SshKeys(first);
        Sync(first, second);
        Trash(first, second);
        Offline(first, second, store);
        LockDuringSync(Path.Combine(folder, "first"));
        Rollback(first, store, Path.Combine(folder, "old"));
        Fork(first, second, store, folder);
    }

    private static T? Fails<T>(Action action) where T : Exception
    {
        try
        {
            action();
            return null;
        }
        catch (T e)
        {
            return e;
        }
    }

    private static void SshKeys(Engine engine)
    {
        Console.WriteLine("ssh keys");
        var clock = Stopwatch.StartNew();
        var key = engine.GenerateSshKey("server", "the right one");
        check(true, $"a key with a passphrase (made in {clock.ElapsedMilliseconds} ms)");
        Draft Form(string? item, params (string Name, string Value)[] values) => new(item, "ssh_key", "Server key", [.. values.Select(v => new DraftField(v.Name, v.Value, null))], []);
        clock.Restart();
        check(engine.KeyWarning(Form(null, ("private_key", key.PrivateKey), ("passphrase", "the right one"))) == null, $"fits it (tried in {clock.ElapsedMilliseconds} ms)");
        // The form writes line breaks another way.
        check(engine.KeyWarning(Form(null, ("private_key", key.PrivateKey.Replace("\n", "\r\n")), ("passphrase", "the right one"))) == null, "also with the line breaks of Windows");
        var id = engine.SaveForm(Form(null, ("private_key", key.PrivateKey), ("passphrase", "the right one")), null, []);
        check(engine.KeyWarning(Form(id, ("passphrase", "a wrong one")))?.Title == "The passphrase does not fit the key", "a wrong one is noticed, with only the changed field given");
        check(engine.KeyWarning(Form(id, ("passphrase", "")))?.Title == "The passphrase is missing", "a missing one too");
        check(engine.KeyWarning(Form(id, ("private_key", engine.GenerateSshKey("server", "").PrivateKey)))?.Title == "This key has no passphrase", "and one for a key that is not encrypted");
        check(engine.KeyWarning(Form(id, ("notes", "x"))) == null, "nothing is asked when neither changes");
        engine.DeleteItem(id);
        engine.PurgeItem(id);
    }

    private static void Text()
    {
        Console.WriteLine("text the app may save");
        check(SecretText.IsText("Zürich 🔑 \0") && SecretText.IsText("") && !SecretText.IsText("x\ud83d") && !SecretText.IsText("\udd11x") && !SecretText.IsText("\udd11\ud83d"), "half a character is noticed before it is saved");
    }

    private static void Generator()
    {
        Console.WriteLine("generator");
        var defaults = Bridge.GeneratorDefaults();
        var clock = Stopwatch.StartNew();
        var longest = Bridge.GeneratePassword(defaults.Password with { Length = 1024 });
        var made = clock.ElapsedMilliseconds;
        clock.Restart();
        Bridge.PasswordStrength(longest.Value + "x", longest.Value, longest.Bits, []);
        check(longest.Value.Length == 1024, $"a password of 1024 characters (made in {made} ms, a change of it rated in {clock.ElapsedMilliseconds} ms)");
        check(Bridge.GeneratePassword(new PasswordOpts(1, true, false, false, false, false, new Exactly(null, null, null, null))).Value.Length == 1, "one of 1 character");
        var exact = Bridge.GeneratePassword(defaults.Password with { Length = 30, Exact = new Exactly(null, null, 7, 1) }).Value;
        check(exact.Count(char.IsAsciiDigit) == 7 && exact.Count(c => !char.IsAsciiLetterOrDigit(c)) == 1, "exact numbers of characters of a set");
        check(Fails<RvException.Invalid>(() => Bridge.GeneratePassword(defaults.Password with { Length = 3, Exact = new Exactly(null, null, 7, null) }))?.msg.Length > 0, "options that do not fit give a message");
        check(Bridge.GeneratePassphrase(new PassphraseOpts(64, " ", true, true, true)).Value.Split(' ').Length == 64, "a passphrase of 64 words");
        check(Bridge.GenerateUsername(new UsernameOpts(false, 64, 0, false)).Value.Length == 64 && Bridge.GenerateUsername(new UsernameOpts(true, 0, 1024, true)).Value.Length > 1024, "the longest user names");
        check(Bridge.PlusAddress("alice@example.org", Bridge.SiteLabel("https://login.example.co.uk/x") ?? "") == "alice+example@example.org", "an address for a site");
    }

    private static string ValueFor(FieldType kind) => kind switch
    {
        FieldType.Totp => "JBSWY3DPEHPK3PXP",
        FieldType.Bool => "yes",
        FieldType.Date => "2026-12-24",
        FieldType.Url => "https://example.org",
        FieldType.Email => "alice@example.org",
        FieldType.Multiline => "first line\nsecond line",
        _ => "välue 🔑",
    };

    private static void Items(Engine engine)
    {
        Console.WriteLine("items");
        var types = engine.Templates();
        var wrong = new List<string>();
        foreach (var type in types)
        {
            var id = engine.SaveItem(new Draft(null, type.Id, type.Name, [.. type.Fields.Select(f => new DraftField(f.Key, ValueFor(f.Kind), null))], ["All types"]));
            var back = engine.Item(id);
            if (back.TemplateName != type.Name || back.Fields.Length != type.Fields.Length || type.Fields.Any(f => engine.FieldValue(id, f.Key) != ValueFor(f.Kind))) wrong.Add(type.Name);
        }
        check(types.Length > 5 && wrong.Count == 0, $"one item of each of the {types.Length} types, with all fields ({string.Join(", ", wrong)})");

        var kinds = Enum.GetValues<FieldType>();
        var own = engine.SaveItem(new Draft(null, "note", "Own fields", [.. kinds.Select(k => new DraftField($"Own {k}", ValueFor(k), k))], []));
        check(engine.Item(own).Fields.Select(f => f.Kind).Order().SequenceEqual(kinds.Order()), "own fields of every kind");
        check(Fails<RvException>(() => engine.SaveItem(new Draft(null, "login", "", [], []))) != null, "an item without a title or a web address is refused");
        var named = engine.SaveItem(new Draft(null, "login", "", [new DraftField("url", "https://shop.example.net/login", null)], []));
        check(engine.Item(named).Title == "shop.example.net", "an empty title comes from the web address");
    }

    private static void Form(Engine engine)
    {
        Console.WriteLine("changes from the form");
        var id = engine.SaveItem(new Draft(null, "login", "Mail", [new DraftField("username", "alice", null), new DraftField("password", "one", null), new DraftField("PIN", "1234", FieldType.Secret)], ["Work"]));
        var opening = engine.ItemForEdit(id);
        var work = opening.SelectedTagIds.Single();
        var pin = opening.Fields.Single(f => f.Label == "PIN").Key;
        // Meanwhile something else changes.
        engine.SetField(id, "username", "alice2");
        engine.SaveItemChanges(new Draft(id, "login", opening.Title, [new DraftField("password", "two", null)], ["New"]), new DraftChanges(opening.Title, [pin], [], [work]));
        var now = engine.Item(id);
        check(engine.FieldValue(id, "password") == "two" && engine.FieldValue(id, "username") == "alice2", "only the changed fields are written");
        check(now.Tags.SequenceEqual(["New"]) && now.Fields.All(f => f.Label != "PIN"), "a new tag, a tag taken off and a removed field");
        var history = engine.ItemHistory(id).Single(h => h.Key == "password");
        var old = history.Entries.Single(e => !e.Current);
        check(old.Sensitive && old.Value == null && engine.ItemHistoryValue(id, "password", old.Version) == "one", "the old password is in the history, and fetched only when asked for");
        engine.PutBack(id, "password", old.Version);
        check(engine.FieldValue(id, "password") == "one" && engine.ItemHistory(id).Any(h => h.Entries.Any(e => e.Removed)), "it can be used again, and the removed field is in the history too");
        engine.SetArchived(id, true);
        check(engine.FindItems("Mail", Active).ElsewhereArchived == 1 && engine.FindItems("Mail", Active with { Active = false, Archived = true }).Items.Length == 1, "the archive");
        engine.SetArchived(id, false);
    }

    private static void Sync(Engine first, Engine second)
    {
        Console.WriteLine("sync with a second device");
        var id = first.SaveItem(new Draft(null, "login", "Together", [new DraftField("username", "alice", null), new DraftField("password", "start", null)], []));
        check(first.LocalView().Unsynced, "a change is saved here first and waits for the upload");
        check(!first.Sync().Unsynced && second.Sync().Items.Any(i => i.Title == "Together"), "after a sync the other device has it");
        var mark = first.ItemMark(id);
        // Both change it, without a sync in between.
        first.SetField(id, "username", "from first");
        first.SetField(id, "password", "older");
        Thread.Sleep(20);
        second.SetField(id, "password", "newer");
        first.Sync();
        second.Sync();
        first.Sync();
        check(new[] { first, second }.All(e => e.FieldValue(id, "username") == "from first" && e.FieldValue(id, "password") == "newer"), "changes of both devices meet; of one field the newer value counts");
        check(first.ItemMark(id) != mark, "the item on screen is known to be different");
        check(first.Item(id).Conflict && first.ItemHistory(id).Any(h => h.Entries.Any(e => e.Lost)), "the item says so, and the other value is in the history");
        first.AckConflict(id);
        check(!first.Item(id).Conflict, "the note goes away when it was seen");
        first.RecordGenerated("password", "gen 1");
        first.SavePreset("Long", new GenSettings.Passphrase(new PassphraseOpts(9, "-", false, false, false)));
        first.Sync();
        second.Sync();
        var made = second.GeneratorHistory().Single(h => h.Kind == "password");
        check(made.Value == null && second.HistoryValue(made.Id) == "gen 1" && second.GeneratorPresets().Single().Name == "Long", "generated values and presets are synced");
    }

    private static void Trash(Engine first, Engine second)
    {
        Console.WriteLine("trash");
        string Add(string title) => first.SaveItem(new Draft(null, "note", title, [new DraftField("notes", "x", null)], []));
        var (gone, back) = (Add("Gone"), Add("Back"));
        first.Sync();
        second.Sync();
        check(Fails<RvException>(() => first.PurgeItem(gone)) != null, "only what is in the trash can be deleted for good");
        first.DeleteItem(gone);
        first.DeleteItem(back);
        check(first.Item(gone).TrashNote == "in 30 days" && first.FindItems("Gone", Active).ElsewhereTrash == 1, "the trash says when it deletes something");
        first.Sync();
        second.Sync();
        first.PurgeItem(gone);
        first.PurgeItem(back);
        second.RestoreItem(back);
        first.Sync();
        second.Sync();
        first.Sync();
        check(new[] { first, second }.All(e => Fails<RvException>(() => e.Item(gone)) != null), "deleted for good on one device, it goes from the other");
        check(new[] { first, second }.All(e => e.Item(back).TrashNote == null), "but not when somebody took it out of the trash there");
    }

    private static void Offline(Engine first, Engine second, string store)
    {
        Console.WriteLine("without the store");
        var away = store + " away";
        Directory.Move(store, away);
        var id = first.SaveItem(new Draft(null, "note", "Written offline", [new DraftField("notes", "x", null)], []));
        var view = first.Sync();
        check(first.SyncIsOffline() && view.SyncError != null && view.Unsynced && view.Items.Any(i => i.Id == id), $"the vault stays usable and says why ({view.SyncError})");
        Directory.Move(away, store);
        view = first.Sync();
        check(!first.SyncIsOffline() && view.SyncError == null && !view.Unsynced && second.Sync().Items.Any(i => i.Id == id), "back again, the change is uploaded");
    }

    /// <summary>
    /// The worker of the app, while its sync takes long: the check holds the lock of the home
    /// folder, which a sync needs, so it waits like for a slow store.
    /// </summary>
    private static void LockDuringSync(string home)
    {
        Console.WriteLine("lock during a sync");
        var worker = new VaultWorker(home);
        worker.Run(e =>
        {
            e.Unlock(Master);
            e.OpenVault(e.Vaults().Single().LocalId);
            return true;
        }).Wait();
        using (var held = new FileStream(Path.Combine(home, "lock"), FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite))
        {
            held.Lock(0, long.MaxValue);
            var sync = worker.Sync();
            Thread.Sleep(300);
            var clock = Stopwatch.StartNew();
            var read = worker.Run(e => e.FindItems("", Active).Items.Length);
            check(read.Wait(2000) && read.Result > 0 && !sync.IsCompleted, $"items can be read meanwhile ({clock.ElapsedMilliseconds} ms)");
            clock.Restart();
            check(worker.Lock().Wait(5000) && !sync.IsCompleted, $"the vault locks at once ({clock.ElapsedMilliseconds} ms)");
            held.Unlock(0, long.MaxValue);
            check(Fails<AggregateException>(() => sync.Wait(20_000))?.InnerException is OperationCanceledException, "the result of the sync is thrown away");
        }
        check(!worker.Run(e => e.IsUnlocked()).Result, "and it stays locked");
        worker.Run(e =>
        {
            e.Unlock(Master);
            e.OpenVault(e.Vaults().Single().LocalId);
            return true;
        }).Wait();
        check(worker.Sync().Result.View.SyncError == null, "after unlocking again it syncs as before");
        worker.Lock().Wait();
    }

    private static void Rollback(Engine first, string store, string old)
    {
        Console.WriteLine("warnings");
        Devices.Copy(store, old);
        first.SaveItem(new Draft(null, "note", "After the copy", [new DraftField("notes", "x", null)], []));
        first.Sync();
        var good = store + " good";
        Directory.Move(store, good);
        Directory.Move(old, store);
        var view = first.Sync();
        check(view.ReadOnly && view.Alerts.Any(a => a.Kind == AlertKind.Rollback), $"an old copy in place of the store is noticed ({view.Alerts.FirstOrDefault()?.Message})");
        check(Fails<RvException.ReadOnly>(() => first.SaveItem(new Draft(null, "note", "x", [], []))) != null, "then nothing can be changed");
        Directory.Delete(store, recursive: true);
        Directory.Move(good, store);
        foreach (var alert in view.Alerts) view = first.DismissAlert(alert.Id);
        check(!view.ReadOnly, "until the alert is dismissed");
    }

    private static void Fork(Engine first, Engine second, string store, string folder)
    {
        // Each device changes the master password without seeing the other's change.
        second.Sync();
        var (before, one) = (Path.Combine(folder, "before"), Path.Combine(folder, "one"));
        Devices.Copy(store, before);
        first.ChangeSecurity(SecurityChange.ChangeMaster, Master, "first pw", "first pw");
        Directory.Move(store, one);
        Directory.Move(before, store);
        second.ChangeSecurity(SecurityChange.ChangeMaster, Master, "second pw", "second pw");
        Devices.Copy(one, store);
        var view = first.Sync();
        check(view.ReadOnly && view.Alerts.Any(a => a.Kind == AlertKind.Fork) && first.Fork() != null, $"a fork is noticed ({view.Alerts.FirstOrDefault(a => a.Kind == AlertKind.Fork)?.Message})");
    }
}
