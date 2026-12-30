// Checks the C# side of the bridge (crates/rootvault-ffi) without a window: errors, text,
// object lifetime, memory, and callbacks from Rust into C# on Rust's own thread.
//
//   bridge-check                      run the checks in a new temporary folder
//   bridge-check demo <folder> <pw>   make a test installation there for ui-test.ps1: home, stores,
//                                     and "other", the home of a second device; the key
//                                     derivation has the normal cost, as in real use
//   bridge-check change <folder> <pw> <item> <field> <value>
//                                     let that second device change an item and sync
//   bridge-check tag <folder> <pw> <tag> <name> <color>
//                                     let it give a tag another name and color, and sync
//   bridge-check fork <folder> <pw>  let the first two devices of the vault disagree about its devices
//   bridge-check ask <home> <store> <name>
//                                     a new device asks to join the vault in a folder; prints its code
//   bridge-check approve <home> <pw>  a device lets in whoever asks to join its vault
//   bridge-check request <home> <name> <file>
//                                     a new device writes its request file; prints its code
//   bridge-check answer <home> <pw> <request> <signin>
//                                     a device answers that file with a sign-in file; prints both codes
//   bridge-check serve <folder>       be a Nextcloud server on this computer until the input ends;
//                                     prints its address (user alice, app password apppw)
//   bridge-check files <folder> <port> <kilobytes per second>
//                                     serve the files in a folder to this computer until the input ends
//   bridge-check browsers <home>     serve the browser extension there until the input ends, as another
//                                     Rootvault app would; prints "listens" or "taken"
//   bridge-check scan <pid> <text>    how often a running program has the text in its memory
//   bridge-check memory               print how much memory an unlock and 20 locks leave in use
//                                     (takes six minutes)

using System.Diagnostics;
using Rootvault.Core;

namespace Rootvault.BridgeCheck;

internal static class Program
{
    private const string Tricky = "Zürich ÄÖÜß – “Käse” 日本語 👩‍👩‍👧‍👦🔐 e\u0301";
    private const string VaultName = "Tresor Müller 👩‍👩‍👧‍👦 e\u0301";
    private static int failures;

    private static int Main(string[] args)
    {
        Console.OutputEncoding = System.Text.Encoding.UTF8;
        if (args is ["demo", var folder, var password])
        {
            Demo.Make(folder, password);
            return 0;
        }
        if (args is ["change", var installation, var master, var title, var field, var value])
        {
            Demo.Change(installation, master, title, field, value);
            return 0;
        }
        if (args is ["tag", var tagged, var tagMaster, var tag, var tagName, var color])
        {
            Demo.ChangeTag(tagged, tagMaster, tag, tagName, color);
            return 0;
        }
        if (args is ["fork", var forked, var forkMaster])
        {
            Demo.Fork(forked, forkMaster);
            return 0;
        }
        if (args is ["ask", var newHome, var newStore, var newName])
        {
            Demo.Ask(newHome, newStore, newName);
            return 0;
        }
        if (args is ["approve", var memberHome, var memberMaster])
        {
            Demo.Approve(memberHome, memberMaster);
            return 0;
        }
        if (args is ["request", var joinHome, var joinName, var requestFile])
        {
            Demo.Request(joinHome, joinName, requestFile);
            return 0;
        }
        if (args is ["answer", var answerHome, var answerMaster, var asked, var signinFile])
        {
            Demo.Answer(answerHome, answerMaster, asked, signinFile);
            return 0;
        }
        // The same with QR codes: the folders hold pictures of what one screen shows.
        if (args is ["request-qr", var codeHome, var codeName, var codeScreen])
        {
            Demo.RequestQr(codeHome, codeName, codeScreen);
            return 0;
        }
        if (args is ["answer-qr", var scanHome, var scanMaster, var seen, var shown])
        {
            Demo.AnswerQr(scanHome, scanMaster, seen, shown);
            return 0;
        }
        if (args is ["finish-qr", var endHome, var endSeen, var endStore])
        {
            Demo.FinishQr(endHome, endSeen, endStore);
            return 0;
        }
        if (args is ["draw-qr", var drawn, .. var texts])
        {
            Pictures.Draw(drawn, texts);
            return 0;
        }
        if (args is ["page", var pdf, var picture])
        {
            File.WriteAllBytes(picture, Pictures.Page(File.ReadAllBytes(pdf), 0));
            return 0;
        }
        if (args is ["serve", var files])
        {
            using var server = new CloudServer(files);
            Console.WriteLine(server.Address);
            while (Console.ReadLine() != null) { }
            return 0;
        }
        if (args is ["files", var served, var port, var speed])
        {
            using var server = new FileServer(served, int.Parse(port), int.Parse(speed));
            Console.WriteLine("listens");
            while (Console.ReadLine() != null) { }
            return 0;
        }
        if (args is ["browsers", var browserHome])
        {
            BrowserHolder.Run(browserHome);
            return 0;
        }
        if (args is ["scan", var process, var text])
        {
            Console.WriteLine(Scan.Count(int.Parse(process), text));
            return 0;
        }
        var temp = Directory.CreateTempSubdirectory("rootvault-bridge-check-").FullName;
        try
        {
            if (args is ["memory"])
            {
                MemoryUse.Measure(temp).Wait();
                return 0;
            }
            // First: only a process without windows can change its window station.
            ClipboardCheck.Run(Check);
            IdleCheck.Run(Check);
            DateCheck.Run(Check);
            TagCheck.Run(Check);
            Text(temp);
            Errors(temp);
            Lifetime(temp);
            Memory(temp);
            ManyThreads(temp);
            WriteCheck.Run(temp, Check);
            SetupCheck.Run(temp, Check);
            FeatureCheck.Run(temp, Check);
            PaperCheck.Run(temp, Check);
            QrCheck.Run(temp, Check);
            WifiCheck.Run(temp, Check);
            HelloCheck.Run(temp, Check);
            // Last: the sealer stays installed until the process ends.
            Callbacks(temp);
        }
        finally
        {
            Directory.Delete(temp, recursive: true);
        }
        Console.WriteLine(failures == 0 ? "all checks passed" : $"{failures} check(s) failed");
        return failures == 0 ? 0 : 1;
    }

    private static void Check(bool ok, string what)
    {
        Console.WriteLine($"{(ok ? "  ok  " : "  FAIL")} {what}");
        if (!ok) failures++;
    }

    private static T? Catch<T>(Action action) where T : Exception
    {
        try
        {
            action();
        }
        catch (T e)
        {
            return e;
        }
        catch (Exception e)
        {
            Console.WriteLine($"       got {e.GetType().Name} instead");
        }
        return null;
    }

    private static Engine Create(string temp, string name, string secret = "pw")
    {
        var store = Directory.CreateDirectory(Path.Combine(temp, name, "store")).FullName;
        var engine = new Engine(Path.Combine(temp, name, "home"), true);
        engine.Setup(true, secret);
        engine.CreateVault(store, "", "", VaultName, "PC", secret);
        return engine;
    }

    private static string Add(Engine engine, string title, string password) =>
        engine.SaveItem(new Draft(null, "login", title, [new DraftField("username", "alice", null), new DraftField("password", password, null)], []));

    private static void Text(string temp)
    {
        Console.WriteLine("text");
        using var engine = Create(temp, "text ü 🔐", Tricky);
        var id = Add(engine, Tricky, Tricky + "\0end");
        Check(engine.View().Name == VaultName, "umlauts, emoji and combining marks in the vault's name");
        Check(engine.Item(id).Title == Tricky, "the same in an item's title");
        Check(engine.FieldValue(id, "password") == Tricky + "\0end", "the same and a null character in a secret");
        engine.Lock();
        engine.Unlock(Tricky);
        Check(engine.IsUnlocked(), "the same as the unlock secret, in a folder with such a name");
        engine.OpenVault(engine.Vaults().Single().LocalId);
        var large = new string('ä', 1 << 20);
        Check(engine.FieldValue(Add(engine, "large", large), "password") == large, "a value of 2 MiB");
        // Not text: half of an emoji. UTF-8 cannot hold it, so it must not get through unnoticed.
        var half = "x\ud83d";
        Check(engine.FieldValue(Add(engine, "half", half), "password") != half, "half a surrogate pair does not survive (the app has to refuse it as a password)");
    }

    private static void Errors(string temp)
    {
        Console.WriteLine("errors");
        using var engine = Create(temp, "errors");
        engine.Lock();
        Check(Catch<RvException.WrongPassword>(() => engine.Unlock("wrong")) != null, "a wrong password is RvException.WrongPassword");
        Check(!engine.IsUnlocked(), "and leaves it locked");
        Check(Catch<RvException>(() => engine.Vaults()) != null, "a call while locked fails");
        engine.Unlock("pw");
        var vault = engine.Vaults().Single();
        Check(engine.OpenVault(vault.LocalId) is Opened.Vault, "a Rust enum with data is a C# record");
        Check(Catch<RvException.Invalid>(() => engine.FieldValue(Add(engine, "a", "b"), "nope"))?.msg == "no such field", "the core's message arrives in RvException.Invalid.msg");
        Check(Catch<RvException>(() => engine.Item("nope")) is { } e && !string.IsNullOrEmpty(e.Message), "an unknown item fails with a message");
    }

    private static int Threads()
    {
        using var process = Process.GetCurrentProcess();
        return process.Threads.Count;
    }

    private static void Lifetime(string temp)
    {
        Console.WriteLine("lifetime");
        var home = Path.Combine(temp, "lifetime");
        new Engine(home, true).Dispose();
        Thread.Sleep(200);
        var before = Threads();
        var engines = Enumerable.Range(0, 50).Select(_ => new Engine(home, true)).ToList();
        var during = Threads();
        engines.ForEach(e => e.Dispose());
        Check(Until(() => Threads() <= before + 5) && during >= before + 50, $"Dispose ends the worker threads ({before} threads, {during} with 50 engines, then {Threads()})");
        Check(Catch<ObjectDisposedException>(() => engines[0].IsSetUp()) != null, "a call after Dispose throws ObjectDisposedException");
        engines.Clear();

        Forget(home);
        during = Threads();
        Check(during >= before + 45 && Until(() => { GC.Collect(); GC.WaitForPendingFinalizers(); return Threads() <= before + 5; }), $"the garbage collector ends forgotten ones ({during} threads, then {Threads()})");

        // Dispose while a call runs: the object lives until the call is done.
        var engine = Create(temp, "lifetime-busy");
        var calls = Enumerable.Range(0, 20).Select(_ => Task.Run(() => { try { return engine.View().Name.Length; } catch (ObjectDisposedException) { return 1; } })).ToArray();
        engine.Dispose();
        Check(Task.WhenAll(calls).Result.All(n => n > 0), "Dispose during calls from other threads is safe");
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static void Forget(string home)
    {
        for (var i = 0; i < 50; i++) _ = new Engine(home, true);
    }

    private static bool Until(Func<bool> condition)
    {
        for (var i = 0; i < 100; i++)
        {
            if (condition()) return true;
            Thread.Sleep(50);
        }
        return false;
    }

    private static long PrivateBytes()
    {
        GC.Collect(2, GCCollectionMode.Aggressive, true, true);
        GC.WaitForPendingFinalizers();
        using var process = Process.GetCurrentProcess();
        return process.PrivateMemorySize64;
    }

    private static void Memory(string temp)
    {
        Console.WriteLine("memory");
        using var engine = Create(temp, "memory");
        var secret = new string('s', 10_000);
        var ids = Enumerable.Range(0, 200).Select(i => Add(engine, $"Item {i} {Tricky}", secret)).ToArray();
        var filter = new ItemFilterSpec(true, false, false, [], [], false);
        void Round(int calls)
        {
            for (var i = 0; i < calls; i++)
            {
                if (engine.FindItems("item", filter).Items.Length != 200) throw new InvalidOperationException("lost items");
                if (engine.FieldValue(ids[i % ids.Length], "password").Length != 10_000) throw new InvalidOperationException("lost text");
                Catch<RvException>(() => engine.FieldValue(ids[0], "nope"));
            }
        }
        Round(1000);
        var first = PrivateBytes();
        var clock = Stopwatch.StartNew();
        Round(1000);
        var ms = clock.Elapsed.TotalMilliseconds / 1000;
        var second = PrivateBytes();
        Round(5000);
        var last = PrivateBytes();
        // 5000 rounds move about 50 MB of secrets and 1 000 000 list rows; a leak of any of them shows.
        Check(last - first < 8 << 20, $"memory stays level: {first >> 20} MiB after 1000 rounds, {second >> 20} after 2000, {last >> 20} after 7000 ({ms:0.00} ms a round of a 200-item search, a value and an error)");
    }

    private static void ManyThreads(string temp)
    {
        Console.WriteLine("threads");
        using var engine = Create(temp, "threads");
        var id = Add(engine, "x", Tricky);
        var wrong = 0;
        Parallel.For(0, 2000, new ParallelOptions { MaxDegreeOfParallelism = 16 }, _ =>
        {
            if (engine.FieldValue(id, "password") != Tricky) Interlocked.Increment(ref wrong);
        });
        Check(wrong == 0, "2000 calls from 16 threads");
    }

    /// <summary>Stands in for what a browser server or a TPM sealer of the app would be.</summary>
    private sealed class Sealer : PlatformSealer
    {
        public readonly HashSet<int> Threads = [];
        public Func<byte[]>? Answer;
        public int Calls;

        public SealedBlob Seal(byte[] auth, byte[] secret)
        {
            Note();
            return new SealedBlob(secret, auth);
        }

        public byte[] Unseal(SealedBlob blob, byte[] auth)
        {
            Note();
            if (Answer != null) return Answer();
            return auth.AsSpan().SequenceEqual(blob.PublicPart) ? blob.PrivatePart : throw new RvException.WrongPassword();
        }

        private void Note()
        {
            Calls++;
            lock (Threads) Threads.Add(Environment.CurrentManagedThreadId);
        }
    }

    private static void Callbacks(string temp)
    {
        Console.WriteLine("callbacks from Rust");
        var sealer = Install();
        // Only Rust holds the C# object's handle now; it must survive collections.
        for (var i = 0; i < 3; i++) { GC.Collect(); GC.WaitForPendingFinalizers(); }
        using var engine = Create(temp, "callbacks");
        Check(sealer.Calls > 0 && !sealer.Threads.Contains(Environment.CurrentManagedThreadId), $"the core calls C# on its own thread ({sealer.Calls} calls)");
        engine.Lock();
        engine.Unlock("pw");
        Check(engine.IsUnlocked(), "bytes go both ways (the keystore opens with what C# returned)");
        engine.Lock();
        Check(Catch<RvException.WrongPassword>(() => engine.Unlock("wrong")) != null, "an RvException thrown in C# passes through Rust and comes back as the same one");
        sealer.Answer = () => throw new InvalidOperationException("the C# side broke");
        Check(Catch<RvException>(() => engine.Unlock("pw")) is { } e && e.Message.Contains("the C# side broke"), "any other C# exception becomes an RvException, not a crash");

        // What the browser server needs: Rust waits while C# asks the user on another thread.
        using var asked = new ManualResetEventSlim();
        using var answered = new ManualResetEventSlim();
        byte[]? kept = null;
        sealer.Answer = () =>
        {
            asked.Set();
            answered.Wait();
            throw new RvException.Offline(kept == null ? "no" : "yes");
        };
        var unlock = Task.Run(() => Catch<RvException>(() => engine.Unlock("pw")));
        var waited = asked.Wait(10_000);
        GC.Collect();
        kept = [1];
        answered.Set();
        Check(waited && unlock.Result?.Message.Contains("yes") == true, "Rust waits while another C# thread answers");

        sealer.Answer = null;
        for (var i = 0; i < 1000; i++)
        {
            engine.Unlock("pw");
            engine.Lock();
        }
        var first = PrivateBytes();
        for (var i = 0; i < 1000; i++)
        {
            engine.Unlock("pw");
            engine.Lock();
        }
        var last = PrivateBytes();
        Check(last - first < 8 << 20, $"1000 unlocks with callbacks keep memory level ({first >> 20} MiB, then {last >> 20})");
        Check(sealer.Threads.Count == 1, "all callbacks came from the one worker thread");
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static Sealer Install()
    {
        var sealer = new Sealer();
        Check(Bridge.InstallPlatformSealer(sealer), "a C# object is installed as the platform sealer");
        Check(!Bridge.InstallPlatformSealer(new Sealer()), "a second one is refused");
        return sealer;
    }
}
