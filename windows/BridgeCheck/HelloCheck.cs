using Rootvault.App;
using Rootvault.Core;

namespace Rootvault.BridgeCheck;

/// <summary>
/// When Windows Hello is asked to unlock and what its answers lead to, with a stand-in for
/// Windows Hello; and that unlocking opens the vault that was open last.
/// </summary>
internal static class HelloCheck
{
    /// <summary>Holds an engine of its own that was unlocked when it was switched on, and gets the key from it.</summary>
    private sealed class Fake(string home) : IHello
    {
        private Engine? stored;
        public HelloException? Error;
        public Action? DuringQuestion;
        public bool SetUp = true, Gone;
        public int Questions, Forgotten;

        public bool IsSetUp() => SetUp;
        public HelloState Look() => stored == null ? HelloState.Off : Gone ? HelloState.Stale : HelloState.Ready;

        public QuickKey Open()
        {
            Ask();
            return stored!.QuickKey()!;
        }

        public void Store(QuickKey key)
        {
            Ask();
            stored = new Engine(home, true);
            stored.Unlock("pin");
        }

        public void Forget()
        {
            stored?.Dispose();
            (stored, Gone) = (null, false);
            Forgotten++;
        }

        private void Ask()
        {
            Questions++;
            DuringQuestion?.Invoke();
            if (Error != null) throw Error;
        }
    }

    public static void Run(string temp, Action<bool, string> check) => RunAsync(temp, check).Wait();

    private static async Task RunAsync(string temp, Action<bool, string> check)
    {
        Console.WriteLine("Windows Hello and the vault used last");
        var home = Path.Combine(temp, "hello", "home");
        string Store(string name) => Directory.CreateDirectory(Path.Combine(temp, "hello", name)).FullName;
        using (var engine = new Engine(home, true))
        {
            engine.Setup(false, "pin");
            engine.CreateVault(Store("one"), "", "", "One", "PC", "pw");
        }
        var worker = new VaultWorker(home);
        Task<T> With<T>(Func<Engine, T> job) => worker.Run(job);
        Task<Start> Unlock(string secret) => worker.Run(engine =>
        {
            engine.Unlock(secret);
            return Start.Now(engine);
        });
        static string? Name(Start? start) => (start?.Vault as Opened.Vault)?.View.Name;

        check(Name(await Unlock("pin")) == "One", "unlocking opens the only vault");
        await With(engine => engine.CreateVault(Store("two"), "", "", "Two", "PC", "pw"));
        var one = (await With(engine => engine.Vaults())).Single(v => v.Name == "One").LocalId;
        await worker.Lock();
        check(Name(await Unlock("pin")) == "Two", "of two vaults, unlocking opens the one that was open last");
        await With(engine => engine.OpenVault(one));
        await worker.Lock();
        check(Name(await Unlock("pin")) == "One", "and follows when another one was opened");

        var fake = new Fake(home);
        var hello = new HelloUnlock(worker, fake);
        var front = true;
        Task<HelloUnlock.Result> Ask(bool pressed = false) => hello.Unlock(pressed, () => front);
        async Task Lock(bool inFront)
        {
            hello.Drop(inFront);
            await worker.Lock();
        }
        bool Quiet(HelloUnlock.Result r) => r is { Start: null, Problem: null };

        check(Quiet(await Ask()) && fake.Questions == 0 && !hello.Ready, "while it is off it asks nothing");
        fake.Error = new HelloException.Cancelled();
        check(await hello.On() == "" && !hello.Ready, "switching it on and saying no leaves it off, without an error");
        fake.Error = null;
        check(await hello.On() == null && hello.Ready, "switching it on");

        // The window is in front all the time.
        await Lock(inFront: true);
        fake.Questions = 0;
        check(Quiet(await Ask()) && fake.Questions == 0, "right after a lock it does not ask by itself");
        check(Name((await Ask(pressed: true)).Start) == "One" && fake.Questions == 1, "the button asks, and the answer opens the vault used last");
        check(!await With(engine => engine.TpmOffer()), "nothing that needs the unlock secret is offered after that");

        await Lock(inFront: true);
        hello.Left();
        front = false;
        fake.Questions = 0;
        check(Quiet(await Ask()) && fake.Questions == 0, "it never asks behind another window");
        front = true;
        fake.Error = new HelloException.Cancelled();
        fake.DuringQuestion = hello.Left; // The question itself takes the front.
        check(Quiet(await Ask()) && fake.Questions == 1, "it asks when the window comes to the front, and a no is not an error");
        check(Quiet(await Ask()) && fake.Questions == 1, "after a no it does not ask again");
        fake.Error = null;
        hello.Left();
        check(Name((await Ask()).Start) == "One" && fake.Questions == 2, "but when the window comes to the front once more");

        // A lock, or the end of the window, while Windows asks.
        await Lock(inFront: false);
        hello.Left();
        fake.DuringQuestion = () => Lock(inFront: false).Wait();
        check(Quiet(await Ask()) && !await With(engine => engine.IsUnlocked()) && !hello.Busy, "an answer after a lock does not unlock");
        fake.DuringQuestion = null;
        var asked = new TaskCompletionSource();
        var answer = new TaskCompletionSource();
        fake.DuringQuestion = () =>
        {
            asked.SetResult();
            answer.Task.Wait();
        };
        var late = Ask(pressed: true);
        await asked.Task;
        fake.Questions = 0;
        check(hello.Busy && Quiet(await Ask(pressed: true)) && fake.Questions == 0, "there is one question at a time");
        check(Name(await Unlock("pin")) == "One", "the unlock secret works while Windows asks");
        hello.Drop(true);
        await worker.Lock();
        answer.SetResult();
        check(Quiet(await late) && !await With(engine => engine.IsUnlocked()), "and the late answer counts for nothing");
        fake.DuringQuestion = null;

        fake.Error = new HelloException.Failed("Windows Hello did not work (0x80090029).");
        check((await Ask(pressed: true)).Problem?.Contains("0x80090029", StringComparison.Ordinal) == true && hello.Ready, "another failure is told, and it stays on");
        fake.Error = null;
        fake.SetUp = false;
        check((await Ask(pressed: true)).Problem != null && !hello.Ready && fake.Look() == HelloState.Ready, "switched off in Windows: told, and nothing is removed");
        fake.SetUp = true;

        // The key is gone: known before asking, or only by asking.
        fake.Forgotten = 0;
        fake.Gone = true;
        fake.Questions = 0;
        check((await Ask(pressed: true)).Problem != null && fake is { Questions: 0, Forgotten: 1 } && !hello.Ready, "a key that is gone is told without asking, and the rest is removed");
        async Task Again()
        {
            await Unlock("pin");
            await hello.On();
            await Lock(inFront: true);
            fake.Forgotten = 0;
        }
        await Again();
        fake.Error = new HelloException.Gone();
        check((await Ask(pressed: true)).Problem != null && fake.Forgotten == 1 && !hello.Ready, "the same when Windows says so only when asked");
        fake.Error = null;

        await Again();
        await Unlock("pin");
        await With(engine => engine.ChangeSecurity(SecurityChange.NewUnlock, "pin", "new", "new"));
        await Lock(inFront: true);
        check((await Ask(pressed: true)).Problem != null && fake.Forgotten == 1 && !hello.Ready && !await With(engine => engine.IsUnlocked()), "after a new unlock secret the old key does not unlock and is removed");
        check(Name(await Unlock("new")) == "One", "and the new secret does");
        await worker.Lock();
    }
}
