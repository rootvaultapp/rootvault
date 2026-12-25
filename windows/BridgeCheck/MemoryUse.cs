using System.Diagnostics;
using Rootvault.App;

namespace Rootvault.BridgeCheck;

/// <summary>
/// How much memory the core and the app's worker keep, with the key derivation at its normal
/// cost (hundreds of MiB while it runs). Prints private bytes; nothing is checked.
/// </summary>
internal static class MemoryUse
{
    public static async Task Measure(string temp)
    {
        using var self = Process.GetCurrentProcess();
        long peak = 0;
        long Now()
        {
            self.Refresh();
            return self.PrivateMemorySize64 >> 20;
        }
        using var end = new CancellationTokenSource();
        var watch = Task.Run(() =>
        {
            while (!end.Token.WaitHandle.WaitOne(20)) Volatile.Write(ref peak, Math.Max(Volatile.Read(ref peak), Now()));
        });
        void Print(string what) => Console.WriteLine($"{what,-32}{Now(),6} MiB{Interlocked.Exchange(ref peak, 0),8} MiB at most since the line before");

        Print("start");
        Demo.Make(temp, "pw");
        Print("a test vault was made");
        var worker = new VaultWorker(Path.Combine(temp, "home"));
        Print("before the unlock");
        var id = "";
        async Task Unlock()
        {
            await worker.Run(engine =>
            {
                engine.Unlock("pw");
                id = engine.Vaults()[0].LocalId;
                engine.OpenVault(id);
                return true;
            });
        }
        await Unlock();
        Print("unlocked");
        await Task.Delay(TimeSpan.FromMinutes(1));
        Print("after 1 minute");
        await Task.Delay(TimeSpan.FromMinutes(4));
        Print("after 5 minutes");
        for (var i = 1; i <= 20; i++)
        {
            await worker.Lock();
            await Unlock();
            if (i % 5 == 0) Print($"locked and unlocked {i} times");
        }
        await worker.Lock();
        Print("locked");
        await end.CancelAsync();
        await watch;
    }
}
