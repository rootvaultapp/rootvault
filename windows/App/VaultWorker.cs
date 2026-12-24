using System.Runtime;
using Rootvault.Core;

namespace Rootvault.App;

/// <summary>
/// The only way from the window to the core. Every call blocks (the key derivation takes
/// seconds), so calls run one after another in the background, in the order they were made.
/// A lock makes the results of everything started before it disappear (design.md §9).
/// </summary>
internal sealed class VaultWorker(string home)
{
    private readonly Engine engine = new(home, false);
    private readonly Lock gate = new();
    private Task last = Task.CompletedTask;
    private int epoch;

    /// <summary>
    /// Run <paramref name="job"/> and return its result on the calling (window) thread. Throws
    /// <see cref="OperationCanceledException"/> when the vault was locked in the meantime.
    /// </summary>
    public async Task<T> Run<T>(Func<Engine, T> job)
    {
        var started = epoch;
        var result = await Enqueue(() => Volatile.Read(ref epoch) == started ? job(engine) : throw new OperationCanceledException());
        return epoch == started ? result : throw new OperationCanceledException();
    }

    /// <summary>Drop every key. Results on their way to the window are discarded from now on.</summary>
    public Task Lock()
    {
        Interlocked.Increment(ref epoch);
        return Enqueue(() =>
        {
            engine.Lock();
            // C# strings cannot be erased. This only frees the ones nothing uses any more and
            // gives their memory back; copies the runtime made may remain until it is reused.
            GCSettings.LargeObjectHeapCompactionMode = GCLargeObjectHeapCompactionMode.CompactOnce;
            GC.Collect(GC.MaxGeneration, GCCollectionMode.Aggressive, blocking: true, compacting: true);
            return true;
        });
    }

    private Task<T> Enqueue<T>(Func<T> job)
    {
        lock (gate)
        {
            var next = last.ContinueWith(_ => job(), CancellationToken.None, TaskContinuationOptions.None, TaskScheduler.Default);
            last = next;
            return next;
        }
    }
}

internal static class Errors
{
    /// <summary>The text for the user. Never the whole exception: only what the core says.</summary>
    public static string Text(Exception e) => e switch
    {
        RvException.WrongPassword => "Wrong password.",
        RvException.Offline x => x.msg,
        RvException.Auth x => x.msg,
        RvException.Invalid x => x.msg,
        RvException.ReadOnly => "The vault is read-only until the security alert is handled.",
        RvException.Other x => x.msg,
        _ => $"Something went wrong ({e.GetType().Name}).",
    };
}
