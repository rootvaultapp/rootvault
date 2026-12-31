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

    /// <summary>There is a keystore on this computer. Looks at the disk only and does not wait.</summary>
    public bool IsSetUp => engine.IsSetUp();

    /// <summary>For the browser extension, whose requests wait in line with the calls of the core.</summary>
    public BrowserLink NewBrowserLink(BrowserWindow window) => new(engine, window);

    /// <summary>
    /// For a call that is slow but hardly needs the vault, such as looking at a server or trying
    /// the passphrase of a key: it does not wait for the others, and neither they nor a lock wait
    /// for its end.
    /// </summary>
    public Task<T> Aside<T>(Func<Engine, T> job) => UnlessLocked(epoch, Task.Run(() => job(engine)));

    /// <summary>
    /// Run <paramref name="job"/> and return its result on the calling (window) thread. Throws
    /// <see cref="OperationCanceledException"/> when the vault was locked in the meantime.
    /// </summary>
    public Task<T> Run<T>(Func<Engine, T> job)
    {
        var started = epoch;
        return UnlessLocked(started, Enqueue(() => Volatile.Read(ref epoch) == started ? job(engine) : throw new OperationCanceledException()));
    }

    /// <summary>
    /// Sync the open vault, next to the other calls instead of in line with them: the store may
    /// be slow, and items must stay readable meanwhile (`Engine::sync`). A change made during a
    /// sync waits for it. After a lock the call to the store still runs to its end, and its own
    /// copy of the keys goes only then; what it brings is discarded.
    /// </summary>
    public async Task<(VaultView View, bool Offline)> Sync()
    {
        try
        {
            return await UnlessLocked(epoch, Task.Run(() => (engine.Sync(), engine.SyncIsOffline())));
        }
        catch (OperationCanceledException)
        {
            // The lock collected the garbage before this result was there.
            _ = Enqueue(Collect);
            throw;
        }
    }

    /// <summary>Drop every key. Results on their way to the window are discarded from now on.</summary>
    public Task Lock()
    {
        Interlocked.Increment(ref epoch);
        return Enqueue(() =>
        {
            engine.Lock();
            return Collect();
        });
    }

    /// <summary>A vault left this computer: do not wait for the lock to free what was shown of it.</summary>
    public Task Clean() => Enqueue(Collect);

    private async Task<T> UnlessLocked<T>(int started, Task<T> running)
    {
        T result;
        try
        {
            result = await running;
        }
        catch (RvException) when (epoch != started)
        {
            throw new OperationCanceledException();
        }
        return epoch == started ? result : throw new OperationCanceledException();
    }

    private static bool Collect()
    {
        // C# strings cannot be erased. This only frees the ones nothing uses any more and
        // gives their memory back; copies the runtime made may remain until it is reused.
        GCSettings.LargeObjectHeapCompactionMode = GCLargeObjectHeapCompactionMode.CompactOnce;
        GC.Collect(GC.MaxGeneration, GCCollectionMode.Aggressive, blocking: true, compacting: true);
        return true;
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
    public static string Text(Exception e) => Sentence(e switch
    {
        RvException.WrongPassword => "Wrong password.",
        RvException.Offline x => x.msg,
        RvException.Auth x => x.msg,
        RvException.Invalid x => x.msg,
        RvException.ReadOnly => "The vault is read-only until the security alert is handled.",
        RvException.Other x => x.msg,
        _ => $"Something went wrong ({e.GetType().Name}).",
    });

    /// <summary>Some messages of the core are parts of a sentence, for the command line.</summary>
    private static string Sentence(string text) => text.Length == 0 ? text
        : char.ToUpperInvariant(text[0]) + text[1..] + (text[^1] is '.' or '!' or '?' or '…' or ':' ? "" : ".");
}
