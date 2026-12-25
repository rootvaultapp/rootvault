using Microsoft.UI.Dispatching;
using Rootvault.Core;

namespace Rootvault.App;

/// <summary>
/// The sync of one open vault: when it runs and how the last one went. Besides the times it is
/// started for a reason (opened, changed, asked for, back in front) it runs every 30 seconds, as
/// in the other desktop apps.
/// </summary>
internal sealed class VaultSync
{
    private readonly VaultWorker worker;
    private readonly DispatcherQueueTimer timer;
    private long started; // Environment.TickCount64
    private int run;
    private bool running;
    private bool again;
    private bool stopped;

    /// <summary>The vault as the last sync or change left it.</summary>
    public VaultView View { get; private set; }

    /// <summary>A sync runs, and the user asked for it or it takes a while.</summary>
    public bool ShowsRunning { get; private set; }

    /// <summary>When a sync last reached the store.</summary>
    public DateTime? Done { get; private set; }

    /// <summary>Why the last sync failed, null when it did not.</summary>
    public string? Problem { get; private set; }

    /// <summary><see cref="Problem"/> is only that the store cannot be reached.</summary>
    public bool Offline { get; private set; }

    /// <summary>Something above is different; true when a sync has ended.</summary>
    public event Action<bool>? Changed;

    public VaultSync(VaultWorker worker, VaultView view, DispatcherQueue queue)
    {
        this.worker = worker;
        View = view;
        timer = queue.CreateTimer();
        timer.Interval = TimeSpan.FromSeconds(30);
        timer.Tick += OnTick;
        timer.Start();
    }

    /// <summary>The vault was locked or another one opened: ignore what is still to come.</summary>
    public void Stop()
    {
        stopped = true;
        timer.Stop();
        timer.Tick -= OnTick; // The garbage collector cannot see that nothing else needs the two.
        Changed = null;
    }

    private void OnTick(DispatcherQueueTimer sender, object args) => StartAfter(TimeSpan.FromSeconds(25));

    /// <summary>Start unless the last sync started more recently.</summary>
    public void StartAfter(TimeSpan pause)
    {
        if (!running && Environment.TickCount64 - started >= pause.TotalMilliseconds) Start();
    }

    /// <summary>
    /// Sync now. While one runs, another follows it: the running one may have read this
    /// computer's copy before the latest change.
    /// </summary>
    public async void Start(bool asked = false)
    {
        if (stopped) return;
        if (running)
        {
            again = true;
            if (asked) ShowRunning();
            return;
        }
        running = true;
        started = Environment.TickCount64;
        var current = ++run;
        if (asked) ShowRunning();
        else _ = ShowIfSlow(current);
        try
        {
            var (view, offline) = await worker.Sync();
            if (stopped || view.LocalId != View.LocalId) return;
            View = view;
            Offline = offline;
            Problem = view.SyncError;
            if (Problem == null) Done = DateTime.Now;
        }
        catch (OperationCanceledException)
        {
            return;
        }
        catch (RvException e)
        {
            Offline = false;
            Problem = Errors.Text(e);
        }
        finally
        {
            running = false;
            ShowsRunning = false;
        }
        Changed?.Invoke(true);
        if (!again) return;
        again = false;
        Start();
    }

    /// <summary>Take over a change made here, before a sync brings it to the store.</summary>
    public void Update(VaultView view)
    {
        if (stopped || view.LocalId != View.LocalId) return;
        // Only a sync counts the devices that wait for approval.
        View = view with { PendingRequests = View.PendingRequests };
        Changed?.Invoke(false);
    }

    private void ShowRunning()
    {
        if (ShowsRunning) return;
        ShowsRunning = true;
        Changed?.Invoke(false);
    }

    /// <summary>A sync in the background that is over at once would only flicker.</summary>
    private async Task ShowIfSlow(int current)
    {
        await Task.Delay(500);
        if (running && run == current) ShowRunning();
    }
}
