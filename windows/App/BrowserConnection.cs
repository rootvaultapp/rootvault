using Microsoft.UI.Dispatching;
using Rootvault.Core;

namespace Rootvault.App;

/// <summary>
/// The connection of the browser extension (design.md §15): switches it on and off, tries again
/// while another Rootvault app serves the browsers, and passes on what browsers want from the
/// window. The core calls the methods of <see cref="BrowserWindow"/> on its own threads.
/// </summary>
internal sealed partial class BrowserConnection : BrowserWindow
{
    /// <summary>What the window does for a browser. Called on its thread.</summary>
    internal interface IWindow
    {
        /// <summary>True only when the user allowed the browser.</summary>
        Task<bool> AllowBrowser(string name, PairingCode code);
        void ComeForward();
        void CopyForBrowser(string value, string what);
        void OnBrowserInput();
        void OnBrowserChange();
    }

    private readonly BrowserLink link;
    private readonly IWindow window;
    private readonly IdleLock idle;
    private readonly DispatcherQueue queue;
    private readonly DispatcherQueueTimer again;
    // Everything that may block, in the order it was asked for.
    private Task last = Task.CompletedTask;
    private readonly Lock gate = new();
    private int turn; // Of switching on and off; what an older one brings is not shown.
    private volatile bool unlocked;

    public bool On { get; private set; }

    /// <summary>Where it stands, in a sentence; empty while it is off.</summary>
    public string Status { get; private set; } = "";

    /// <summary>It is on but does not work.</summary>
    public bool Failed { get; private set; }

    /// <summary>The status or the allowed browsers are different.</summary>
    public event Action? Changed;

    internal BrowserConnection(VaultWorker worker, IWindow window, IdleLock idle, DispatcherQueue queue)
    {
        (this.window, this.idle, this.queue) = (window, idle, queue);
        link = worker.NewBrowserLink(this);
        again = queue.CreateTimer();
        again.Interval = TimeSpan.FromSeconds(5);
        again.IsRepeating = false;
        again.Tick += async (_, _) => await Listen(turn);
    }

    // ---- on and off

    /// <summary>As the settings say. Browsers are registered every time: the app may have moved.</summary>
    public async void Switch(bool on)
    {
        var current = ++turn;
        again.Stop();
        On = on;
        Show("", false);
        if (!on)
        {
            await Try(current, l =>
            {
                l.Stop();
                l.Unregister();
                return "";
            });
            return;
        }
        if (await Try(current, l => l.Register()) is not { } registered) return;
        await Listen(current, registered);
    }

    private async Task Listen(int current, string registered = "")
    {
        if (await Try(current, l => l.Listen() ? "yes" : "no") is not { } listens) return;
        if (listens == "yes")
        {
            Show("On. In a browser with the Rootvault extension, click its button to connect it." + (registered.Contains("Could not", StringComparison.Ordinal) ? $" {registered}" : ""), false);
            return;
        }
        Show("Another Rootvault app, for example the one for the terminal, serves the browsers now. This one takes over when it is closed.", false);
        again.Start();
    }

    /// <summary>Close every connection. The browsers stay registered, so that they can start the app again.</summary>
    public Task End()
    {
        turn++;
        again.Stop();
        return Enqueue(l =>
        {
            l.Stop();
            return "";
        });
    }

    /// <summary>At once: from here on a browser gets nothing of what was open before.</summary>
    public void SetState(bool unlocked, string? vault)
    {
        this.unlocked = unlocked;
        link.SetState(unlocked, vault);
    }

    /// <summary>The vault was closed; the app stays as locked or unlocked as it is.</summary>
    public void CloseVault() => link.SetState(unlocked, null);

    // ---- for the settings

    public Task<T> Ask<T>(Func<BrowserLink, T> job) => Enqueue(job);

    private void Show(string status, bool failed)
    {
        (Status, Failed) = (status, failed);
        Changed?.Invoke();
    }

    private async Task<string?> Try(int current, Func<BrowserLink, string> job)
    {
        try
        {
            var result = await Enqueue(job);
            return current == turn ? result : null;
        }
        catch (RvException e)
        {
            if (current == turn) Show(Errors.Text(e), true);
            return null;
        }
    }

    private Task<T> Enqueue<T>(Func<BrowserLink, T> job)
    {
        lock (gate)
        {
            var next = last.ContinueWith(_ => job(link), CancellationToken.None, TaskContinuationOptions.None, TaskScheduler.Default);
            last = next;
            return next;
        }
    }

    // ---- BrowserWindow: on threads of the core

    void BrowserWindow.AskPairing(ulong question, string name, PairingCode code)
    {
        if (!queue.TryEnqueue(async () =>
        {
            var allowed = On && await window.AllowBrowser(name, code);
            link.Answer(question, allowed);
            if (!allowed) return;
            // The core writes the list right after the answer.
            await Task.Delay(500);
            Changed?.Invoke();
        })) link.Answer(question, false);
    }

    void BrowserWindow.ShowUnlock() => queue.TryEnqueue(window.ComeForward);

    void BrowserWindow.Copy(string value, string what) => queue.TryEnqueue(() =>
    {
        window.CopyForBrowser(value, what);
        SecretText.Wipe(value);
    });

    void BrowserWindow.Touched()
    {
        // The window locks at its next look at the clock. This request must not get through before.
        if (unlocked && idle.Expired) link.SetState(false, null);
        queue.TryEnqueue(DispatcherQueuePriority.High, window.OnBrowserInput);
    }

    void BrowserWindow.Changed() => queue.TryEnqueue(window.OnBrowserChange);
}
