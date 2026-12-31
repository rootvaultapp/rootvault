using Rootvault.Core;

namespace Rootvault.App;

/// <summary>
/// Looks for new versions and gets one when the user wants it (design.md §9). What counts as an
/// update is decided in the core. A copy the installer did not make leaves all of this alone.
/// </summary>
/// <param name="ready">A downloaded update waits to be installed.</param>
internal sealed class Updater(string home, Action ready)
{
    // The last one is for installer.iss: start Rootvault again.
    private static readonly string[] setup = ["/SILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/UPDATE=1"];

    private readonly Updates updates = new(home, Installation.Build, (uint)Environment.OSVersion.Version.Build);
    private readonly long started = Environment.TickCount64;
    private long? tried;
    private bool cleaned, stopped;
    private ReadyUpdate? installer;

    /// <summary>In the window's thread.</summary>
    public event Action? Changed;

    /// <summary>This build can tell a real update from something else.</summary>
    public bool Works { get; private set; }

    public bool CanUpdate => Works && Installation.IsInstalled;

    /// <summary>A newer version, as of the last time the server answered.</summary>
    public Update? Known { get; private set; }

    public bool Checking { get; private set; }

    public DownloadProgress? Download { get; private set; }

    public bool IsReady => installer != null;

    /// <summary>Why the last attempt failed; empty when it did not.</summary>
    public string Problem { get; private set; } = "";

    /// <summary>False when the server said that it has no update information.</summary>
    public bool Published { get; private set; } = true;

    public DateTime? Checked => updates.Checked() is { } time ? Times.Local(time) : null;

    public bool Automatic => updates.Automatic();

    private bool Busy => Checking || Download != null || IsReady;

    /// <summary>What an earlier run found.</summary>
    public async Task Load()
    {
        Works = Installation.Build > 0 && updates.Works();
        if (!CanUpdate) return;
        Known = await Task.Run(updates.Known);
        Changed?.Invoke();
    }

    /// <summary>Every few seconds while the app runs.</summary>
    public void Tick()
    {
        if (!CanUpdate) return;
        var now = Environment.TickCount64;
        // The installer of the last update needs a moment to end.
        if (!cleaned && !Busy && now - started > 60_000)
        {
            cleaned = true;
            _ = Task.Run(() =>
            {
                updates.Clean();
                Installation.RemoveOld();
            });
        }
        if (Busy || now - started < 20_000 || (tried is { } last && now - last < 3_600_000) || !updates.IsDue()) return;
        _ = Check();
    }

    public async Task Check()
    {
        if (!CanUpdate || Busy) return;
        Checking = true;
        try
        {
            await Ask();
        }
        finally
        {
            Checking = false;
            Changed?.Invoke();
        }
    }

    private async Task<bool> Ask()
    {
        tried = Environment.TickCount64;
        Problem = "";
        Changed?.Invoke();
        try
        {
            Published = await Task.Run(updates.Check);
            Known = await Task.Run(updates.Known);
            return true;
        }
        catch (RvException e)
        {
            Problem = Errors.Text(e);
            return false;
        }
    }

    /// <summary>Download the newest version, which may be newer than the known one by now.</summary>
    public async Task Get()
    {
        if (!CanUpdate || Busy) return;
        var progress = Download = new DownloadProgress();
        stopped = false;
        try
        {
            if (await Ask() && Known is { Fits: true } && !stopped)
            {
                Changed?.Invoke();
                installer = await Task.Run(() => updates.Download(progress));
            }
        }
        catch (RvException e)
        {
            if (!stopped) Problem = Errors.Text(e);
        }
        finally
        {
            Download = null;
            Changed?.Invoke();
        }
        if (IsReady) ready();
    }

    public void Stop()
    {
        stopped = true;
        Download?.Stop();
    }

    /// <summary>Start the installer. The app has to close then.</summary>
    public bool Install()
    {
        if (installer is not { } given) return false;
        installer = null;
        try
        {
            given.Start(setup);
            return true;
        }
        catch (RvException e)
        {
            Problem = $"The installer could not be started: {Errors.Text(e)}";
            Changed?.Invoke();
            return false;
        }
    }

    /// <summary>The version to offer by itself: each one once.</summary>
    public Update? Offer => CanUpdate && !Busy && Known is { Fits: true } update && !updates.WasOffered(update.Build) ? update : null;

    /// <summary>The user saw that there is this one.</summary>
    public void Seen(Update update) => Try(() => updates.SetOffered(update.Build));

    /// <summary>Returns the message for the user when that could not be saved.</summary>
    public string? SetAutomatic(bool on) => Try(() => updates.SetAutomatic(on)) is { } problem ? $"The settings could not be saved: {problem}" : null;

    private static string? Try(Action action)
    {
        try
        {
            action();
            return null;
        }
        catch (RvException e)
        {
            return Errors.Text(e);
        }
    }
}
