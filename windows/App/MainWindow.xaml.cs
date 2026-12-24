using System.Runtime.InteropServices;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Rootvault.Core;
using Windows.Graphics;
using WinRT.Interop;

namespace Rootvault.App;

/// <summary>Switches between the unlock screen, the list of vaults and the open vault.</summary>
internal sealed partial class MainWindow : Window
{
    private readonly nint handle;
    private readonly Home home;
    private readonly VaultWorker worker;
    private readonly SecretClipboard clipboard;
    private readonly DispatcherQueueTimer clearing;
    private readonly SessionWatch session;
    // Made here: with Native AOT, AppWindow.Presenter comes back as its base type only.
    private readonly OverlappedPresenter presenter = OverlappedPresenter.Create();
    private bool locked = true;

    internal MainWindow(Home home)
    {
        this.home = home;
        InitializeComponent();
        ExtendsContentIntoTitleBar = true;
        SetTitleBar(AppTitleBar);
        AppWindow.TitleBar.PreferredTheme = TitleBarTheme.UseDefaultAppMode;

        handle = WindowNative.GetWindowHandle(this);
        var settings = Settings.Load(home);
        var scale = GetDpiForWindow(handle) / 96.0;
        AppWindow.Resize(new SizeInt32((int)(settings.Width * scale), (int)(settings.Height * scale)));
        presenter.PreferredMinimumWidth = (int)(640 * scale);
        presenter.PreferredMinimumHeight = (int)(440 * scale);
        AppWindow.SetPresenter(presenter);

        worker = new VaultWorker(home.Path);
        clipboard = new SecretClipboard(handle);
        clearing = DispatcherQueue.CreateTimer();
        clearing.IsRepeating = false;
        clearing.Tick += (_, _) => clipboard.Clear();
        session = new SessionWatch(
            handle,
            screenLocked: () => { if (Settings.Load(home).LockOnScreenLock) Lock(); },
            suspending: Lock);
        Closed += OnClosed;
        ShowUnlock(session.Works ? null : "Rootvault cannot notice when Windows is locked. Lock it yourself before you leave.");
    }

    internal void BringToFront()
    {
        if (presenter.State == OverlappedPresenterState.Minimized) presenter.Restore();
        AppWindow.Show();
        SetForegroundWindow(handle);
    }

    /// <summary>Forget everything the window shows, clear the clipboard and drop the keys.</summary>
    internal void Lock()
    {
        clipboard.Clear();
        if (!locked) ShowUnlock(null);
        // Also while an unlock is still running: its result must not open the vault any more.
        else (Page.Content as UnlockView)?.Reset();
        _ = worker.Lock();
    }

    internal void LockAfterError(Exception e)
    {
        Lock();
        ShowUnlock($"Rootvault locked itself after an internal error ({e.GetType().Name}).");
    }

    private void ShowUnlock(string? notice)
    {
        locked = true;
        AppTitleBar.Subtitle = "";
        Page.Content = new UnlockView(worker, ShowVaults, notice);
    }

    private void ShowVaults(VaultInfo[] vaults)
    {
        locked = false;
        AppTitleBar.Subtitle = "";
        Page.Content = new VaultPicker(worker, vaults, view => ShowVault(view, vaults), Lock);
    }

    private void ShowVault(VaultView view, VaultInfo[] vaults)
    {
        AppTitleBar.Subtitle = view.Name;
        Page.Content = new VaultPage(worker, view, Copy, vaults.Length > 1 ? () => ShowVaults(vaults) : null, Lock);
    }

    /// <summary>Copy a value; returns the message for the user, or null when it did not work.</summary>
    private string? Copy(string what, string value)
    {
        var seconds = Settings.Load(home).ClipboardSeconds;
        clearing.Stop();
        if (!clipboard.Copy(value)) return null;
        if (seconds > 0)
        {
            clearing.Interval = TimeSpan.FromSeconds(seconds);
            clearing.Start();
        }
        return seconds == 0 ? $"{what} copied" : $"{what} copied. The clipboard is cleared in {seconds} s.";
    }

    private void OnClosed(object sender, WindowEventArgs args)
    {
        clipboard.Clear();
        // The process ends right after this. Do not keep the user waiting for a slow store.
        worker.Lock().Wait(TimeSpan.FromSeconds(2));
    }

    [LibraryImport("user32.dll")]
    private static partial uint GetDpiForWindow(nint window);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetForegroundWindow(nint window);
}
