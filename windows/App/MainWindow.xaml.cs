using System.Runtime.InteropServices;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Rootvault.Core;
using Windows.Graphics;
using WinRT.Interop;
using VirtualKey = Windows.System.VirtualKey;
using VirtualKeyModifiers = Windows.System.VirtualKeyModifiers;

namespace Rootvault.App;

/// <summary>The window around the pages: what is open, when it locks, and the settings.</summary>
internal sealed partial class MainWindow : Window
{
    private readonly nint handle;
    private readonly string home;
    private readonly VaultWorker worker;
    private readonly SecretClipboard clipboard;
    private readonly DispatcherQueueTimer clearing;
    private readonly DispatcherQueueTimer idleCheck;
    private readonly SessionWatch session;
    private readonly InputWatch input;
    private readonly IdleLock idle = new();
    // Made here: with Native AOT, AppWindow.Presenter comes back as its base type only.
    private readonly OverlappedPresenter presenter = OverlappedPresenter.Create();

    private GuiSettings settings;
    private UnlockView? unlock; // null while unlocked
    private VaultInfo[] vaults = [];
    private VaultPage? vault;
    private VaultSync? sync; // of the vault in `vault`
    private readonly Dialogs dialogs;
    private NavigationViewItem? page;

    internal MainWindow(string home)
    {
        this.home = home;
        settings = Bridge.LoadGuiSettings(home);
        idle.Minutes = settings.IdleLockMinutes;
        InitializeComponent();
        ExtendsContentIntoTitleBar = true;
        SetTitleBar(AppTitleBar);
        AppWindow.TitleBar.PreferredTheme = TitleBarTheme.UseDefaultAppMode;
        AppWindow.SetIcon(Path.Combine(AppContext.BaseDirectory, "Assets", "rootvault.ico"));
        handle = WindowNative.GetWindowHandle(this);
        RestoreSize();
        dialogs = new Dialogs(() => Content.XamlRoot, () => Lock());
        AddKey(VirtualKey.L, () => { if (unlock == null) Lock(); });
        AddKey(VirtualKey.G, () => { if (vault != null && !dialogs.IsOpen) Leave(GeneratorItem); });

        worker = new VaultWorker(home);
        clipboard = new SecretClipboard(handle);
        clearing = DispatcherQueue.CreateTimer();
        clearing.IsRepeating = false;
        clearing.Tick += (_, _) => clipboard.Clear();
        session = new SessionWatch(
            handle,
            screenLocked: () => { if (settings.LockOnScreenLock) Lock(); },
            suspending: () => Lock(),
            resumed: () => LockIfIdle());
        input = new InputWatch(OnInput);
        ((FrameworkElement)Content).Loaded += (_, _) => input.Watch(Content.XamlRoot.ContentIsland);
        idleCheck = DispatcherQueue.CreateTimer();
        idleCheck.Interval = TimeSpan.FromSeconds(10);
        idleCheck.Tick += (_, _) =>
        {
            Bridge.RenewHardening();
            LockIfIdle();
        };
        idleCheck.Start();
        // Back in front after a while: look for changes right away.
        Activated += (_, args) =>
        {
            if (args.WindowActivationState != WindowActivationState.Deactivated) sync?.StartAfter(TimeSpan.FromSeconds(5));
        };
        AppWindow.Closing += OnClosing;
        Closed += OnClosed;
        ShowUnlock(session.Works && input.Works ? null : "Rootvault cannot notice when Windows is locked or when nobody uses it. Lock it yourself before you leave.");
    }

    internal void BringToFront()
    {
        if (presenter.State == OverlappedPresenterState.Minimized) presenter.Restore();
        AppWindow.Show();
        SetForegroundWindow(handle);
    }

    /// <summary>Forget everything the window shows, clear the clipboard and drop the keys.</summary>
    internal void Lock(string? notice = null)
    {
        clipboard.Clear();
        // Unsaved changes in a form go too, as in the other desktop apps (design.md §9).
        dialogs.Close();
        ClosePopups();
        if (unlock == null) ShowUnlock(notice);
        // Also while an unlock is still running: its result must not open the vault any more.
        else unlock.Reset();
        _ = worker.Lock();
    }

    internal void LockAfterError(Exception e)
    {
        Lock();
        ShowUnlock($"Rootvault locked itself after an internal error ({e.GetType().Name}).");
    }

    // ---- idle lock

    private bool LockIfIdle()
    {
        if (unlock != null || !idle.Expired) return false;
        Lock($"Locked after {idle.Minutes} minute{(idle.Minutes == 1 ? "" : "s")} without input.");
        return true;
    }

    /// <summary>
    /// The first input after a long time may come before the timer's next tick, for example after
    /// waking up. It must not count as a sign that somebody was there all the time.
    /// </summary>
    private bool OnInput()
    {
        if (unlock == null && idle.Expired)
        {
            // Not from within the message hook.
            DispatcherQueue.TryEnqueue(DispatcherQueuePriority.High, () => LockIfIdle());
            return false;
        }
        idle.Input();
        return true;
    }

    // ---- pages

    private void ShowUnlock(string? notice)
    {
        CloseVault();
        vaults = [];
        unlock = new UnlockView(worker, OnUnlocked, notice);
        Go(UnlockItem);
    }

    private void OnUnlocked(VaultInfo[] found)
    {
        unlock = null;
        vaults = found;
        idle.Input();
        Go(VaultsItem);
    }

    /// <summary><paramref name="view"/> is null when this device cannot read the opened vault yet.</summary>
    private void OnOpened(VaultView? view)
    {
        CloseVault();
        if (view == null)
        {
            UpdateNavigation();
            return;
        }
        sync = new VaultSync(worker, view, DispatcherQueue);
        vault = new VaultPage(worker, sync, dialogs, Copy);
        Go(ItemsItem);
        // The items are there already, from this computer's copy.
        sync.Start();
    }

    private void CloseVault()
    {
        sync?.Stop();
        sync = null;
        vault?.Forget();
        vault = null;
    }

    /// <summary>Lists and menus that are open over the window may show something of the vault.</summary>
    private void ClosePopups()
    {
        if (Content?.XamlRoot is not { } root) return;
        foreach (var popup in VisualTreeHelper.GetOpenPopupsForXamlRoot(root)) popup.IsOpen = false;
    }

    private void UpdateNavigation()
    {
        UnlockItem.Visibility = Shown(unlock != null);
        LockItem.Visibility = Shown(unlock == null);
        ItemsItem.Visibility = GeneratorItem.Visibility = Shown(vault != null);
        // With a single vault there is nothing to choose, unless it could not be opened.
        VaultsItem.Visibility = Shown(unlock == null && (vaults.Length > 1 || vault == null));
        AppTitleBar.Subtitle = vault?.VaultName ?? "";
    }

    private static Visibility Shown(bool yes) => yes ? Visibility.Visible : Visibility.Collapsed;

    private void Go(NavigationViewItem item)
    {
        UpdateNavigation();
        // Selecting the entry that is selected already would not change the page.
        if (ReferenceEquals(Navigation.SelectedItem, item)) ShowPage(item);
        else Navigation.SelectedItem = item;
    }

    private void OnNavigate(NavigationView sender, NavigationViewSelectionChangedEventArgs args)
    {
        if (args.SelectedItem is not NavigationViewItem item || ReferenceEquals(item, page)) return;
        if (vault?.IsDirty != true)
        {
            ShowPage(item);
            return;
        }
        // Stay until the user has decided. Not from within the event.
        DispatcherQueue.TryEnqueue(() =>
        {
            Navigation.SelectedItem = page;
            Leave(item);
        });
    }

    /// <summary>Go to another page, unless the user wants to stay with unsaved changes.</summary>
    private async void Leave(NavigationViewItem item)
    {
        if (await MayLeave()) Go(item);
    }

    private async Task<bool> MayLeave() => vault == null || (await vault.MayLeave() && unlock == null);

    private void ShowPage(NavigationViewItem item)
    {
        page = item;
        (Navigation.Content as GeneratorView)?.Forget();
        if (item != ItemsItem) vault?.CloseLayer();
        Navigation.Content = item switch
        {
            _ when item == UnlockItem => unlock,
            _ when item == ItemsItem => vault,
            _ when item == GeneratorItem => NewGenerator(),
            _ when item == VaultsItem => new VaultPicker(worker, vaults, OnOpened),
            _ when item == SettingsItem => new SettingsPage(settings, Save),
            _ => new AboutPage(),
        };
    }

    private void OnInvoke(NavigationView sender, NavigationViewItemInvokedEventArgs args)
    {
        if (ReferenceEquals(args.InvokedItemContainer, LockItem)) Lock();
    }

    private void OnTogglePane(TitleBar sender, object args) => Navigation.IsPaneOpen = !Navigation.IsPaneOpen;

    private GeneratorView NewGenerator()
    {
        var view = new GeneratorView(worker, dialogs, Copy);
        view.Changed += () => sync?.Start();
        return view;
    }

    private void AddKey(VirtualKey letter, Action run)
    {
        // On the content, not on the entry in the pane: it has to work on every page.
        var key = new KeyboardAccelerator { Key = letter, Modifiers = VirtualKeyModifiers.Control };
        key.Invoked += (_, args) =>
        {
            args.Handled = true;
            run();
        };
        Content.KeyboardAccelerators.Add(key);
        Content.KeyboardAcceleratorPlacementMode = KeyboardAcceleratorPlacementMode.Hidden;
    }

    // ---- settings

    /// <summary>Use and save new settings; returns the message for the user when that failed.</summary>
    private string? Save(GuiSettings changed)
    {
        settings = changed;
        idle.Minutes = settings.IdleLockMinutes;
        try
        {
            Bridge.SaveGuiSettings(home, settings);
            return null;
        }
        catch (RvException e)
        {
            return $"The settings could not be saved: {Errors.Text(e)}";
        }
    }

    private void RestoreSize()
    {
        var scale = GetDpiForWindow(handle) / 96.0;
        var screen = DisplayArea.GetFromWindowId(AppWindow.Id, DisplayAreaFallback.Nearest).WorkArea;
        AppWindow.Resize(new SizeInt32(
            Math.Min((int)Math.Round(settings.Width * scale), screen.Width),
            Math.Min((int)Math.Round(settings.Height * scale), screen.Height)));
        presenter.PreferredMinimumWidth = (int)(640 * scale);
        presenter.PreferredMinimumHeight = (int)(440 * scale);
        AppWindow.SetPresenter(presenter);
    }

    private void SaveSize()
    {
        // The size the window has when it is neither maximized nor minimized.
        var placement = new WindowPlacement { Length = (uint)Marshal.SizeOf<WindowPlacement>() };
        if (!GetWindowPlacement(handle, ref placement)) return;
        var scale = GetDpiForWindow(handle) / 96.0;
        var size = settings with
        {
            Width = (int)Math.Round((placement.Right - placement.Left) / scale),
            Height = (int)Math.Round((placement.Bottom - placement.Top) / scale),
        };
        if (size != settings) Save(size);
    }

    // ---- clipboard and closing

    /// <summary>Copy a value; returns the message for the user, or null when it did not work.</summary>
    private string? Copy(string what, string value)
    {
        var seconds = settings.ClipboardSeconds;
        clearing.Stop();
        if (!clipboard.Copy(value)) return null;
        if (seconds > 0)
        {
            clearing.Interval = TimeSpan.FromSeconds(seconds);
            clearing.Start();
        }
        return seconds == 0 ? $"{what} copied" : $"{what} copied. The clipboard is cleared in {seconds} s.";
    }

    private async void OnClosing(AppWindow sender, AppWindowClosingEventArgs args)
    {
        if (vault?.IsDirty != true) return;
        args.Cancel = true;
        BringToFront();
        if (await MayLeave()) Close();
    }

    private void OnClosed(object sender, WindowEventArgs args)
    {
        clipboard.Clear();
        SaveSize();
        CloseVault();
        // The process ends right after this. Do not keep the user waiting for a slow store.
        worker.Lock().Wait(TimeSpan.FromSeconds(2));
    }

    /// <summary>WINDOWPLACEMENT.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct WindowPlacement
    {
        public uint Length, Flags, ShowCommand;
        public int MinX, MinY, MaxX, MaxY, Left, Top, Right, Bottom;
    }

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetWindowPlacement(nint window, ref WindowPlacement placement);

    [LibraryImport("user32.dll")]
    private static partial uint GetDpiForWindow(nint window);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetForegroundWindow(nint window);
}
