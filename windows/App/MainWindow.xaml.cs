using System.Runtime.InteropServices;
using Microsoft.UI.Dispatching;
using Microsoft.UI.System;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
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
internal sealed partial class MainWindow : Window, BrowserConnection.IWindow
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
    // One of the two while locked: the second when there is nothing to unlock yet.
    private UnlockView? unlock;
    private AddVaultView? setup;
    private int locks;
    private UIElement? next; // For the entry that is shown next, instead of its usual page.
    private string? paperReminder; // The key of a paper backup that a lock interrupted; it opens nothing without the sheet.
    private VaultPage? vault;
    private VaultSync? sync; // of the vault in `vault`
    private Breaches breaches = new(); // in that vault
    private readonly BrowserConnection browser;
    private readonly HelloUnlock hello;
    private readonly Updater updater;
    private TrayIcon? tray; // Only when the user wants it.
    private readonly Dialogs dialogs;
    private readonly Files files;
    private NavigationViewItem? page;

    /// <param name="notice">What the installer has to say.</param>
    internal MainWindow(string home, (InfoBarSeverity Severity, string Text)? notice = null)
    {
        this.home = home;
        settings = Bridge.LoadGuiSettings(home);
        idle.Minutes = settings.IdleLockMinutes;
        InitializeComponent();
        ExtendsContentIntoTitleBar = true;
        SetTitleBar(AppTitleBar);
        AppWindow.SetIcon(Path.Combine(AppContext.BaseDirectory, "Assets", "rootvault.ico"));
        handle = WindowNative.GetWindowHandle(this);
        RestoreSize();
        var theme = ThemeSettings.CreateForWindowId(AppWindow.Id);
        _ = new CaptionButtons(AppWindow, (FrameworkElement)Content, theme);
        TagChip.Follow(theme);
        files = new Files(handle);
        dialogs = new Dialogs(() => Content.XamlRoot, () => Lock());
        AddKey(VirtualKey.L, () => { if (!Locked) Lock(); });
        AddKey(VirtualKey.G, () => { if (vault != null && !dialogs.IsOpen) Leave(GeneratorItem); });

        worker = new VaultWorker(home);
        hello = new HelloUnlock(worker, new WindowsHello(home, handle));
        hello.BusyChanged += () => unlock?.WaitForHello(hello.Busy);
        browser = new BrowserConnection(worker, this, idle, DispatcherQueue);
        updater = new Updater(home, OnUpdateReady);
        clipboard = new SecretClipboard(handle);
        clearing = DispatcherQueue.CreateTimer();
        clearing.IsRepeating = false;
        clearing.Tick += (_, _) => clipboard.Clear();
        session = new SessionWatch(
            handle,
            screenLocked: () =>
            {
                dialogs.StopShowing(); // The camera.
                if (settings.LockOnScreenLock) Lock();
            },
            suspending: () => Lock(),
            resumed: () => LockIfIdle());
        input = new InputWatch(OnInput);
        ((FrameworkElement)Content).Loaded += (_, _) => input.Watch(Content.XamlRoot.ContentIsland);
        idleCheck = DispatcherQueue.CreateTimer();
        idleCheck.Interval = TimeSpan.FromSeconds(10);
        idleCheck.Tick += (_, _) =>
        {
            Bridge.RenewHardening();
            tray?.Keep();
            if (LockIfIdle()) return;
            updater.Tick();
            OfferUpdate();
        };
        idleCheck.Start();
        Activated += (_, args) =>
        {
            if (args.WindowActivationState == WindowActivationState.Deactivated)
            {
                hello.Left();
                return;
            }
            // Back in front after a while: look for changes right away.
            sync?.StartAfter(TimeSpan.FromSeconds(5));
            AskHello(pressed: false);
        };
        AppWindow.Changed += (_, _) => { if (presenter.State == OverlappedPresenterState.Minimized || !AppWindow.IsVisible) dialogs.StopShowing(); };
        AppWindow.Closing += OnClosing;
        Closed += OnClosed;
        var warning = session.Works && input.Works ? null : "Rootvault cannot notice when Windows is locked or when nobody uses it. Lock it yourself before you leave.";
        ShowStart(warning);
        if (warning == null && notice is var (severity, text)) OnScreen?.Tell(text, severity);
        _ = updater.Load();
        if (settings.BrowserExtension) browser.Switch(true);
        UseTray();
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
        browser.SetState(false, null);
        hello.Drop(InFront);
        clipboard.Clear();
        // Unsaved changes in a form go too, as in the other desktop apps (design.md §9).
        dialogs.Close();
        files.Close();
        ClosePopups();
        if (!Locked || setup?.IsDirty == true) ShowStart(notice);
        // Also while an unlock is still running: its result must not open the vault any more.
        else unlock?.Reset();
        _ = DropKeys(notice);
    }

    private async Task DropKeys(string? notice)
    {
        var current = ++locks;
        await worker.Lock();
        // The first vault may have been made, or taken back, while the lock waited for that.
        if (current == locks && Locked && (setup != null) == worker.IsSetUp) ShowStart(notice);
    }

    internal void LockAfterError(Exception e)
    {
        Lock();
        ShowStart($"Rootvault locked itself after an internal error ({e.GetType().Name}).");
    }

    // ---- idle lock

    private bool LockIfIdle()
    {
        if (unlock != null || setup is { IsDirty: false } || !idle.Expired) return false;
        Lock($"{(setup == null ? "Locked" : "What you entered was cleared")} after {idle.Minutes} minute{(idle.Minutes == 1 ? "" : "s")} without input.");
        return true;
    }

    /// <summary>
    /// The first input after a long time may come before the timer's next tick, for example after
    /// waking up. It must not count as a sign that somebody was there all the time.
    /// </summary>
    private bool OnInput()
    {
        if (!Locked && idle.Expired)
        {
            // Not from within the message hook.
            DispatcherQueue.Enqueue(() => LockIfIdle(), DispatcherQueuePriority.High);
            return false;
        }
        idle.Input();
        return true;
    }

    // ---- Windows Hello and the TPM

    private bool InFront => GetForegroundWindow() == handle;

    private async void AskHello(bool pressed)
    {
        if (unlock == null) return;
        var result = await hello.Unlock(pressed, () => InFront && !dialogs.IsOpen && unlock?.MayAsk(pressed) == true && ReferenceEquals(Navigation.Content, unlock));
        if (unlock == null) return;
        if (result.Start is { } start) OnUnlocked(start);
        else unlock.ShowHello(hello.Ready, result.Problem);
    }

    private Func<Task>? offer; // What the button of the offer does.
    private Action? refuse; // What closing the offer means.

    private bool offered; // Since the last lock. One is enough.

    /// <summary>After unlocking, at most one: the two ways to protect or open this computer better, or a new version.</summary>
    private async void ShowOffer()
    {
        if (vault == null) return;
        var current = locks;
        try
        {
            var tpm = await worker.Run(engine => engine.TpmOffer());
            if (tpm)
            {
                Offer(InfoBarSeverity.Informational, "Protect Rootvault with this computer's TPM?", $"{Protection.Tpm} {Protection.WayBack}", "Bind it to the TPM", BindTpm, RefuseTpm);
                return;
            }
            var ask = !settings.HelloAsked && !hello.Ready && await hello.IsSetUp();
            if (current != locks || Locked) return;
            if (ask) Offer(InfoBarSeverity.Informational, "Unlock with Windows Hello?", $"{Protection.Hello} You find it under Security later too.", "Turn it on", TurnHelloOn, () => SaveHelloAsked(true));
            else OfferUpdate();
        }
        catch (OperationCanceledException)
        {
        }
        catch (RvException)
        {
            // Only an offer; the page “Security” says what is wrong.
        }
    }

    private void Offer(InfoBarSeverity severity, string title, string text, string? button = null, Func<Task>? run = null, Action? refused = null)
    {
        (offer, refuse) = (run, refused);
        offered |= button != null;
        OfferButton.Content = button;
        OfferButton.IsEnabled = true;
        OfferButton.Visibility = Shown(button != null);
        OfferBar.Say(severity, text, title);
    }

    /// <summary>The offer worked. The page says so below: when that goes, the page does not jump.</summary>
    private void Done(string text)
    {
        if (OnScreen is { } current)
        {
            CloseOffer();
            current.Tell(text);
        }
        else Offer(InfoBarSeverity.Success, "", text);
    }

    private void CloseOffer()
    {
        (offer, refuse) = (null, null);
        OfferBar.IsOpen = false;
    }

    private async void OnOffer(object sender, RoutedEventArgs e)
    {
        if (offer is not { } run) return;
        (offer, refuse) = (null, null);
        OfferButton.IsEnabled = false;
        await run();
    }

    /// <summary>The cross: a no, once and for all. Until then the offer comes back after each unlock.</summary>
    private void OnOfferClosed(InfoBar sender, object args)
    {
        var no = refuse;
        (offer, refuse) = (null, null);
        no?.Invoke();
    }

    private async void RefuseTpm()
    {
        try
        {
            await worker.Run(engine =>
            {
                engine.AnswerTpmOffer(false);
                return true;
            });
        }
        catch (Exception x) when (x is OperationCanceledException or RvException)
        {
            // It comes once more.
        }
    }

    private async Task BindTpm()
    {
        try
        {
            await worker.Run(engine =>
            {
                engine.AnswerTpmOffer(true);
                return true;
            });
            // The keystore has a new key, so the core turned Windows Hello off.
            await hello.Refresh();
            if (!Locked) Done($"Rootvault is bound to this computer's TPM. {Protection.WayBack}");
        }
        catch (OperationCanceledException)
        {
        }
        catch (RvException e)
        {
            Offer(InfoBarSeverity.Error, "The TPM did not work", $"{Errors.Text(e)} Nothing was changed. You can try again under Security.");
        }
    }

    private async Task TurnHelloOn()
    {
        var problem = await hello.On();
        // When it stops working one day, it is offered again.
        if (problem == null) SaveHelloAsked(false);
        if (Locked) return;
        if (problem == null)
        {
            Done("Windows Hello unlocks Rootvault now. Turn it off under Security.");
        }
        else if (problem.Length == 0) CloseOffer();
        else Offer(InfoBarSeverity.Error, "Windows Hello was not turned on", problem);
    }

    // ---- new versions

    /// <summary>
    /// Say once that there is a new version, when somebody is there to read it. Later it is only in
    /// the settings.
    /// </summary>
    private void OfferUpdate()
    {
        if (Locked || offered || OfferBar.IsOpen || !InFront || dialogs.IsOpen || Navigation.Content is SettingsPage) return;
        if (updater.IsReady)
        {
            Offer(InfoBarSeverity.Informational, "The new version of Rootvault is downloaded", "Rootvault closes for the installation and starts again, locked.", "Install now", InstallUpdate);
        }
        else if (updater.Offer is { } update)
        {
            updater.Seen(update);
            Offer(InfoBarSeverity.Informational, $"Rootvault {update.Version} is available", $"{UpdateSettings.Changes(update, 5)}\nYou find it in the settings later too.".TrimStart(), "Download and install", async () =>
            {
                CloseOffer();
                if (!await MayLeave()) return;
                ShowUpdates();
                await updater.Get();
            });
        }
    }

    private void ShowUpdates()
    {
        showUpdates = true;
        Go(SettingsItem);
    }

    private bool showUpdates; // The next time the settings open.

    /// <summary>Right away while the user waits for it, else when it suits.</summary>
    private void OnUpdateReady()
    {
        if (Navigation.Content is SettingsPage) _ = InstallUpdate();
        else OfferUpdate();
    }

    private async Task InstallUpdate()
    {
        CloseOffer();
        if (OnScreen?.IsDirty == true)
        {
            BringToFront();
            if (!await MayLeave()) return;
        }
        // The installer waits until this process has ended.
        if (updater.Install())
        {
            Lock();
            Close();
        }
        else ShowUpdates();
    }

    // ---- pages

    private bool Locked => unlock != null || setup != null;

    private void ShowStart(string? notice)
    {
        CloseVault();
        CloseOffer();
        offered = false;
        unlock?.Forget();
        setup?.Forget();
        (unlock, setup) = (null, null);
        if (worker.IsSetUp) unlock = new UnlockView(worker, OnUnlocked, AskHello, notice);
        else setup = new AddVaultView(worker, dialogs, files, first: true, notice, OnOpened, OfferPaper, ShowRestore, () => { });
        Go(unlock != null ? UnlockItem : SetupItem);
    }

    private void OnUnlocked(Start start)
    {
        if (unlock == null) return; // The other way was faster.
        hello.Drop(InFront);
        unlock = null;
        idle.Input();
        if (start.Vault is { } last) OnOpened(last);
        else ShowVaults(NewPicker(start.Problem, failed: true));
        ShowOffer();
    }

    private void OnOpened(Opened result) => OnOpened(result, false);

    /// <param name="stays">What it says is something to do on other devices.</param>
    private void OnOpened(Opened result, bool stays)
    {
        EndSetup();
        switch (result)
        {
            case Opened.Vault opened:
                CloseVault();
                sync = new VaultSync(worker, opened.View, DispatcherQueue);
                vault = new VaultPage(worker, sync, dialogs, files, Copy, () => Leave(SecurityItem), () => Leave(DevicesItem), AddItemType);
                sync.Changed += _ =>
                {
                    ShowBadges();
                    SaveWifi();
                };
                Go(ItemsItem);
                if (opened.Notice.Length > 0) vault.Tell(opened.Notice, stays: stays);
                // The items are there already, from this computer's copy.
                sync.Start();
                RemindOfPaper();
                SaveWifi();
                break;
            case Opened.Joining join:
                CloseVault();
                ShowVaults(new JoinView(worker, dialogs, files, join, j => OnOpened(new Opened.Vault(j.View, j.Message)), OnGivenUp, () => ShowVaults(NewPicker(null))));
                break;
            case Opened.Copy copy:
                ChooseCopy(copy);
                break;
        }
    }

    /// <summary>
    /// The vault's Wi-Fi networks into Windows, when the user wants that. Does nothing while they
    /// are the same as the last time.
    /// </summary>
    private async void SaveWifi()
    {
        var current = vault;
        try
        {
            var result = await worker.Run(engine => engine.IsUnlocked() ? engine.RunWifiSync(false) : new WifiSyncResult(null, []));
            if (current == null || vault != current) return;
            string[] lines = [.. result.Problems, .. result.Changes is { } changes ? new[] { changes } : []];
            if (lines.Length > 0) current.Tell(string.Join('\n', lines), result.Problems.Length > 0 ? InfoBarSeverity.Warning : InfoBarSeverity.Success);
        }
        catch (Exception e) when (e is OperationCanceledException or RvException)
        {
            // Locked or closed meanwhile. What Windows says comes in the result.
        }
    }

    /// <summary>There is a keystore now.</summary>
    private void EndSetup()
    {
        if (setup == null) return;
        setup.Forget();
        setup = null;
        idle.Input();
    }

    // ---- paper backups

    /// <summary>Once, after a vault was made.</summary>
    private void OfferPaper() => Offer(InfoBarSeverity.Informational, "Print a paper backup?", "If you lose all devices of this vault, only a paper backup gets you back in. It takes a printer and a pen. You can also do it later under Devices.", "Make one…", async () =>
    {
        CloseOffer();
        if (sync != null && await MayLeave()) ShowPaper();
    });

    private void ShowPaper()
    {
        if (sync == null) return;
        next = new PaperPage(worker, sync, dialogs, files, reminder => paperReminder = reminder, notice =>
        {
            next = NewDevices(notice);
            Go(DevicesItem);
        });
        Go(DevicesItem);
    }

    private DevicesPage NewDevices(string? notice) => new(worker, sync!, dialogs, files, ShowPaper, notice);

    /// <summary>
    /// The app locked while the key of a paper backup was on screen: show it again until the user
    /// has written it down (design.md §16).
    /// </summary>
    private async void RemindOfPaper()
    {
        if (paperReminder is not { } text) return;
        if (await dialogs.Ask("Finish your paper backup", text, "I wrote it down", close: "Later") == true) paperReminder = null;
    }

    private void ShowRestore()
    {
        EndSetup();
        ShowVaults(new PaperRestoreView(worker, dialogs, files, j => OnOpened(new Opened.Vault(j.View, j.Message)), () =>
        {
            if (!worker.IsSetUp) ShowStart(null);
            else ShowVaults(NewPicker(null));
        }));
    }

    /// <summary>The user picked storage with another copy of a vault this computer has.</summary>
    private async void ChooseCopy(Opened.Copy copy)
    {
        var use = await dialogs.Ask(copy.Name.Length > 0 ? $"Another copy of “{copy.Name}”" : "Another copy of a vault you use", copy.Message, "Use this place from now on", "Keep the old place");
        try
        {
            if (use is { } picked) OnOpened(await worker.Run(engine => engine.ResolveCopy(picked)), stays: picked);
            else await worker.Run(engine =>
            {
                engine.ForgetCopy();
                return true;
            });
        }
        catch (OperationCanceledException)
        {
        }
        catch (RvException e)
        {
            await dialogs.Ask("That did not work", Errors.Text(e), "OK");
        }
    }

    /// <summary>A request to join is gone.</summary>
    private void OnGivenUp()
    {
        // It was the first vault, and its keystore is gone too.
        if (!worker.IsSetUp) ShowStart(null);
        else ShowVaults(NewPicker("The request is cancelled."));
    }

    private void OnRemoved(string id)
    {
        if (sync?.View.LocalId == id) CloseVault();
        ShowVaults(NewPicker("The vault was removed from this computer."));
    }

    /// <summary>
    /// Travel Mode took the open vault off this computer (design.md §6). The core erased it, with
    /// the note which vault was open last and the key for Windows Hello; here goes what the window
    /// still knows. Nothing is written about it.
    /// </summary>
    private async void OnTravelled()
    {
        clipboard.Clear();
        paperReminder = null;
        CloseOffer();
        CloseVault();
        ShowVaults(NewPicker("Travel Mode: the vault is off this computer, and the unlock secret has changed."));
        _ = worker.Clean();
        await hello.Refresh();
    }

    /// <summary>What belongs to the entry “Vaults” besides the list.</summary>
    private void ShowVaults(UIElement view)
    {
        next = view;
        Go(VaultsItem);
    }

    private VaultPicker NewPicker(string? notice, bool failed = false) => new(worker, dialogs, sync?.View.LocalId, notice, failed, OnOpenedAgain, OnRemoved, () =>
        ShowVaults(new AddVaultView(worker, dialogs, files, first: false, null, OnOpened, OfferPaper, ShowRestore, () => ShowVaults(NewPicker(null)))));

    /// <summary>Opening what is open already keeps its page.</summary>
    private void OnOpenedAgain(Opened result)
    {
        if (result is Opened.Vault opened && sync != null && opened.View.LocalId == sync.View.LocalId) Go(ItemsItem);
        else OnOpened(result);
    }

    private void ShowBadges()
    {
        Mark(DevicesItem, "Devices", sync?.View.PendingRequests ?? 0, "waiting");
        Mark(SecurityItem, "Security", (uint)(sync?.View.Alerts.Length ?? 0), "alerts");
    }

    private static void Mark(NavigationViewItem item, string name, uint count, string what)
    {
        if ((item.InfoBadge?.Value ?? 0) == count) return;
        item.InfoBadge = count == 0 ? null : new InfoBadge { Value = (int)count };
        AutomationProperties.SetName(item, count == 0 ? name : $"{name}, {count} {what}");
    }

    private void CloseVault()
    {
        browser.CloseVault();
        sync?.Stop();
        sync = null;
        breaches = new Breaches();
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
        SetupItem.Visibility = Shown(setup != null);
        UnlockItem.Visibility = Shown(unlock != null);
        LockItem.Visibility = VaultsItem.Visibility = Shown(!Locked);
        ItemsItem.Visibility = TagsItem.Visibility = TypesItem.Visibility = GeneratorItem.Visibility = WatchtowerItem.Visibility = DevicesItem.Visibility = SecurityItem.Visibility = VaultItem.Visibility = Shown(vault != null);
        ShowBadges();
        AppTitleBar.Subtitle = vault?.VaultName ?? "";
        browser.SetState(!Locked, vault?.VaultName);
        tray?.Tell(!Locked);
    }

    private static Visibility Shown(bool yes) => yes ? Visibility.Visible : Visibility.Collapsed;

    private void Go(NavigationViewItem item)
    {
        UpdateNavigation();
        // First, so that the selection has nothing more to do and does not ask about unsaved changes.
        ShowPage(item);
        Navigation.SelectedItem = item;
    }

    private void OnNavigate(NavigationView sender, NavigationViewSelectionChangedEventArgs args)
    {
        if (args.SelectedItem is not NavigationViewItem item || ReferenceEquals(item, page)) return;
        if (OnScreen?.IsDirty != true)
        {
            ShowPage(item);
            return;
        }
        // Stay until the user has decided. Not from within the event.
        DispatcherQueue.Enqueue(() =>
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

    private IPage? OnScreen => Navigation.Content as IPage;

    private async Task<bool> MayLeave()
    {
        var before = locks;
        return OnScreen is not { } current || (await current.MayLeave() && before == locks);
    }

    private void ShowPage(NavigationViewItem item)
    {
        page = item;
        if (item != ItemsItem) vault?.CloseLayer();
        var given = next;
        next = null;
        var updates = showUpdates;
        showUpdates = false;
        Replace(item switch
        {
            _ when item == SetupItem => setup,
            _ when item == UnlockItem => unlock,
            _ when item == ItemsItem => vault,
            _ when item == TagsItem && sync != null => new TagsPage(worker, sync, dialogs, ShowTag),
            _ when item == TypesItem && sync != null => given ?? NewTypes(add: false),
            _ when item == GeneratorItem => NewGenerator(),
            _ when item == WatchtowerItem && sync != null => new WatchtowerPage(worker, sync, dialogs, breaches, ShowItem),
            _ when item == DevicesItem && sync != null => given ?? NewDevices(null),
            _ when item == SecurityItem && sync != null => new SecurityPage(worker, sync, dialogs, hello, SaveHelloAsked, CloseOffer),
            _ when item == VaultItem && sync != null => new VaultSettingsPage(worker, sync, dialogs, files, OnRemoved, OnTravelled),
            _ when item == VaultsItem => given ?? NewPicker(null),
            _ when item == SettingsItem => new SettingsPage(settings, Save, browser, dialogs, updater, () => _ = InstallUpdate(), updates),
            _ => new AboutPage(),
        });
    }

    private int left; // Pages that are gone.

    private void Replace(UIElement? view)
    {
        // These stay while another page is on screen.
        var old = OnScreen;
        var leaves = old != null && !ReferenceEquals(old, view) && !ReferenceEquals(old, vault) && !ReferenceEquals(old, setup) && !ReferenceEquals(old, unlock);
        if (leaves) old!.Forget();
        Navigation.Content = view;
        // The garbage collector sees the small C# objects of a page, but not the megabytes WinUI
        // keeps for them, and would wait for hundreds of pages.
        if (leaves && ++left % 10 == 0) _ = Task.Run(() => GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, blocking: false));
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

    private ItemTypesPage NewTypes(bool add) => new(worker, sync!, dialogs, files, id =>
    {
        Go(ItemsItem);
        if (id != null) vault?.OpenNew(id);
    }, add);

    /// <summary>The list of items leads to a new type for them.</summary>
    private async void AddItemType()
    {
        if (!await MayLeave() || sync == null) return;
        next = NewTypes(add: true);
        Go(TypesItem);
    }

    private void ShowTag(string id)
    {
        vault?.ShowTag(id);
        Go(ItemsItem);
    }

    private void ShowItem(string id, bool archived)
    {
        vault?.ShowItem(id, archived);
        Go(ItemsItem);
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
        var switched = settings.BrowserExtension != changed.BrowserExtension;
        // Not on that page.
        settings = changed with { HelloAsked = settings.HelloAsked, Width = settings.Width, Height = settings.Height };
        if (switched) browser.Switch(settings.BrowserExtension);
        idle.Minutes = settings.IdleLockMinutes;
        UseTray();
        return Write() ?? (tray is { Shown: false } ? "Windows does not show the icon at the moment. Until it does, closing the window ends Rootvault." : null);
    }

    private void UseTray()
    {
        if (settings.Tray == (tray != null)) return;
        tray?.Dispose();
        tray = settings.Tray
            ? new TrayIcon(DispatcherQueue, !Locked, canLock: () => !Locked || unlock?.IsBusy == true, open: BringToFront, @lock: () => Lock(), quit: Quit)
            : null;
    }

    /// <summary>Whether to keep quiet about Windows Hello from now on.</summary>
    private void SaveHelloAsked(bool asked)
    {
        if (settings.HelloAsked == asked) return;
        settings = settings with { HelloAsked = asked };
        // Not kept: then it is offered once more.
        _ = Write();
    }

    private string? Write()
    {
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
        if (size == settings) return;
        settings = size;
        _ = Write();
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

    // ---- what browsers want

    async Task<bool> BrowserConnection.IWindow.AllowBrowser(string name, PairingCode code)
    {
        BringToFront();
        return await dialogs.AskInTurn(
            "Allow a browser?",
            $"“{name}” asks to fill and save logins with Rootvault.\n\nAllow it only if the browser shows the same emoji and letters. A browser you allow can ask for any login of the open vault while Rootvault is unlocked; it gets one only when you pick it there.",
            "Allow", "Deny", new CodeView(code));
    }

    void BrowserConnection.IWindow.ComeForward() => BringToFront();

    void BrowserConnection.IWindow.CopyForBrowser(string value, string what)
    {
        if (!Locked) Copy(what, value);
    }

    void BrowserConnection.IWindow.OnBrowserInput()
    {
        OnInput();
        // The connection may have stopped answering because the idle time was over.
        if (!Locked && !idle.Expired) browser.SetState(true, vault?.VaultName);
    }

    void BrowserConnection.IWindow.OnBrowserChange() => vault?.OnChangedOutside();

    private async void OnClosing(AppWindow sender, AppWindowClosingEventArgs args)
    {
        // Without an icon there would be no way back to a hidden window but starting the app again.
        var hides = tray is { Shown: true };
        var asks = OnScreen?.IsDirty == true;
        if (!hides && !asks) return;
        args.Cancel = true;
        if (asks)
        {
            BringToFront();
            if (!await MayLeave()) return;
        }
        if (hides) HideAndLock();
        else Close();
    }

    /// <summary>What stays behind the icon in the taskbar holds no keys (design.md §9).</summary>
    private void HideAndLock()
    {
        SaveSize();
        Lock();
        AppWindow.Hide();
        // The next look at the window is a new one, so Windows Hello may ask again.
        hello.Left();
    }

    /// <summary>The entry in the icon's menu, and what the installer asks for.</summary>
    internal async void Quit()
    {
        if (OnScreen?.IsDirty == true)
        {
            BringToFront();
            if (!await MayLeave()) return;
        }
        Lock();
        Close();
    }

    private void OnClosed(object sender, WindowEventArgs args)
    {
        tray?.Dispose();
        clipboard.Clear();
        hello.Drop(true);
        SaveSize();
        browser.SetState(false, null);
        CloseVault();
        // The process ends right after this. Do not keep the user waiting for a slow store.
        Task.WaitAll([worker.Lock(), browser.End()], TimeSpan.FromSeconds(2));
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
    private static partial nint GetForegroundWindow();

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetForegroundWindow(nint window);
}
