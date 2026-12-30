using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Rootvault.Core;
using Windows.System;

namespace Rootvault.App;

/// <summary>In the order of the list in the form.</summary>
internal enum StorePlaceKind { Folder, Nextcloud, WebDav, S3, Sftp }

/// <summary>Where a vault is stored: for a new vault, for joining one and for moving one.</summary>
internal sealed partial class StoreForm : UserControl
{
    private const string DefaultFolder = "Rootvault";

    private readonly VaultWorker worker;
    private readonly Dialogs dialogs;
    private readonly ComboBox kind = new() { Name = "StoreKind", Header = "Kind of storage", HorizontalAlignment = HorizontalAlignment.Stretch };
    private readonly StackPanel[] parts;

    private readonly TextBox path = Box("StoreFolder", "Folder");
    private readonly TextBox server = Box("NextcloudServer", "Nextcloud server", "For example cloud.example.com");
    private readonly TextBox cloudFolder = Box("NextcloudFolder", "Folder in your Nextcloud", text: DefaultFolder);
    private readonly TextBox cloudUser = Box("NextcloudUser", "Nextcloud user name");
    private readonly PasswordBox cloudSecret = Secret("NextcloudSecret", "App password");
    private readonly TextBlock loginState = Ui.Live(Ui.Text(""));
    private readonly Button logIn, stopLogIn;
    private readonly HyperlinkButton otherLogin = new() { Name = "OtherLogin", Padding = new Thickness(0) };
    private readonly StackPanel byPassword;
    private readonly TextBox address = Box("StoreAddress", "Address", "For example cloud.example.com/dav/folder");
    private readonly TextBox user = Box("StoreUser", "User name");
    private readonly PasswordBox secret = Secret("StoreSecret", "Password");
    private readonly TextBox bucket = Box("BucketAddress", "Address", "s3://bucket/folder?endpoint=https://…&region=…");
    private readonly TextBox accessKey = Box("AccessKey", "Access key");
    private readonly PasswordBox secretKey = Secret("SecretKey", "Secret key");
    private readonly TextBox host = Box("SshServer", "SSH server", "For example nas.example.com");
    private readonly TextBox port = Box("SshPort", "Port", "22");
    private readonly TextBox login = Box("SshUser", "User name");
    private readonly PasswordBox sshSecret = Secret("SshSecret", "Password");
    private readonly TextBox remoteFolder = Box("SshFolder", "Folder", text: DefaultFolder);

    private NextcloudLogin? nextcloud; // Approved in the browser.
    private string? trusted; // The SSH server whose key the user compared.
    /// <summary>The user picked another kind of storage.</summary>
    internal event Action? KindChanged;

    private int attempt; // Of a browser login; another number ends the wait.

    private readonly TextBlock aboutFolder = Ui.Note("");

    /// <summary>What to say about a folder on this computer.</summary>
    public string FolderNote { set => aboutFolder.Text = value; }

    /// <param name="folderNote">See <see cref="FolderNote"/>.</param>
    internal StoreForm(VaultWorker worker, Dialogs dialogs, Files files, string folderNote)
    {
        (this.worker, this.dialogs, FolderNote) = (worker, dialogs, folderNote);
        var browse = Ui.Button("BrowseFolder", "Browse…", async () => { if (await files.Folder() is { } picked) path.Text = picked; });
        browse.VerticalAlignment = VerticalAlignment.Bottom;
        logIn = Ui.Button("NextcloudLogIn", "Log in with the browser", LogIn);
        stopLogIn = Ui.Button("StopLogIn", "Stop waiting", EndLogIn);
        byPassword = Ui.Column(12, cloudUser, cloudSecret, Ui.Note("Create one in Nextcloud: Settings → Security → Devices & sessions"));
        otherLogin.Click += (_, _) =>
        {
            EndLogIn();
            byPassword.Visibility = Ui.Shown(byPassword.Visibility == Visibility.Collapsed);
            ShowLogin();
        };
        server.TextChanged += (_, _) => EndLogIn();
        loginState.Name = "LoginState";
        byPassword.Visibility = Visibility.Collapsed;
        port.Width = 100;
        parts =
        [
            Ui.Column(8, Wide(path, browse), aboutFolder),
            Ui.Column(12, server, cloudFolder, Ui.Row(logIn, stopLogIn), loginState, byPassword, otherLogin),
            Ui.Column(12, address, user, secret, Ui.Note("Use an app password if your storage has them, not the password of your account.")),
            Ui.Column(12, bucket, accessKey, secretKey),
            Ui.Column(12, Wide(host, port), login, sshSecret, Ui.Note("Leave the password empty to connect with the SSH keys of this computer."), remoteFolder, Ui.Note("In the home folder of the user; start with / for a full path.")),
        ];
        foreach (var text in new[] { "A folder on this computer", "Nextcloud", "WebDAV", "S3", "SFTP (SSH)" }) kind.Items.Add(text);
        kind.SelectionChanged += (_, _) => ShowKind();
        kind.SelectedIndex = 0;
        var body = Ui.Column(12, kind);
        foreach (var part in parts) body.Children.Add(part);
        Content = body;
        ShowLogin();
    }

    private StorePlaceKind Kind => (StorePlaceKind)Math.Max(0, kind.SelectedIndex);

    internal bool IsDirty => nextcloud != null
        || new[] { path, server, cloudUser, address, user, bucket, accessKey, host, login }.Any(b => b.Text.Length > 0)
        || new[] { cloudSecret, secret, secretKey, sshSecret }.Any(IsFilled);

    internal static bool IsFilled(PasswordBox box)
    {
        var value = box.Password;
        var filled = value.Length > 0;
        SecretText.Wipe(value);
        return filled;
    }

    /// <summary>Fill in what another device said about the store. It never tells a login.</summary>
    /// <param name="folder">Take a folder of this computer over too, if it is there.</param>
    internal void Suggest(string location, bool folder = false)
    {
        // The core writes the user's own folder that way.
        if (location.StartsWith("~\\", StringComparison.Ordinal)) location = Path.Join(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), location[1..]);
        if (folder && Path.IsPathFullyQualified(location) && Directory.Exists(location)) path.Text = location;
        if (!Uri.TryCreate(location, UriKind.Absolute, out var uri) || uri.IsFile) return;
        switch (uri.Scheme)
        {
            case "https" or "http":
                kind.SelectedIndex = (int)StorePlaceKind.WebDav;
                address.Text = location;
                break;
            case "s3":
                kind.SelectedIndex = (int)StorePlaceKind.S3;
                bucket.Text = location;
                break;
            case "sftp":
                kind.SelectedIndex = (int)StorePlaceKind.Sftp;
                host.Text = uri.Host;
                port.Text = uri.Port > 0 ? $"{uri.Port}" : "";
                login.Text = Uri.UnescapeDataString(uri.UserInfo);
                var remote = Uri.UnescapeDataString(uri.AbsolutePath);
                remoteFolder.Text = remote.StartsWith("/~/", StringComparison.Ordinal) ? remote[3..] : remote;
                break;
        }
    }

    /// <summary>
    /// What the form says, after the user compared the key of an SSH server that is new here;
    /// null when they did not accept it. Throws an <see cref="RvException"/> with what is missing.
    /// Call <see cref="Wipe"/> when it is not needed any more.
    /// </summary>
    internal async Task<StorePlace?> Place()
    {
        var place = Read();
        try
        {
            if (Bridge.SshServer(place) is not { } location || location == trusted) return place;
            var key = await worker.Aside(engine => engine.SftpHostKey(location));
            var fingerprint = new TextBlock { Name = "Fingerprint", Text = key.Fingerprint, FontFamily = new("Consolas"), TextWrapping = TextWrapping.Wrap, IsTextSelectionEnabled = true };
            var accepted = await dialogs.Ask(
                "Check the server's key",
                "Rootvault has not connected to this server with a password before. Compare the fingerprint of its key with the server's own, for example with ssh-keygen -lf on its host key file. If they differ, someone may be intercepting the connection: do not continue.",
                "They match", danger: true, more: fingerprint);
            if (accepted != true)
            {
                Wipe(place);
                return null;
            }
            await worker.Aside(engine =>
            {
                engine.TrustHostKey(location, key.Key);
                return true;
            });
            trusted = location;
            return place;
        }
        catch
        {
            Wipe(place);
            throw;
        }
    }

    internal static void Wipe(StorePlace? place) => SecretText.Wipe(place switch
    {
        StorePlace.Address p => p.Secret,
        StorePlace.NextcloudPassword p => p.Secret,
        StorePlace.Sftp p => p.Secret,
        _ => null,
    });

    private StorePlace Read()
    {
        switch (Kind)
        {
            case StorePlaceKind.Folder:
                var folder = path.Text.Trim().Trim('"');
                // A part of a path would count from wherever this program was started.
                if (!Path.IsPathFullyQualified(folder)) throw new RvException.Invalid(folder.Length == 0 ? "Choose a folder for the vault." : "Enter the full path of the folder, for example D:\\Vault.");
                return new StorePlace.Address(folder, "", "");
            case StorePlaceKind.Nextcloud when byPassword.Visibility == Visibility.Visible:
                return new StorePlace.NextcloudPassword(server.Text, cloudUser.Text, cloudSecret.Password, cloudFolder.Text);
            case StorePlaceKind.Nextcloud:
                return new StorePlace.Nextcloud(nextcloud ?? throw new RvException.Invalid("Log in to Nextcloud first."), cloudFolder.Text);
            case StorePlaceKind.WebDav:
                return new StorePlace.Address(WithScheme("https://", address.Text, "Enter the WebDAV address."), user.Text.Trim(), secret.Password);
            case StorePlaceKind.S3:
                return new StorePlace.Address(WithScheme("s3://", bucket.Text, "Enter the address of the S3 bucket."), accessKey.Text.Trim(), secretKey.Password);
            default:
                return new StorePlace.Sftp(host.Text, port.Text, login.Text, sshSecret.Password, remoteFolder.Text);
        }
    }

    private static string WithScheme(string scheme, string text, string missing)
    {
        text = text.Trim();
        if (text.Length == 0) throw new RvException.Invalid(missing);
        return text.Contains("://") ? text : scheme + text.TrimStart('/');
    }

    // ---- the login in the browser

    private async void LogIn()
    {
        EndLogIn();
        var current = attempt;
        var name = server.Text;
        NextcloudLogin? started = null;
        Say("Asking the server…");
        stopLogIn.Visibility = Visibility.Visible;
        logIn.IsEnabled = false;
        try
        {
            started = await worker.Aside(_ => NextcloudLogin.Start(name));
            if (current != attempt) return;
            // The address comes from the server: open web pages only, no other programs.
            if (!Uri.TryCreate(started.LoginUrl(), UriKind.Absolute, out var page) || !WebAddress.IsPage(page)) throw new RvException.Invalid("The server sent no web page to log in on.");
            if (!await Launcher.LaunchUriAsync(page)) throw new RvException.Invalid("Windows could not open the browser.");
            Say("Approve Rootvault in the browser, then come back here.");
            while (current == attempt)
            {
                await Task.Delay(2000);
                if (current != attempt) return;
                string? account;
                try
                {
                    account = await worker.Aside(_ => started.Poll());
                }
                catch (RvException.Offline)
                {
                    continue; // The next try may get through.
                }
                if (current != attempt) return;
                if (account == null) continue;
                (nextcloud, started) = (started, null);
                Say($"Logged in as {account}.");
                break;
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (RvException e)
        {
            if (current == attempt) Say(Errors.Text(e));
        }
        finally
        {
            started?.Dispose();
            if (current == attempt) ShowLogin();
        }
    }

    private void EndLogIn()
    {
        attempt++;
        nextcloud?.Dispose();
        nextcloud = null;
        loginState.Text = "";
        ShowLogin();
    }

    private void Say(string text)
    {
        loginState.Text = text;
        Ui.Announce(loginState);
    }

    private void ShowLogin()
    {
        var typed = byPassword.Visibility == Visibility.Visible;
        logIn.IsEnabled = true;
        logIn.Visibility = Ui.Shown(!typed);
        stopLogIn.Visibility = Visibility.Collapsed;
        otherLogin.Content = typed ? "Log in with the browser instead" : "Use an app password instead";
    }

    private void ShowKind()
    {
        for (var i = 0; i < parts.Length; i++) parts[i].Visibility = Ui.Shown(i == kind.SelectedIndex);
        KindChanged?.Invoke();
    }

    internal void Forget()
    {
        EndLogIn();
        foreach (var box in new[] { cloudSecret, secret, secretKey, sshSecret }) box.Password = "";
        foreach (var box in new[] { path, server, cloudFolder, cloudUser, address, user, bucket, accessKey, host, port, login, remoteFolder }) box.Text = "";
    }

    // ---- parts

    private static TextBox Box(string name, string header, string hint = "", string text = "") =>
        new() { Name = name, Header = header, PlaceholderText = hint, Text = text, IsSpellCheckEnabled = false };

    private static PasswordBox Secret(string name, string header) => new() { Name = name, Header = header };

    /// <summary>The first takes the space the second leaves.</summary>
    private static Grid Wide(FrameworkElement first, FrameworkElement second)
    {
        var grid = new Grid { ColumnSpacing = 8 };
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        Grid.SetColumn(second, 1);
        grid.Children.Add(first);
        grid.Children.Add(second);
        return grid;
    }
}
