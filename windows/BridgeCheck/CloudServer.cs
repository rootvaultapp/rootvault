using System.Net;
using System.Net.Sockets;
using System.Security;
using System.Text;

namespace Rootvault.BridgeCheck;

/// <summary>
/// A stand-in for a Nextcloud server, only for this computer: the login in the browser and
/// WebDAV for the user alice with the app password "apppw", kept in a folder.
/// </summary>
internal sealed class CloudServer : IDisposable
{
    public const string User = "alice", AppPassword = "apppw";
    private const string Files = "/remote.php/dav/files/alice";

    private readonly HttpListener listener = new();
    private readonly string folder;

    /// <summary>Opening the login page approves it, as a click there would.</summary>
    public volatile bool Approved;

    public string Address { get; }
    public string WebDav => Address + Files;

    public CloudServer(string folder)
    {
        this.folder = Directory.CreateDirectory(folder).FullName;
        using (var probe = new TcpListener(IPAddress.Loopback, 0))
        {
            probe.Start();
            Address = $"http://localhost:{((IPEndPoint)probe.LocalEndpoint).Port}";
        }
        listener.Prefixes.Add(Address + "/");
        listener.Start();
        _ = Serve();
    }

    public void Dispose() => listener.Close();

    private async Task Serve()
    {
        while (listener.IsListening)
        {
            HttpListenerContext context;
            try
            {
                context = await listener.GetContextAsync();
            }
            catch (Exception e) when (e is HttpListenerException or ObjectDisposedException)
            {
                return;
            }
            _ = Task.Run(() => Answer(context));
        }
    }

    private void Answer(HttpListenerContext context)
    {
        var (request, response) = (context.Request, context.Response);
        try
        {
            var (status, type, body) = Handle(request);
            response.StatusCode = status;
            response.ContentType = type;
            response.ContentLength64 = body.Length;
            if (request.HttpMethod != "HEAD") response.OutputStream.Write(body);
            response.Close();
        }
        catch (Exception e) when (e is IOException or HttpListenerException or ObjectDisposedException)
        {
            response.Abort();
        }
    }

    private (int Status, string Type, byte[] Body) Handle(HttpListenerRequest request)
    {
        static (int, string, byte[]) Text(int status, string text, string type = "application/json") => (status, type, Encoding.UTF8.GetBytes(text));
        var path = Uri.UnescapeDataString(request.Url!.AbsolutePath);
        switch (path)
        {
            case "/index.php/login/v2" when request.HttpMethod == "POST":
                Approved = false;
                return Text(200, $$"""{"poll": {"token": "tok", "endpoint": "{{Address}}/login/v2/poll"}, "login": "{{Address}}/login/v2/flow/tok"}""");
            case "/login/v2/flow/tok":
                Approved = true;
                return Text(200, "<h1>Rootvault approved</h1><p>Go back to the app.</p>", "text/html");
            case "/login/v2/poll":
                return Approved ? Text(200, $$"""{"server": "{{Address}}", "loginName": "{{User}}", "appPassword": "{{AppPassword}}"}""") : Text(404, "{}");
        }
        if (request.Headers["Authorization"] != "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes($"{User}:{AppPassword}"))) return Text(401, "");
        if (path.StartsWith("/ocs/v1.php/cloud/user", StringComparison.Ordinal)) return Text(200, $"{{\"ocs\": {{\"data\": {{\"id\": \"{User}\"}}}}}}");
        if (!path.StartsWith(Files, StringComparison.Ordinal) || path.Contains("..")) return Text(404, "");
        var place = Path.Combine(folder, path[Files.Length..].Trim('/').Replace('/', Path.DirectorySeparatorChar));
        lock (listener)
        {
            switch (request.HttpMethod)
            {
                case "PROPFIND" when Directory.Exists(place):
                    var href = path.TrimEnd('/');
                    var all = Directory.EnumerateFileSystemEntries(place).Select(e => Entry($"{href}/{Path.GetFileName(e)}", Directory.Exists(e)));
                    return Text(207, $"<?xml version=\"1.0\"?><d:multistatus xmlns:d=\"DAV:\">{Entry(href, true)}{(request.Headers["Depth"] == "0" ? "" : string.Concat(all))}</d:multistatus>", "application/xml");
                case "PROPFIND" when File.Exists(place):
                    return Text(207, $"<?xml version=\"1.0\"?><d:multistatus xmlns:d=\"DAV:\">{Entry(path, false)}</d:multistatus>", "application/xml");
                case "GET" or "HEAD" when File.Exists(place):
                    return (200, "application/octet-stream", File.ReadAllBytes(place));
                case "PUT" when File.Exists(place):
                    return Text(412, "");
                case "PUT" when Directory.Exists(Path.GetDirectoryName(place)):
                    using (var file = File.Create(place)) request.InputStream.CopyTo(file);
                    return Text(201, "");
                case "MKCOL":
                    if (Directory.Exists(place)) return Text(405, "");
                    if (!Directory.Exists(Path.GetDirectoryName(place))) return Text(409, "");
                    Directory.CreateDirectory(place);
                    return Text(201, "");
                case "DELETE" when File.Exists(place):
                    File.Delete(place);
                    return Text(204, "");
                default:
                    return Text(404, "");
            }
        }
    }

    private static string Entry(string path, bool collection) =>
        $"<d:response><d:href>{SecurityElement.Escape(string.Join('/', path.Split('/').Select(Uri.EscapeDataString)))}{(collection ? "/" : "")}</d:href><d:propstat><d:prop><d:resourcetype>{(collection ? "<d:collection/>" : "")}</d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>";
}
