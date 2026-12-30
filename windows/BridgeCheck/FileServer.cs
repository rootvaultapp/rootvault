using System.Net;

namespace Rootvault.BridgeCheck;

/// <summary>
/// A web server for the files in a folder, for installer-test.ps1. Only this computer reaches it.
/// It is slow on purpose, to have time to see a download and to stop it. It writes down what each
/// request says about the one who asks.
/// </summary>
internal sealed class FileServer : IDisposable
{
    private const int Turns = 20; // per second
    private readonly HttpListener listener = new();
    private readonly string folder;
    private readonly int block;

    public FileServer(string folder, int port, int kilobytesPerSecond)
    {
        (this.folder, block) = (folder, kilobytesPerSecond * 1000 / Turns);
        listener.Prefixes.Add($"http://localhost:{port}/");
        listener.Start();
        _ = Serve();
    }

    public void Dispose() => listener.Close();

    private async Task Serve()
    {
        while (listener.IsListening)
        {
            try
            {
                var context = await listener.GetContextAsync();
                _ = Task.Run(() => Answer(context));
            }
            catch (Exception e) when (e is HttpListenerException or ObjectDisposedException)
            {
                return;
            }
        }
    }

    private void Answer(HttpListenerContext context)
    {
        var (request, response) = (context.Request, context.Response);
        try
        {
            var headers = string.Join("; ", request.Headers.AllKeys.Order().Select(k => $"{k}: {request.Headers[k]}"));
            lock (listener) File.AppendAllText(Path.Combine(folder, "requests.log"), $"{request.HttpMethod} {request.RawUrl} {headers}\n");
            var path = Path.Combine(folder, Path.GetFileName(request.Url!.AbsolutePath));
            if (request.HttpMethod != "GET" || !File.Exists(path))
            {
                response.StatusCode = 404;
                response.Close();
                return;
            }
            using var file = File.OpenRead(path);
            response.ContentLength64 = file.Length;
            var buffer = new byte[block];
            for (int n; (n = file.Read(buffer)) > 0; Thread.Sleep(1000 / Turns)) response.OutputStream.Write(buffer, 0, n);
            response.Close();
        }
        catch (Exception e) when (e is IOException or HttpListenerException or ObjectDisposedException)
        {
            response.Abort();
        }
    }
}
