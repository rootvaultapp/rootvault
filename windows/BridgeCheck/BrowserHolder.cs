using Rootvault.Core;

namespace Rootvault.BridgeCheck;

/// <summary>Another Rootvault app that serves the browsers of a home. It allows none.</summary>
internal sealed class BrowserHolder : BrowserWindow
{
    private BrowserLink? link;

    public static void Run(string home)
    {
        using var engine = new Engine(home, false);
        var holder = new BrowserHolder();
        using var link = holder.link = new BrowserLink(engine, holder);
        Console.WriteLine(link.Listen() ? "listens" : "taken");
        while (Console.ReadLine() != null) { }
        link.Stop();
    }

    public void AskPairing(ulong question, string name, PairingCode code) => link!.Answer(question, false);
    public void ShowUnlock() { }
    public void Copy(string value, string what) { }
    public void Touched() { }
    public void Changed() { }
}
