using Rootvault.Core;

namespace Rootvault.BridgeCheck;

/// <summary>A second device of a vault, with a home folder of its own.</summary>
internal static class Devices
{
    /// <summary>Join the vault in <paramref name="store"/> and let <paramref name="first"/> approve that.</summary>
    public static void Join(Engine first, Engine second, string store, string master, string name)
    {
        second.JoinVault(store, "", "", name);
        first.Sync();
        first.ApproveRequest(first.PendingRequests().Single().Id, master);
        if (second.PollJoin() == null) throw new InvalidOperationException("the second device did not get in");
        second.Sync();
        first.Sync();
    }

    public static void Copy(string from, string to)
    {
        foreach (var file in Directory.EnumerateFiles(from, "*", SearchOption.AllDirectories))
        {
            var target = Path.Combine(to, Path.GetRelativePath(from, file));
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            if (!File.Exists(target)) File.Copy(file, target);
        }
    }
}
