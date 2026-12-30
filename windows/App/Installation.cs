using System.ComponentModel;
using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace Rootvault.App;

/// <summary>
/// The copy of Rootvault that runs: which version it is, whether the installer put it there, and
/// what installing over it and uninstalling need (installer.iss).
/// </summary>
internal static partial class Installation
{
    // The AppId in installer.iss.
#if UPDATE_TEST
    private const string Id = "{BC9B9EB1-3493-4A7A-AA32-8E2CBEF9EFF9}";
#else
    private const string Id = "{E745790E-351A-4583-A638-AEE1F4A5D918}";
#endif
    private const string Connector = "rootvault-native-host";
    private const int StillOpen = 2; // installer.iss knows it.
    private const uint QueryLimited = 0x1000; // PROCESS_QUERY_LIMITED_INFORMATION

    /// <summary>"0.1.612", and the commit it was built from.</summary>
    public static (string Number, string? Commit) Version { get; } = ReadVersion();

    /// <summary>The last part of the version, or 0 when the build did not know it.</summary>
    public static ulong Build { get; } = Version.Number.Split('.') is ["0", "1", var number] && ulong.TryParse(number, out var build) ? build : 0;

    /// <summary>The installer knows this folder, so it can replace what is in it.</summary>
    public static bool IsInstalled { get; } = FindEntry();

    private static string Folder => Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory);

    private static (string, string?) ReadVersion()
    {
        // "0.1.612+<commit>"; the build adds the commit.
        var version = typeof(Installation).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()!.InformationalVersion.Split('+');
        return (version[0], version is [_, { Length: >= 7 } commit] ? commit : null);
    }

    private static bool FindEntry()
    {
        using var entry = Registry.CurrentUser.OpenSubKey($@"Software\Microsoft\Windows\CurrentVersion\Uninstall\{Id}_is1");
        return entry?.GetValue("InstallLocation") is string { Length: > 0 } folder && Same(Path.TrimEndingDirectorySeparator(folder), Folder);
    }

    private static bool Same(string a, string b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);

    // ---- closing

    /// <summary>Somebody with this handle asks the process to close, as Quit in the menu of the icon does.</summary>
    public static EventWaitHandle CloseRequest() => new(false, EventResetMode.AutoReset, RequestName(Environment.ProcessId));

    private static string RequestName(int process) => $@"Local\rootvault-close-{process}";

    /// <summary>
    /// For the installer: ask every Rootvault that runs from this folder to close, and wait for it.
    /// It locks first, and asks the user about unsaved changes.
    /// </summary>
    public static int CloseOthers()
    {
        var waited = Stopwatch.StartNew();
        var asked = new HashSet<int>();
        while (true)
        {
            var others = Running(Path.GetFileNameWithoutExtension(Environment.ProcessPath)!, path => Same(path, Environment.ProcessPath!));
            if (others.Count == 0) return 0;
            // One that is just starting cannot be asked yet.
            foreach (var id in others.Where(id => !asked.Contains(id)))
            {
                if (!EventWaitHandle.TryOpenExisting(RequestName(id), out var request)) continue;
                using (request) request.Set();
                asked.Add(id);
            }
            if (waited.Elapsed > TimeSpan.FromSeconds(20)) return StillOpen;
            Thread.Sleep(100);
        }
    }

    /// <summary>For uninstalling: end the connectors the browsers started from this folder.</summary>
    public static void EndConnectors()
    {
        foreach (var id in Running(Connector, path => path.StartsWith(Folder + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)))
        {
            try
            {
                using var process = Process.GetProcessById(id);
                process.Kill();
                process.WaitForExit(5000);
            }
            catch (Exception e) when (e is ArgumentException or InvalidOperationException or Win32Exception)
            {
                // It ended by itself.
            }
        }
    }

    private static List<int> Running(string name, Func<string, bool> path)
    {
        var found = new List<int>();
        foreach (var process in Process.GetProcessesByName(name))
        {
            using (process)
            {
                if (process.Id != Environment.ProcessId && PathOf(process.Id) is { } its && path(its)) found.Add(process.Id);
            }
        }
        return found;
    }

    /// <summary>Not Process.MainModule: that wants to read the memory of the process.</summary>
    private static string? PathOf(int id)
    {
        using var process = OpenProcess(QueryLimited, false, (uint)id);
        if (process.IsInvalid) return null;
        var text = new char[1024];
        var length = (uint)text.Length;
        return QueryFullProcessImageNameW(process, 0, text, ref length) ? new string(text, 0, (int)length) : null;
    }

    /// <summary>What the last update replaced. A browser may still have used its connector then.</summary>
    public static void RemoveOld()
    {
        var old = Path.Combine(Folder, ".rootvault-old");
        if (!IsInstalled || !Directory.Exists(old)) return;
        foreach (var file in Directory.EnumerateFiles(old, "*", SearchOption.AllDirectories)) Try(() => File.Delete(file));
        Try(() => Directory.Delete(old, recursive: true));
    }

    private static void Try(Action action)
    {
        try
        {
            action();
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // In use. The next time.
        }
    }

    [LibraryImport("kernel32.dll")]
    private static partial SafeProcessHandle OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, uint process);

    [LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool QueryFullProcessImageNameW(SafeProcessHandle process, uint flags, [Out] char[] name, ref uint size);
}
