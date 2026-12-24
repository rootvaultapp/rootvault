using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

namespace Rootvault.BridgeCheck;

/// <summary>Counts how often a text is in the memory of a running program, as UTF-16 and UTF-8.</summary>
internal static unsafe partial class Scan
{
    private const uint Committed = 0x1000;
    private const uint NoAccess = 0x01, Guard = 0x100;

    public static int Count(int processId, string text)
    {
        byte[][] patterns = [Encoding.Unicode.GetBytes(text), Encoding.UTF8.GetBytes(text)];
        using var process = Process.GetProcessById(processId);
        var found = 0;
        nint at = 0;
        while (VirtualQueryEx(process.Handle, at, out var region, (nuint)sizeof(Region)) != 0)
        {
            at = region.Base + (nint)region.Size;
            if (region.State != Committed || (region.Protection & (NoAccess | Guard)) != 0) continue;
            var memory = new byte[region.Size];
            if (!ReadProcessMemory(process.Handle, region.Base, memory, region.Size, out var read)) continue;
            foreach (var pattern in patterns)
            {
                var rest = memory.AsSpan(0, (int)read);
                for (int i; (i = rest.IndexOf(pattern)) >= 0; rest = rest[(i + pattern.Length)..]) found++;
            }
        }
        return found;
    }

    /// <summary>MEMORY_BASIC_INFORMATION.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct Region
    {
        public nint Base, AllocationBase;
        public uint AllocationProtection, PartitionId;
        public nuint Size;
        public uint State, Protection, Type;
    }

    [LibraryImport("kernel32.dll")]
    private static partial nuint VirtualQueryEx(nint process, nint address, out Region region, nuint size);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ReadProcessMemory(nint process, nint address, [Out] byte[] buffer, nuint size, out nuint read);
}
