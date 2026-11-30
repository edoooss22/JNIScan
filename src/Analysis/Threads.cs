using System.Runtime.InteropServices;
using System.Text;
using static JniScan.Native.NativeApi;

namespace JniScan.Analysis;

internal sealed class ThreadInfo
{
    public int Tid;
    public ulong Win32StartAddress;
    public DateTime CreateTimeUtc;
    public string? Description;
    public ulong Teb;
    public ulong StackBase, DeallocationStack;
}

internal static unsafe class Threads
{
    private const int TEB_StackBase = 0x08;
    private const int TEB_DeallocationStack = 0x1478;

    public static void Run(ScanContext ctx)
    {
        var list = Enumerate(ctx.Target.Pid);
        foreach (var th in list) Fill(ctx, th);
        ctx.Threads = list;

        var sb = new StringBuilder();
        sb.AppendLine($"потоков: {list.Count}");
        sb.AppendLine();
        sb.AppendLine($"{"TID",-8} {"TEB",-18} {"СОЗДАН",-10} {"ИМЯ",-34} ТОЧКА ВХОДА");
        sb.AppendLine(new string('-', 120));
        foreach (var th in list.OrderBy(x => x.CreateTimeUtc))
            sb.AppendLine($"{th.Tid,-8} 0x{th.Teb,-16:X} " +
                          $"{(th.CreateTimeUtc == default ? "-" : th.CreateTimeUtc.ToLocalTime().ToString("HH:mm:ss")),-10} " +
                          $"{Cut(th.Description ?? "-", 34),-34} {ctx.DescribeShort(th.Win32StartAddress)}");
        ctx.Report.Section("ПОТОКИ", sb.ToString());
    }

    private static string Cut(string s, int n) => s.Length <= n ? s : s[..(n - 1)] + "…";

    private static List<ThreadInfo> Enumerate(int pid)
    {
        var result = new List<ThreadInfo>();
        uint size = 1 << 20;
        IntPtr buf = IntPtr.Zero;
        try
        {
            for (int attempt = 0; attempt < 8; attempt++)
            {
                if (buf != IntPtr.Zero) Marshal.FreeHGlobal(buf);
                buf = Marshal.AllocHGlobal((int)size);
                uint ret = 0;
                int st = NtQuerySystemInformation(SYSTEM_INFORMATION_CLASS.SystemProcessInformation,
                    (void*)buf, size, &ret);
                if (st == unchecked((int)0xC0000004))
                {
                    size = Math.Max(ret + (1 << 20), size * 2);
                    continue;
                }
                if (st != 0) return result;
                break;
            }

            byte* p = (byte*)buf;
            while (true)
            {
                uint next = *(uint*)p;
                uint nThreads = *(uint*)(p + 4);
                long procId = *(long*)(p + 0x50);
                if (procId == pid)
                {
                    byte* th = p + 0x100;
                    for (uint i = 0; i < nThreads && i < 100000; i++, th += 0x50)
                    {
                        long ct = *(long*)(th + 0x10);
                        result.Add(new ThreadInfo
                        {
                            CreateTimeUtc = ct > 0 ? DateTime.FromFileTimeUtc(ct) : default,
                            Tid = (int)*(long*)(th + 0x30),
                        });
                    }
                    break;
                }
                if (next == 0) break;
                p += next;
            }
        }
        finally
        {
            if (buf != IntPtr.Zero) Marshal.FreeHGlobal(buf);
        }
        return result;
    }

    private static void Fill(ScanContext ctx, ThreadInfo th)
    {
        IntPtr h = OpenThread(ThreadAccess.QueryInformation, false, th.Tid);
        if (h == IntPtr.Zero) h = OpenThread(ThreadAccess.QueryLimitedInformation, false, th.Tid);
        if (h == IntPtr.Zero) return;
        try
        {
            ulong start = 0;
            if (NtQueryInformationThread(h, THREADINFOCLASS.ThreadQuerySetWin32StartAddress,
                    &start, 8, null) == 0)
                th.Win32StartAddress = start;

            THREAD_BASIC_INFORMATION tbi;
            if (NtQueryInformationThread(h, THREADINFOCLASS.ThreadBasicInformation, &tbi,
                    (uint)sizeof(THREAD_BASIC_INFORMATION), null) == 0)
                th.Teb = (ulong)tbi.TebBaseAddress.ToInt64();

            if (GetThreadDescription(h, out IntPtr desc) >= 0 && desc != IntPtr.Zero)
            {
                string s = Marshal.PtrToStringUni(desc) ?? "";
                if (s.Length > 0) th.Description = s;
                LocalFree(desc);
            }

            if (th.Teb != 0)
            {
                th.StackBase = ctx.Target.ReadU64(th.Teb + TEB_StackBase);
                th.DeallocationStack = ctx.Target.ReadU64(th.Teb + TEB_DeallocationStack);
            }
        }
        finally { CloseHandle(h); }
    }
}
