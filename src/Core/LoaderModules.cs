namespace JniScan.Core;

internal sealed class LdrModule
{
    public ulong DllBase;
    public uint SizeOfImage;
    public string FullDllName = "";
    public string BaseDllName = "";

    public ulong End => DllBase + SizeOfImage;
}

internal static class LoaderModules
{
    private const int PEB_Ldr = 0x18;
    private const int LDR_InLoadOrderModuleList = 0x10;
    private const int E_DllBase = 0x30;
    private const int E_SizeOfImage = 0x40;
    private const int E_FullDllName = 0x48;
    private const int E_BaseDllName = 0x58;

    public sealed class Result
    {
        public List<LdrModule> Modules = new();
        public List<string> Errors = new();
    }

    public static Result Enumerate(ProcessTarget t)
    {
        var res = new Result();
        if (t.PebAddress == IntPtr.Zero)
        {
            res.Errors.Add("PEB недоступен — список модулей загрузчика не прочитан.");
            return res;
        }

        ulong ldr = t.ReadU64((ulong)t.PebAddress + PEB_Ldr);
        if (ldr == 0)
        {
            res.Errors.Add("PEB->Ldr == 0");
            return res;
        }

        ulong head = ldr + LDR_InLoadOrderModuleList;
        ulong link = t.ReadU64(head);
        var seen = new HashSet<ulong>();
        int guard = 0;
        while (link != 0 && link != head && guard++ < 4096)
        {
            if (!seen.Add(link)) break;
            ulong e = link;
            var m = new LdrModule
            {
                DllBase = t.ReadU64(e + E_DllBase),
                SizeOfImage = t.ReadU32(e + E_SizeOfImage),
                FullDllName = t.ReadUnicodeString(e + E_FullDllName) ?? "",
                BaseDllName = t.ReadUnicodeString(e + E_BaseDllName) ?? "",
            };
            if (m.DllBase != 0) res.Modules.Add(m);
            link = t.ReadU64(link);
        }
        if (guard >= 4096) res.Errors.Add("список загрузчика не замкнулся за 4096 шагов");
        return res;
    }
}
