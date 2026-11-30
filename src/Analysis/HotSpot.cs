using System.Text;
using System.Text.RegularExpressions;
using JniScan.Core;
using JniScan.Report;

namespace JniScan.Analysis;

internal sealed class VmTable
{
    public ulong Address;
    public int Slots;
    public int NonNull;
    public int OutsideJvm;
    public List<(int Slot, ulong Target)> Foreign = new();
    public string Kind = "?";
    public List<(ulong Address, MemRegion Region)> Refs = new();
    public long TotalRefs;
    public bool RefsScanned;
}

internal static class HotSpot
{
    private const int MaxRefs = 20000;

    private static readonly string[] KlassClasses =
    {
        "InstanceKlass", "InstanceMirrorKlass", "InstanceRefKlass",
        "InstanceClassLoaderKlass", "InstanceStackChunkKlass",
        "ObjArrayKlass", "TypeArrayKlass",
    };

    private static readonly Regex Intermediary = new(@"(^|/)class_\d+(\$|$)", RegexOptions.Compiled);

    public static void Layout(ScanContext ctx)
    {
        var jvm = ctx.Jvm;
        if (jvm is null || !jvm.Pe.Valid)
        {
            ctx.Report.Report("JVM", "jvm.dll в процессе не найдена — проверки JNI невозможны",
                Severity.Medium,
                "Все проверки этого сканера опираются на структуры виртуальной машины HotSpot. " +
                "Без jvm.dll в процессе их не на чем выполнять.");
            return;
        }
        var vm = VmStructs.Load(ctx.Target, jvm.Base, jvm.Pe);
        ctx.Vm = vm;
        ctx.Report.Section("РАСКЛАДКА СТРУКТУР HOTSPOT (живой VMStructs)", vm.Render());
        if (!vm.Valid)
            ctx.Report.Report("JVM",
                    "Таблицы VMStructs в jvm.dll не разобраны — разбор структур ВМ недоступен",
                    Severity.Medium,
                    "gHotSpotVMStructs — экспортируемая таблица, через которую HotSpot сообщает " +
                    "раскладку своих внутренних структур; она есть в любой штатной сборке jvm.dll. " +
                    "Её отсутствие или непрочитываемость означает либо необычную сборку ВМ, либо " +
                    "намеренную порчу этих данных.")
                .Add("диагностика", string.Join("; ", vm.Diagnostics));
        int major = 0;
        ulong verVar = vm.Valid ? vm.StaticAddr("Abstract_VM_Version", "_vm_major_version") : 0;
        if (verVar != 0) major = (int)ctx.Target.ReadU32(verVar);
        int jniSlots = major >= 19 ? 235 : major >= 9 ? 234 : 233;
        ctx.Report.AddMeta("Версия ВМ", major > 0 ? $"JDK {major} (слотов в таблице JNI: {jniSlots})" : "не прочитана");
        ctx.VmTables = FindVmTables(ctx, jvm, jniSlots);
        if (vm.Valid)
        {
            ulong baseVar = vm.StaticAddr("MetaspaceObj", "_shared_metaspace_base");
            ulong topVar = vm.StaticAddr("MetaspaceObj", "_shared_metaspace_top");
            if (baseVar != 0 && topVar != 0)
            {
                ulong lo = ctx.Target.ReadU64(baseVar), hi = ctx.Target.ReadU64(topVar);
                if (hi > lo && hi - lo < 4UL * 1024 * 1024 * 1024) ctx.SharedMetaspace = (lo, hi);
            }
        }
    }

    public static void ClassGraph(ScanContext ctx)
    {
        var vm = ctx.Vm;
        if (vm is null || !vm.Valid) return;
        var sb = new StringBuilder();
        var c = new PageCache(ctx.Target, 65536);

        ulong headVar = vm.StaticAddr("ClassLoaderDataGraph", "_head");
        int offNext = vm.Off("ClassLoaderData", "_next");
        int offKlasses = vm.Off("ClassLoaderData", "_klasses");
        int offNextLink = vm.Off("Klass", "_next_link");
        int offName = vm.Off("Klass", "_name");
        int offIkMethods = vm.Off("InstanceKlass", "_methods");

        sb.AppendLine("ОБХОД ГРАФА ЗАГРУЗЧИКОВ ПО СТРУКТУРАМ ВМ");
        sb.AppendLine($"  ClassLoaderDataGraph::_head : 0x{headVar:X}");
        if (headVar == 0 || offNext < 0 || offKlasses < 0 || offNextLink < 0 || offName < 0)
        {
            sb.AppendLine("  в VMStructs нет полей, нужных для обхода графа загрузчиков");
            ctx.Report.Section("ГРАФ КЛАССОВ ВМ", sb.ToString());
            return;
        }

        var methodArrays = new List<ulong>();
        ulong cld = c.U64(headVar);
        int guard = 0, clds = 0;
        var seenCld = new HashSet<ulong>();
        while (cld is >= 0x10000 and <= 0x7FFFFFFFFFFF && guard++ < 100_000)
        {
            if (!seenCld.Add(cld)) break;
            clds++;
            ulong k = c.U64(cld + (ulong)offKlasses);
            int kguard = 0;
            while (k is >= 0x10000 and <= 0x7FFFFFFFFFFF && kguard++ < 200_000)
            {
                if (ctx.LiveKlasses.ContainsKey(k)) break;
                ctx.LiveKlasses[k] = ReadSymbol(c, vm, c.U64(k + (ulong)offName)) ?? "";
                if (offIkMethods >= 0) methodArrays.Add(c.U64(k + (ulong)offIkMethods));
                k = c.U64(k + (ulong)offNextLink);
            }
            cld = c.U64(cld + (ulong)offNext);
        }

        foreach (ulong arr in methodArrays)
        {
            if (arr is < 0x10000 or > 0x7FFFFFFFFFFF) continue;
            int len = (int)c.U32(arr);
            if (len is <= 0 or > 200_000) continue;
            for (int i = 0; i < len; i++)
            {
                ulong m = c.U64(arr + 8 + (ulong)i * 8);
                if (m is >= 0x10000 and <= 0x7FFFFFFFFFFF) ctx.LiveMethods.Add(m);
            }
        }

        int intermediary = ctx.LiveKlasses.Values.Count(n =>
            n.StartsWith("net/minecraft/", StringComparison.Ordinal) && Intermediary.IsMatch(n));
        int vanillaInJars = ctx.Jars?.AllClasses.Count(IsVanillaObf) ?? 0;
        ctx.GameIsRemapped = intermediary >= 500 || (ctx.Jars is { ClassCount: > 100 } && vanillaInJars < 16);

        sb.AppendLine($"  загрузчиков (ClassLoaderData): {clds}");
        sb.AppendLine($"  классов в графе              : {ctx.LiveKlasses.Count}");
        sb.AppendLine($"  методов у этих классов       : {ctx.LiveMethods.Count}");
        sb.AppendLine($"  классов игры в промежуточных именах Fabric: {intermediary}" +
                      (ctx.GameIsRemapped ? " — игра работает на промежуточных именах" : ""));
        ctx.Report.Section("ГРАФ КЛАССОВ ВМ", sb.ToString());
        ctx.Fact("vm.klasses", ctx.LiveKlasses.Count.ToString());
    }

    public static bool IsVanillaObf(string name)
    {
        foreach (string part in name.Split('/', '$'))
        {
            if (part.Length is 0 or > 3) return false;
            foreach (char ch in part)
                if (ch is < 'a' or > 'z') return false;
        }
        return true;
    }

    public static void MetaspacePass(ScanContext ctx)
    {
        var vm = ctx.Vm;
        if (vm is null || !vm.Valid) return;

        var wanted = new Dictionary<ulong, string>();
        foreach (string cls in KlassClasses)
        {
            ulong vt = vm.Vtable(cls);
            if (vt != 0) wanted[vt] = cls;
        }
        var jniByAddr = ctx.VmTables.ToDictionary(t => t.Address);

        var klassObjs = new List<ulong>();
        long bytes = 0;
        foreach (var ch in MemoryScan.Chunks(ctx, MemoryScan.PrivateAnyData))
        {
            bytes += ch.Length;
            for (int i = 0; i + 8 <= ch.Length; i += 8)
            {
                ulong v = BitConverter.ToUInt64(ch.Data, i);
                if (v == 0) continue;
                ulong at = ch.Base + (ulong)i;
                if (jniByAddr.TryGetValue(v, out var jni))
                {
                    if (jni.Refs.Count > 0 && jni.Refs[^1].Address == at) continue;
                    jni.TotalRefs++;
                    if (jni.Refs.Count < MaxRefs) jni.Refs.Add((at, ch.Region));
                    continue;
                }
                if (!wanted.ContainsKey(v)) continue;
                if (klassObjs.Count > 0 && klassObjs[^1] == at) continue;
                klassObjs.Add(at);
            }
        }
        foreach (var t in ctx.VmTables) t.RefsScanned = true;

        var c = new PageCache(ctx.Target, 65536);
        int offName = vm.Off("Klass", "_name");
        foreach (ulong a in klassObjs)
        {
            if (ctx.AllKlassObjects.ContainsKey(a)) continue;
            ctx.AllKlassObjects[a] = ctx.LiveKlasses.TryGetValue(a, out var n)
                ? n
                : offName < 0 ? "" : ReadSymbol(c, vm, c.U64(a + (ulong)offName)) ?? "";
        }

        var sb = new StringBuilder();
        sb.AppendLine($"  просмотрено приватной памяти : {bytes / 1048576.0:F0} МБ");
        sb.AppendLine($"  объектов Klass по vtable     : {klassObjs.Count} (из них вне графа " +
                      $"{klassObjs.Count(a => !ctx.LiveKlasses.ContainsKey(a))})");
        foreach (var t in ctx.VmTables)
            sb.AppendLine($"  ссылок на таблицу JNI 0x{t.Address:X} : {t.TotalRefs}");
        ctx.Report.Section("ОБЪЕКТЫ МЕТАПРОСТРАНСТВА И ССЫЛКИ НА ТАБЛИЦУ JNI", sb.ToString());
    }

    public static void CodeCache(ScanContext ctx)
    {
        var vm = ctx.Vm;
        if (vm is null || !vm.Valid) return;
        var c = new PageCache(ctx.Target);
        ulong lowVar = vm.StaticAddr("CodeCache", "_low_bound");
        ulong highVar = vm.StaticAddr("CodeCache", "_high_bound");
        if (lowVar == 0 || highVar == 0) return;
        ulong lo = c.U64(lowVar), hi = c.U64(highVar);
        if (hi <= lo || hi - lo >= 4UL * 1024 * 1024 * 1024) return;
        ctx.CodeCacheBounds.Add((lo, hi));
        foreach (var r in ctx.Regions)
            if (r.Base < hi && r.End > lo && r.AllocationBase != 0)
                ctx.CodeCacheAllocations.Add(r.AllocationBase);
    }

    public static void JavaObjectsLayout(ScanContext ctx)
    {
        if (ctx.Vm is null || !ctx.Vm.Valid || ctx.LiveKlasses.Count == 0) return;
        ctx.Java = JavaMeta.Create(ctx);
    }

    public static void JavaThreadList(ScanContext ctx)
    {
        var vm = ctx.Vm;
        var m = ctx.Java;
        if (vm is null || !vm.Valid || m is null) return;
        var c = m.Cache;
        ulong listVar = vm.StaticAddrAny(("ThreadsSMRSupport", "_java_thread_list"), ("Threads", "_thread_list"));
        int offLen = vm.OffAnyOf(("ThreadsList", "_length"));
        int offArr = vm.OffAnyOf(("ThreadsList", "_threads"));
        int offThreadObj = vm.OffAnyOf(("JavaThread", "_threadObj"));
        int offOsThread = vm.OffAnyOf(("JavaThread", "_osthread"), ("Thread", "_osthread"));
        int offTid = vm.OffAnyOf(("OSThread", "_thread_id"));
        if (listVar == 0 || offArr < 0 || offLen < 0) return;

        ulong list = c.U64(listVar);
        if (list is < 0x10000 or > 0x7FFFFFFFFFFF) return;
        uint len = c.U32(list + (ulong)offLen);
        ulong arr = c.U64(list + (ulong)offArr);
        if (len is 0 or > 100_000 || arr is < 0x10000 or > 0x7FFFFFFFFFFF) return;

        for (uint i = 0; i < len; i++)
        {
            ulong jt = c.U64(arr + i * 8);
            if (jt is < 0x10000 or > 0x7FFFFFFFFFFF) continue;
            ulong obj = 0;
            if (offThreadObj >= 0)
            {
                ulong handle = c.U64(jt + (ulong)offThreadObj);
                if (handle is >= 0x10000 and <= 0x7FFFFFFFFFFF)
                {
                    obj = m.CompressedOops ? m.DecodeOop(c.U32(handle)) : c.U64(handle);
                    if (m.ClassNameOf(obj) is null) obj = c.U64(handle);
                }
            }
            int tid = 0;
            if (offOsThread >= 0 && offTid >= 0)
            {
                ulong os = c.U64(jt + (ulong)offOsThread);
                if (os is >= 0x10000 and <= 0x7FFFFFFFFFFF) tid = (int)c.U32(os + (ulong)offTid);
            }
            ctx.LiveJavaThreads.Add((jt, tid, ThreadName(m, obj) ?? "", obj));
        }
    }

    public static string? ThreadName(JavaMeta m, ulong threadObj)
    {
        if (threadObj == 0) return null;
        string? n = m.StringField(threadObj, "name");
        if (!string.IsNullOrEmpty(n)) return n;
        ulong holder = m.OopField(threadObj, "holder");
        if (holder != 0)
        {
            n = m.StringField(holder, "name");
            if (!string.IsNullOrEmpty(n)) return n;
        }
        return null;
    }

    public static string? ReadSymbol(PageCache c, VmStructs vm, ulong sym)
    {
        if (sym is < 0x10000 or > 0x7FFFFFFFFFFF) return null;
        int offLen = vm.Off("Symbol", "_length");
        int offBody = vm.OffAny("Symbol", "_body[0]", "_body");
        if (offLen < 0) offLen = 4;
        if (offBody < 0) offBody = 6;
        Span<byte> head = stackalloc byte[8];
        if (!c.Read(sym, head)) return null;
        int len = BitConverter.ToUInt16(head[offLen..]);
        if (len is < 1 or > 512) return null;
        var body = new byte[len];
        if (!c.Read(sym + (ulong)offBody, body)) return null;
        return JavaNames.DecodeModifiedUtf8(body);
    }

    private static List<VmTable> FindVmTables(ScanContext ctx, ImageInMemory jvm, int size)
    {
        var res = new List<VmTable>();
        ulong imgLo = jvm.Base, imgHi = jvm.Base + jvm.Size;
        var textSections = jvm.Pe.Sections.Where(s => s.IsExecutable).ToList();
        if (textSections.Count == 0) return res;

        bool InText(ulong p)
        {
            if (p < imgLo || p >= imgHi) return false;
            uint rva = (uint)(p - imgLo);
            return textSections.Any(s => rva >= s.VirtualAddress && rva < s.VirtualAddress + s.VirtualSize);
        }

        const int MaxForeign = 24;
        foreach (var sec in jvm.Pe.Sections)
        {
            if (sec.IsExecutable) continue;
            if (sec.VirtualSize is 0 or > 64 * 1024 * 1024) continue;
            if (sec.Name is not (".rdata" or ".data")) continue;

            var buf = new byte[sec.VirtualSize];
            ctx.Target.ReadPartial(jvm.Base + sec.VirtualAddress, buf, out _);
            ulong secVa = jvm.Base + sec.VirtualAddress;
            ulong At(int off) => BitConverter.ToUInt64(buf, off);

            for (int off = 0; off + size * 8 <= buf.Length; off += 8)
            {
                if (At(off) != 0 || At(off + 8) != 0 || At(off + 16) != 0) continue;
                if (!InText(At(off + 32))) continue;
                int inText = 0;
                var foreign = new List<(int, ulong)>();
                bool ok = true;
                for (int q = 4; q < size && ok; q++)
                {
                    ulong v = At(off + q * 8);
                    if (v == 0) { ok = false; break; }
                    if (InText(v)) { inText++; continue; }
                    foreign.Add((q, v));
                    if (foreign.Count > MaxForeign) ok = false;
                }
                if (!ok) continue;
                res.Add(new VmTable
                {
                    Address = secVa + (ulong)off,
                    Slots = size,
                    NonNull = size - 4,
                    OutsideJvm = foreign.Count,
                    Foreign = foreign,
                    Kind = "JNINativeInterface_ (JNIEnv)",
                });
                off += size * 8 - 8;
            }
        }
        return res;
    }
}
