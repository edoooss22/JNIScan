using System.Text;
using System.Text.RegularExpressions;
using JniScan.Core;
using JniScan.Report;

namespace JniScan.Analysis;

internal static class JavaThreadResidueAnalyzer
{
    private static readonly Regex MachineName = new(@"^Thread-\d+$", RegexOptions.Compiled);

    private sealed class Carcass
    {
        public ulong Addr;
        public ulong Env;
        public ulong Vtable;
        public bool VtableInJvm;
        public ulong OsThread;
        public int Tid;
        public bool TidAlive;
        public int State;
        public ulong ThreadObj;
        public string ObjClass = "";
        public string Name = "";
        public bool HasTask;
        public bool TaskKnown;
        public string Where = "";
        public bool InFreedBlock;
        public string Verdict = "";
    }

    public static void Run(ScanContext ctx)
    {
        var sb = new StringBuilder();
        sb.AppendLine("ОСТОВЫ JavaThread: ПОТОКИ, ПОДКЛЮЧАВШИЕСЯ К ВИРТУАЛЬНОЙ МАШИНЕ");
        sb.AppendLine();

        var vm = ctx.Vm;
        var m = ctx.Java;
        var table = ctx.MainJniTable;

        if (vm is null || !vm.Valid || m is null)
        {
            sb.AppendLine("  раскладка структур HotSpot недоступна — проверка не выполнялась.");
            ctx.Report.Section("ОСТОВЫ JavaThread", sb.ToString());
            return;
        }
        if (table is null || !table.RefsScanned)
        {
            sb.AppendLine("  ссылки на таблицу JNI не собирались (нет сплошного скана памяти) — " +
                          "проверка не выполнялась.");
            ctx.Report.Section("ОСТОВЫ JavaThread", sb.ToString());
            return;
        }
        if (ctx.LiveJavaThreads.Count == 0)
        {
            sb.AppendLine("  список живых JavaThread пуст — сверять остовы не с чем, проверка " +
                          "не выполнялась.");
            ctx.Report.Section("ОСТОВЫ JavaThread", sb.ToString());
            return;
        }

        var c = m.Cache;
        int offJni = ResolveEnvOffset(ctx, vm, table.Address, sb);
        if (offJni < 0)
        {
            ctx.Report.Section("ОСТОВЫ JavaThread", sb.ToString());
            return;
        }
        int offOs = vm.OffAnyOf(("JavaThread", "_osthread"), ("Thread", "_osthread"));
        int offObj = vm.OffAnyOf(("JavaThread", "_threadObj"));
        int offState = vm.OffAnyOf(("JavaThread", "_thread_state"));
        int offTid = vm.OffAnyOf(("OSThread", "_thread_id"));

        var liveEnv = new Dictionary<ulong, (ulong Addr, int Tid, string Name)>();
        foreach (var (addr, tid, name, _) in ctx.LiveJavaThreads)
            liveEnv[addr + (ulong)offJni] = (addr, tid, name);

        var liveTids = ctx.Threads.Select(t => t.Tid).ToHashSet();
        var freed = ctx.HeapBlockSizes.Where(b => !b.Used).OrderBy(b => b.Address).ToArray();

        int liveFound = 0, skippedImage = 0, badForm = 0;
        var carcasses = new List<Carcass>();

        foreach (var (hit, region) in table.Refs)
        {
            if (liveEnv.ContainsKey(hit)) { liveFound++; continue; }

            if (region.IsImage || ctx.ImageAt(hit) is not null) { skippedImage++; continue; }

            ulong jt = hit - (ulong)offJni;
            var k = new Carcass { Addr = jt, Env = hit };
            k.Vtable = c.U64(jt);
            var vimg = ctx.ImageAt(k.Vtable);
            k.VtableInJvm = vimg is not null &&
                            vimg.Name.Equals("jvm.dll", StringComparison.OrdinalIgnoreCase);
            if (!k.VtableInJvm) { badForm++; continue; }

            if (offOs >= 0)
            {
                k.OsThread = c.U64(jt + (ulong)offOs);
                if (k.OsThread is >= 0x10000 and <= 0x7FFFFFFFFFFF && offTid >= 0)
                {
                    uint tid = c.U32(k.OsThread + (ulong)offTid);
                    if (tid is > 0 and < 0x100000 && (tid & 3) == 0) k.Tid = (int)tid;
                }
            }
            k.TidAlive = k.Tid != 0 && liveTids.Contains(k.Tid);
            if (offState >= 0) k.State = (int)c.U32(jt + (ulong)offState);

            if (offObj >= 0)
            {
                ulong handle = c.U64(jt + (ulong)offObj);
                if (handle is >= 0x10000 and <= 0x7FFFFFFFFFFF)
                {
                    ulong oop = m.CompressedOops ? m.DecodeOop(c.U32(handle)) : c.U64(handle);
                    if (m.ClassNameOf(oop) is null) oop = c.U64(handle);
                    string? cls = m.ClassNameOf(oop);
                    if (cls is not null && m.IsAssignableTo(m.KlassOf(oop), "java/lang/Thread"))
                    {
                        k.ThreadObj = oop;
                        k.ObjClass = cls;
                        k.Name = HotSpot.ThreadName(m, oop) ?? "";
                        ulong holder = m.OopField(oop, "holder");
                        if (holder != 0)
                        {
                            k.TaskKnown = true;
                            k.HasTask = m.OopField(holder, "task") != 0;
                        }
                    }
                }
            }

            k.Where = ctx.HeapAllocations().Contains(region.AllocationBase)
                ? $"куча процесса 0x{region.AllocationBase:X}"
                : $"{region.TypeString}/{region.ProtectString} в аллокации 0x{region.AllocationBase:X}";
            k.InFreedBlock = InFreed(freed, jt);
            Classify(k);
            carcasses.Add(k);
        }

        bool truncated = table.TotalRefs > table.Refs.Count;
        int swapped = ctx.LiveJavaThreads.Count(t => c.U64(t.Addr + (ulong)offJni) != table.Address);
        bool selfCheck = liveFound + swapped == ctx.LiveJavaThreads.Count;

        sb.AppendLine($"  таблица функций JNI            : 0x{table.Address:X}");
        sb.AppendLine($"  смещение JNIEnv_ в JavaThread  : 0x{offJni:X}");
        sb.AppendLine($"  ссылок на таблицу в памяти     : {table.TotalRefs}" +
                      (truncated ? $" (разобрано {table.Refs.Count} — сплошной скан обрезан пределом, " +
                                   "число остовов — нижняя оценка)" : ""));
        sb.AppendLine($"  живых JavaThread в списке ВМ   : {ctx.LiveJavaThreads.Count}");
        if (swapped > 0)
            sb.AppendLine($"  смотрят на другую таблицу      : {swapped} (копия ВМ либо подмена — разобрано в разделе таблицы JNIEnv у потоков)");
        sb.AppendLine($"  из них найдено по ссылке       : {liveFound}" +
                      (selfCheck ? "   ← самопроверка сошлась"
                          : "   ← САМОПРОВЕРКА НЕ СОШЛАСЬ: смещение либо предел скана; остовам доверять осторожно"));
        sb.AppendLine($"  ссылок в данных модулей        : {skippedImage} (переменные ВМ и библиотек, не окружения)");
        sb.AppendLine($"  ссылок без формы JavaThread    : {badForm} (таблица виртуальных функций не в jvm.dll)");
        sb.AppendLine($"  ОСТОВОВ JavaThread             : {carcasses.Count}");
        sb.AppendLine($"    из них в освобождённых блоках куч : {carcasses.Count(k => k.InFreedBlock)}");
        sb.AppendLine($"    с целым объектом java/lang/Thread : {carcasses.Count(k => k.ThreadObj != 0)}");
        sb.AppendLine($"    с признаками подключения извне    : {carcasses.Count(k => k.Verdict.Length > 0)}");
        sb.AppendLine();

        if (carcasses.Count > 0)
        {
            sb.AppendLine($"{"JavaThread",-18} {"TID",-8} {"ЖИВ",-5} {"СОСТ.",-6} {"ЗАДАЧА",-8} {"ИМЯ ПОТОКА",-34} ГДЕ ЛЕЖИТ ОСТОВ");
            sb.AppendLine(new string('-', 130));
            foreach (var k in carcasses.OrderByDescending(x => x.Verdict.Length).ThenBy(x => x.Tid))
            {
                sb.AppendLine($"0x{k.Addr:X12}   {(k.Tid != 0 ? k.Tid.ToString() : "?"),-8} " +
                              $"{(k.TidAlive ? "да" : "нет"),-5} {k.State,-6} " +
                              $"{(k.TaskKnown ? (k.HasTask ? "есть" : "НЕТ") : "?"),-8} " +
                              $"{Trunc(k.Name.Length > 0 ? k.Name : (k.ThreadObj != 0 ? "(без имени)" : "(объект не цел)"), 34),-34} " +
                              $"{k.Where}{(k.InFreedBlock ? " [свободный блок]" : "")}");
                if (k.Verdict.Length > 0) sb.AppendLine($"{"",-40}!! {k.Verdict}");
            }
            sb.AppendLine();
        }

        ctx.Fact("javathread.остовов", carcasses.Count.ToString());
        ctx.Fact("javathread.подключённых извне", carcasses.Count(k => k.Verdict.Length > 0).ToString());
        ctx.Fact("javathread.самопроверка", selfCheck ? "сошлась" : "не сошлась");

        Report(ctx, carcasses, selfCheck, truncated);
        ctx.Report.Section("ОСТОВЫ JavaThread", sb.ToString());
    }

    private static int ResolveEnvOffset(ScanContext ctx, VmStructs vm, ulong table, StringBuilder sb)
    {
        int off = vm.OffAnyOf(("JavaThread", "_jni_environment"));
        if (off >= 0) return off;
        if (ctx.JniEnvOffset >= 0)
        {
            sb.AppendLine($"  смещение JNIEnv_ взято из проверки таблицы JNIEnv у потоков: 0x{ctx.JniEnvOffset:X}");
            return ctx.JniEnvOffset;
        }

        var c = ctx.Java!.Cache;
        var counts = new Dictionary<int, int>();
        int checkedThreads = 0;
        foreach (var (addr, _, _, _) in ctx.LiveJavaThreads.Take(64))
        {
            checkedThreads++;
            for (int o = 0; o < 0x1000; o += 8)
                if (c.U64(addr + (ulong)o) == table)
                {
                    counts.TryGetValue(o, out int n);
                    counts[o] = n + 1;
                }
        }
        var best = counts.Where(kv => kv.Value * 2 > checkedThreads).Select(kv => kv.Key).ToList();
        if (best.Count == 1)
        {
            sb.AppendLine($"  смещение JNIEnv_ выведено по {checkedThreads} живым потокам: 0x{best[0]:X}");
            return best[0];
        }
        sb.AppendLine($"  смещение JNIEnv_ в JavaThread не выведено (подходящих смещений {best.Count}) — " +
                      "проверка не выполнялась.");
        return -1;
    }

    private static bool InFreed((ulong Address, ulong Size, bool Used)[] freed, ulong addr)
    {
        int lo = 0, hi = freed.Length - 1;
        while (lo <= hi)
        {
            int mid = (lo + hi) / 2;
            var b = freed[mid];
            if (addr < b.Address) hi = mid - 1;
            else if (addr >= b.Address + b.Size) lo = mid + 1;
            else return true;
        }
        return false;
    }

    private static void Classify(Carcass k)
    {
        if (k.ThreadObj == 0 || !k.TaskKnown || k.HasTask) return;
        bool machine = k.Name.Length == 0 || MachineName.IsMatch(k.Name);
        if (!machine) return;
        k.Verdict = "объект java/lang/Thread цел: задачи нет, имя " +
                    (k.Name.Length == 0 ? "отсутствует" : $"машинное «{k.Name}»") +
                    " — так выглядит поток, подключённый к ВМ извне через AttachCurrentThread" +
                    (k.TidAlive ? "; поток ОС ещё жив" : "; потока ОС больше нет");
    }

    private static void Report(ScanContext ctx, List<Carcass> carcasses, bool selfCheck, bool truncated)
    {
        var attached = carcasses.Where(k => k.Verdict.Length > 0).ToList();
        if (attached.Count > 0)
        {
            var f = ctx.Report.Report("ПОТОКИ",
                $"{attached.Count} остовов JavaThread принадлежат потокам, подключённым к " +
                "виртуальной машине извне",
                Severity.High,
                "Нативному коду, чтобы позвать Java, нужно окружение JNI, а окружение есть " +
                "только у потока, зарегистрированного в ВМ через AttachCurrentThread. Эта " +
                "функция создаёт объект JavaThread в куче C++ и объект java/lang/Thread в " +
                "куче Java; DetachCurrentThread первый освобождает, но не затирает. Остов " +
                "найден по указателю на таблицу функций JNI, который у всех JavaThread один " +
                "и тот же, и подтверждён таблицей виртуальных функций в jvm.dll. Объект " +
                "потока при этом цел, и по нему видно главное: у потока НЕТ задачи на стороне " +
                "Java, а имя ему выдала сама ВМ. Поток, запущенный из Java, задачу имеет " +
                "всегда либо назван тем, кто его запустил. Так выглядит нативный код, " +
                "который подключился к ВМ, попросил у неё услуг и отсоединился.");
            foreach (var k in attached.Take(24))
                f.Add($"JavaThread 0x{k.Addr:X}",
                      $"поток ОС {(k.Tid != 0 ? k.Tid.ToString() : "?")} " +
                      $"({(k.TidAlive ? "жив" : "завершён")}), объект 0x{k.ThreadObj:X} " +
                      $"{k.ObjClass}, имя «{k.Name}», {k.Where}" +
                      (k.InFreedBlock ? ", свободный блок кучи" : ""));
            if (!selfCheck)
                f.Add("оговорка", "самопроверка не сошлась: не все живые потоки найдены по ссылке — " +
                                  "смотреть на смещение JNIEnv_ и предел сплошного скана");
        }

        if (carcasses.Count > 0)
        {
            var f = ctx.Report.Report("ПОТОКИ",
                $"В памяти найдено {carcasses.Count} остовов JavaThread завершившихся потоков " +
                $"(с целым объектом потока: {carcasses.Count(k => k.ThreadObj != 0)})",
                Severity.Info,
                "Опись остовов приводится целиком: по ней видно, какие потоки ВМ существовали " +
                "и ушли — с номерами потоков ОС и именами, где они прочитались. Остов сам " +
                "по себе уликой не является: так заканчивается любой поток Java. Улика — " +
                "остов без задачи и с машинным именем, он вынесен в отдельную находку.");
            foreach (var k in carcasses.OrderBy(x => x.Tid).Take(80))
                f.Add($"0x{k.Addr:X}",
                      $"TID {(k.Tid != 0 ? k.Tid.ToString() : "?")}, " +
                      $"{(k.Name.Length > 0 ? "«" + k.Name + "»" : k.ThreadObj != 0 ? "без имени" : "объект не цел")}, " +
                      $"задача {(k.TaskKnown ? (k.HasTask ? "есть" : "нет") : "?")}");
            if (truncated)
                f.Add("оговорка", "сплошной скан обрезал список ссылок пределом попаданий — " +
                                  "остовов может быть больше");
        }
    }

    private static string Trunc(string s, int n) => s.Length <= n ? s : s[..(n - 1)] + "…";
}
