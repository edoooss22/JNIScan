using System.Text;
using JniScan.Core;
using JniScan.Report;

namespace JniScan.Analysis;

internal static class JniTablesAnalyzer
{
    public static void Run(ScanContext ctx)
    {
        var sb = new StringBuilder();
        var jvm = ctx.Jvm;
        if (jvm is null || !jvm.Pe.Valid)
        {
            ctx.Report.Section("ТАБЛИЦЫ JNI В jvm.dll", "jvm.dll не найдена — проверка не выполнялась.");
            return;
        }
        CheckNativeInterface(ctx, sb);
        CheckJavaVmTable(ctx, jvm, sb);
        ScanClonedTables(ctx, jvm, sb);
        ctx.Report.Section("ТАБЛИЦЫ JNI В jvm.dll", sb.ToString());
    }

    private static void CheckNativeInterface(ScanContext ctx, StringBuilder sb)
    {
        sb.AppendLine("ТАБЛИЦА JNINativeInterface_ (JNIEnv)");
        if (ctx.VmTables.Count == 0)
        {
            sb.AppendLine("  разбором данных jvm.dll таблица не найдена.");
            sb.AppendLine();
            return;
        }
        var main = ctx.MainJniTable!;
        foreach (var tbl in ctx.VmTables)
        {
            sb.AppendLine($"  адрес            : 0x{tbl.Address:X} ({ctx.DescribeShort(tbl.Address)})" +
                          (ReferenceEquals(tbl, main) ? "   ← на неё смотрят потоки" : ""));
            sb.AppendLine($"  слотов           : {tbl.Slots}");
            sb.AppendLine($"  слотов вне кода jvm.dll: {tbl.OutsideJvm}");
            sb.AppendLine($"  ссылок из памяти : {(tbl.RefsScanned ? tbl.TotalRefs.ToString() : "не считались")}");
            var jit = tbl.Foreign.Where(x => ctx.InCodeCache(x.Target)).ToList();
            var hostile = tbl.Foreign.Where(x => !ctx.InCodeCache(x.Target)).ToList();
            foreach (var (slot, target) in tbl.Foreign)
                sb.AppendLine($"    слот #{slot,-3} {JniEnvTableAnalyzer.SlotName(slot),-32} 0x{target:X} → " +
                              (ctx.InCodeCache(target) ? "кодовый кеш ВМ (быстрый аксессор, штатно)" : ctx.Describe(target)));
            sb.AppendLine();

            if (ReferenceEquals(tbl, main))
                ctx.Report.Report("JVM",
                        $"Таблица JNI найдена: 0x{tbl.Address:X}, ссылок из памяти: {tbl.TotalRefs}",
                        Severity.Info,
                        "Это штатная таблица JNINativeInterface_ и указатели JNIEnv потоков Java. " +
                        "Число ссылок примерно равно числу потоков Java.")
                    .Add("слотов", tbl.Slots.ToString())
                    .Add("слотов в кодовый кеш (быстрые аксессоры)", jit.Count.ToString());

            if (hostile.Count == 0) continue;
            var f = ctx.Report.Report("JVM",
                $"Таблица JNI по 0x{tbl.Address:X}: {hostile.Count} слотов указывают за пределы jvm.dll",
                Severity.Critical,
                "Таблица функций JNI состоит из указателей на код самой jvm.dll; штатно наружу ведут " +
                "только слоты чтения полей, которые ВМ переводит на быстрые аксессоры в своём кодовом " +
                "кеше. Слот, указывающий куда-то ещё, означает перехват соответствующей функции JNI " +
                "для всех потоков сразу.");
            f.Add("слотов в кодовый кеш (штатно)", jit.Count.ToString());
            foreach (var (slot, target) in hostile.Take(64))
                f.Add($"слот #{slot} {JniEnvTableAnalyzer.SlotName(slot)}", $"0x{target:X} → {ctx.Describe(target)}");
        }
    }

    private static readonly string[] InvokeNames =
    {
        "DestroyJavaVM", "AttachCurrentThread", "DetachCurrentThread",
        "GetEnv", "AttachCurrentThreadAsDaemon",
    };

    private static void CheckJavaVmTable(ScanContext ctx, ImageInMemory jvm, StringBuilder sb)
    {
        var text = jvm.Pe.Sections.Where(s => s.IsExecutable).ToList();
        ulong lo = jvm.Base, hi = jvm.Base + jvm.Size;
        bool InText(ulong p)
        {
            if (p < lo || p >= hi) return false;
            uint rva = (uint)(p - lo);
            return text.Any(s => rva >= s.VirtualAddress && rva < s.VirtualAddress + s.VirtualSize);
        }

        sb.AppendLine("ТАБЛИЦА JNIInvokeInterface_ (JavaVM)");
        int found = 0;
        foreach (var sec in jvm.Pe.Sections)
        {
            if (sec.IsExecutable || sec.Name is not (".rdata" or ".data")) continue;
            if (sec.VirtualSize is 0 or > 64 * 1024 * 1024) continue;
            var buf = new byte[sec.VirtualSize];
            ctx.Target.ReadPartial(jvm.Base + sec.VirtualAddress, buf, out _);
            ulong secVa = jvm.Base + sec.VirtualAddress;

            for (int i = 0; i + 8 * 8 <= buf.Length; i += 8)
            {
                if (BitConverter.ToUInt64(buf, i) != 0) continue;
                if (BitConverter.ToUInt64(buf, i + 8) != 0) continue;
                if (BitConverter.ToUInt64(buf, i + 16) != 0) continue;

                var slots = new ulong[5];
                int inText = 0, foreign = 0;
                bool bad = false;
                for (int k = 0; k < 5; k++)
                {
                    slots[k] = BitConverter.ToUInt64(buf, i + 24 + k * 8);
                    if (InText(slots[k])) { inText++; continue; }
                    var r = ctx.RegionAt(slots[k]);
                    if (r is null || !r.IsCommitted || !r.IsExecutable) { bad = true; break; }
                    foreign++;
                }
                if (bad || inText < 4 || inText + foreign != 5) continue;
                if (i + 64 + 8 <= buf.Length && InText(BitConverter.ToUInt64(buf, i + 64))) continue;

                ulong addr = secVa + (ulong)i;
                found++;
                sb.AppendLine($"  0x{addr:X}  внутрь jvm.dll: {inText}/5, наружу: {foreign}");
                for (int k = 0; k < 5; k++)
                    sb.AppendLine($"      {InvokeNames[k],-28} {ctx.Describe(slots[k])}");

                if (foreign > 0)
                {
                    var f = ctx.Report.Report("JVM",
                        $"Таблица JNIInvokeInterface_ (JavaVM) по 0x{addr:X}: {foreign} слотов " +
                        "ведут за пределы jvm.dll",
                        Severity.Critical,
                        "Через таблицу JavaVM нативный код получает доступ к JVM " +
                        "(AttachCurrentThread → JNIEnv). Все её слоты обязаны указывать на код " +
                        "jvm.dll. Слот, ведущий наружу, — перехват точки входа в JVM: ровно то, " +
                        "что делает нативный чит, чтобы работать с игровыми объектами.");
                    f.Add("адрес таблицы", addr);
                    for (int k = 0; k < 5; k++)
                        f.Add(InvokeNames[k], $"0x{slots[k]:X} → {ctx.Describe(slots[k])}");
                }
                if (found > 8) break;
            }
            if (found > 8) break;
        }
        if (found == 0) sb.AppendLine("  кандидатов не найдено.");
        sb.AppendLine();
    }

    private static void ScanClonedTables(ScanContext ctx, ImageInMemory jvm, StringBuilder sb)
    {
        var text = jvm.Pe.Sections.Where(s => s.IsExecutable).ToList();
        if (text.Count == 0) return;
        ulong lo = jvm.Base, hi = jvm.Base + jvm.Size;
        bool InText(ulong p)
        {
            if (p < lo || p >= hi) return false;
            uint rva = (uint)(p - lo);
            return text.Any(s => rva >= s.VirtualAddress && rva < s.VirtualAddress + s.VirtualSize);
        }

        var stacks = ctx.Threads
            .Where(t => t.StackBase != 0 && t.DeallocationStack != 0 && t.StackBase > t.DeallocationStack)
            .Select(t => (Lo: t.DeallocationStack, Hi: t.StackBase))
            .ToList();
        bool InStack(ulong a) => stacks.Any(s => a >= s.Lo && a < s.Hi);

        var (shLo, shHi) = ctx.SharedMetaspace;
        bool InShared(MemRegion r) => shHi > shLo && r.Base < shHi && r.End > shLo;

        int found = 0;
        sb.AppendLine("КОПИИ ТАБЛИЦ ИНТЕРФЕЙСА ВМ ВНЕ jvm.dll");
        if (shHi > shLo)
            sb.AppendLine($"  архив общих классов 0x{shLo:X}..0x{shHi:X} не просматривается: там лежат " +
                          "клоны таблиц виртуальных функций C++ самой ВМ");

        foreach (var ch in MemoryScan.Chunks(ctx,
                     r0 => MemoryScan.Readable(r0) && !r0.IsImage &&
                           !ctx.CodeCacheAllocations.Contains(r0.AllocationBase) &&
                           !InShared(r0) && !InStack(r0.Base)))
        {
            var r = ch.Region;
            var buf = ch.Exact;
            ulong rbase = ch.Base;
            int i = 0;
            while (i + 8 <= buf.Length)
            {
                ulong v = BitConverter.ToUInt64(buf, i);
                if (!InText(v) && v != 0) { i += 8; continue; }

                int start = i, nonNull = 0, foreign = 0;
                var foreignSlots = new List<(int, ulong)>();
                while (i + 8 <= buf.Length)
                {
                    ulong x = BitConverter.ToUInt64(buf, i);
                    if (x == 0) { i += 8; continue; }
                    if (InText(x)) { nonNull++; i += 8; continue; }
                    if (x is >= 0x10000 and <= 0x7FFFFFFFFFFF && foreign < 16 && nonNull >= 4)
                    {
                        foreignSlots.Add(((i - start) / 8, x));
                        foreign++;
                        i += 8;
                        continue;
                    }
                    break;
                }
                int slots = (i - start) / 8;
                if (nonNull < 8 || slots > 300) continue;

                found++;
                ulong addr = rbase + (ulong)start;
                sb.AppendLine($"  0x{addr:X}  слотов={slots}, в jvm.dll={nonNull}, " +
                              $"чужих={foreign}  ({r.TypeString}/{r.ProtectString})");

                int hostile = 0, toJit = 0;
                foreach (var (_, target) in foreignSlots)
                {
                    var tr = ctx.RegionAt(target);
                    if (tr is null || !tr.IsCommitted || !tr.IsExecutable) continue;
                    if (ctx.ImageAt(target) is { Ldr: not null }) continue;
                    if (ctx.IsKnownExecAlloc(tr)) { toJit++; continue; }
                    hostile++;
                }
                bool exactSize = slots is >= 229 and <= 240 or 8;
                if (hostile == 0 && !exactSize) continue;
                Severity sev = hostile > 0 ? Severity.Critical : Severity.Low;
                string tail = hostile > 0
                    ? $" ({hostile} слотов ведут в неопознанную память)"
                    : toJit > 0 ? $" ({toJit} слотов ведут в кодовый кеш JIT — штатно)" : "";

                var f = ctx.Report.Report("ПЕРЕХВАТЫ",
                    $"Вне jvm.dll найдена таблица из {nonNull} указателей на код jvm.dll " +
                    $"по 0x{addr:X}" + tail,
                    sev,
                    "Массив указателей на функции jvm.dll, лежащий за пределами самой jvm.dll, — " +
                    "это копия таблицы интерфейса (JNINativeInterface_ / JNIInvokeInterface_ и " +
                    "подобных). Чит делает такую копию, чтобы подменить отдельные функции JNI, не " +
                    "трогая оригинальную таблицу: тогда сверка оригинала ничего не показывает. Но " +
                    "копия бывает и штатной: HotSpot держит изменяемую копию таблицы JNI в C-куче и " +
                    "переводит несколько слотов на быстрые аксессоры, сгенерированные " +
                    "JIT-компилятором. Поэтому смотрите не на сам факт копии, а на КУДА ведут её " +
                    "слоты: кодовый кеш JVM — норма, память вне модулей и вне кеша — перехваченная " +
                    "функция JNI.");
                f.Add("адрес таблицы", addr);
                f.Add("слотов всего", slots.ToString());
                f.Add("указателей в jvm.dll", nonNull.ToString());
                f.Add("слотов в кодовый кеш JIT (штатно)", toJit.ToString());
                f.Add("слотов в неопознанную память (улика)", hostile.ToString());
                f.Add("размер совпадает с известным интерфейсом", exactSize ? "да" : "нет");
                f.Add("регион", r.ToString());
                foreach (var (slot, target) in foreignSlots.Take(32))
                    f.Add($"чужой слот #{slot}", $"0x{target:X} → {ctx.Describe(target)}");
                var head = ctx.Target.ReadBytes(addr, Math.Min(256, slots * 8));
                if (head is not null) f.Block("Содержимое", HexDump.Format(head, addr));

                if (found > 64) break;
            }
            if (found > 64) break;
        }
        if (found == 0) sb.AppendLine("  копий не найдено");
        sb.AppendLine();
    }
}
