using System.Text;
using JniScan.Core;
using JniScan.Report;

namespace JniScan.Analysis;

internal static class JavaRefScanAnalyzer
{
    private sealed class RefHit
    {
        public ulong Slot;
        public ulong Oop;
        public ulong Klass;
        public string KlassName = "";
        public string Where = "";
        public bool ForeignClass;
    }

    public static void Run(ScanContext ctx)
    {
        var vm = ctx.Vm;
        if (vm is null || !vm.Valid || ctx.LiveKlasses.Count < 64) return;

        var sb = new StringBuilder();
        var ctxObj = JavaObjects.Create(ctx);
        if (ctxObj is null)
        {
            ctx.Report.Section("ССЫЛКИ НА ОБЪЕКТЫ JAVA ВНЕ КУЧИ",
                "Границы кучи или раскладка объектов не определены — проверка не выполнялась.");
            return;
        }

        sb.AppendLine("ССЫЛКИ НА ОБЪЕКТЫ JAVA, ХРАНИМЫЕ ВНЕ КУЧИ");
        sb.AppendLine($"  куча Java              : 0x{ctxObj.HeapLo:X}..0x{ctxObj.HeapHi:X}");
        sb.AppendLine($"  JNIHandles::_global_handles      : " +
                      $"0x{vm.StaticAddr("JNIHandles", "_global_handles"):X}");
        sb.AppendLine($"  JNIHandles::_weak_global_handles : " +
                      $"0x{vm.StaticAddr("JNIHandles", "_weak_global_handles"):X}");
        sb.AppendLine();

        var hits = new List<RefHit>();
        WalkThreadHandleBlocks(ctx, vm, ctxObj, hits, sb);
        ScanNativeMemory(ctx, ctxObj, hits, sb);

        Report(ctx, hits, sb);
        ctx.Report.Section("ССЫЛКИ НА ОБЪЕКТЫ JAVA ВНЕ КУЧИ", sb.ToString());
    }

    private static void WalkThreadHandleBlocks(ScanContext ctx, VmStructs vm,
        JavaObjects objs, List<RefHit> hits, StringBuilder sb)
    {
        int offActive = vm.Off("JavaThread", "_active_handles");
        int offHandles = vm.Off("JNIHandleBlock", "_handles");
        int offTop = vm.Off("JNIHandleBlock", "_top");
        int offNext = vm.Off("JNIHandleBlock", "_next");
        ulong jtVtable = vm.Vtable("JavaThread");

        sb.AppendLine("БЛОКИ ДЕСКРИПТОРОВ JNI ПО ПОТОКАМ");
        if (offActive < 0 || offTop < 0 || offNext < 0 || jtVtable == 0)
        {
            sb.AppendLine("  раскладка JavaThread/JNIHandleBlock из таблиц ВМ недоступна — " +
                          "точный обход пропущен, работает только сплошной поиск.");
            sb.AppendLine();
            return;
        }
        if (offHandles < 0) offHandles = 0;

        var c = new PageCache(ctx.Target, 32768);
        int threads = 0, blocks = 0, slots = 0;

        foreach (var th in ctx.Threads)
        {
            if (th.Teb == 0) continue;
            ulong jt = FindJavaThread(ctx, c, th.Teb, jtVtable);
            if (jt == 0) continue;
            threads++;

            ulong block = c.U64(jt + (ulong)offActive);
            int guard = 0;
            while (block is >= 0x10000 and <= 0x7FFFFFFFFFFF && guard++ < 256)
            {
                blocks++;
                int top = (int)c.U32(block + (ulong)offTop);
                if (top is < 0 or > 4096) break;
                for (int i = 0; i < top; i++)
                {
                    ulong oop = c.U64(block + (ulong)offHandles + (ulong)i * 8);
                    if (!objs.InHeap(oop)) continue;
                    slots++;
                    var hit = Make(ctx, objs, block + (ulong)offHandles + (ulong)i * 8, oop,
                        $"локальная ссылка потока {th.Tid}");
                    if (hit is not null) hits.Add(hit);
                }
                block = c.U64(block + (ulong)offNext);
            }
        }

        sb.AppendLine($"  потоков Java найдено   : {threads}");
        sb.AppendLine($"  блоков дескрипторов    : {blocks}");
        sb.AppendLine($"  занятых ячеек          : {slots}");
        sb.AppendLine();
    }

    private static ulong FindJavaThread(ScanContext ctx, PageCache c, ulong teb, ulong vtable)
    {
        foreach (ulong basis in new ulong[] { teb + 0x1480, teb + 0x1780 })
        {
            for (int i = 0; i < 64; i++)
            {
                ulong slot = c.U64(basis + (ulong)i * 8);
                if (slot is < 0x10000 or > 0x7FFFFFFFFFFF) continue;
                if (c.U64(slot) == vtable) return slot;

                if (basis != teb + 0x1780) continue;
                for (int k = 0; k < 32; k++)
                {
                    ulong s2 = c.U64(slot + (ulong)k * 8);
                    if (s2 is >= 0x10000 and <= 0x7FFFFFFFFFFF && c.U64(s2) == vtable) return s2;
                }
            }
        }
        _ = ctx;
        return 0;
    }

    private static void ScanNativeMemory(ScanContext ctx, JavaObjects objs, List<RefHit> hits,
        StringBuilder sb)
    {
        int scanned = 0, found = 0;

        foreach (var ch in MemoryScan.Chunks(ctx,
                     r0 => MemoryScan.PrivateData(r0) &&
                           !(r0.Base >= objs.HeapLo && r0.End <= objs.HeapHi)))
        {
            if (hits.Count > 20000) break;
            var r = ch.Region;
            var buf = ch.Exact;
            ulong rbase = ch.Base;
            scanned++;

            for (int i = 0; i + 8 <= buf.Length; i += 8)
            {
                ulong v = BitConverter.ToUInt64(buf, i);
                if (!objs.InHeap(v)) continue;
                var hit = Make(ctx, objs, rbase + (ulong)i, v, "нативная память");
                if (hit is null) continue;
                hits.Add(hit);
                found++;
                if (hits.Count > 20000) break;
            }
        }

        sb.AppendLine("СПЛОШНОЙ ПОИСК ССЫЛОК В НАТИВНОЙ ПАМЯТИ");
        sb.AppendLine($"  просмотрено областей   : {scanned}");
        sb.AppendLine($"  найдено ссылок         : {found}");
        sb.AppendLine();
    }

    private static RefHit? Make(ScanContext ctx, JavaObjects objs, ulong slot, ulong oop,
        string where)
    {
        if (!objs.TryObject(oop, out ulong klass)) return null;
        string name = ctx.LiveKlasses.TryGetValue(klass, out var n) ? n
            : ctx.AllKlassObjects.TryGetValue(klass, out var n2) ? n2 : "";
        if (name.Length == 0) return null;

        bool foreign = ctx.Jars is { ClassCount: > 100 } &&
                       !JarIndex.IsRuntimeClass(name) &&
                       JarIndex.GeneratedKind(name) is null &&
                       !ctx.Jars.Contains(name);

        return new RefHit
        {
            Slot = slot,
            Oop = oop,
            Klass = klass,
            KlassName = name,
            Where = where,
            ForeignClass = foreign,
        };
    }

    private static void Report(ScanContext ctx, List<RefHit> hits, StringBuilder sb)
    {
        if (hits.Count == 0)
        {
            sb.AppendLine("Ссылок на объекты Java вне кучи не найдено.");
            return;
        }

        var byClass = hits.GroupBy(h => h.KlassName)
            .Select(g => (Name: g.Key, Count: g.Count(), Foreign: g.First().ForeignClass,
                          Sample: g.First()))
            .OrderByDescending(x => x.Count)
            .ToList();

        sb.AppendLine($"Всего ссылок: {hits.Count}, различных классов: {byClass.Count}");
        sb.AppendLine($"{"ССЫЛОК",-9} {"ВНЕ АРХИВОВ",-13} КЛАСС");
        sb.AppendLine(new string('-', 110));
        foreach (var x in byClass.Take(80))
            sb.AppendLine($"{x.Count,-9} {(x.Foreign ? "ДА" : "-"),-13} {x.Name}");
        sb.AppendLine();

        var foreign = byClass.Where(x => x.Foreign).ToList();
        if (foreign.Count == 0)
        {
            ctx.Report.Report("JAVA",
                    $"Нативный код держит {hits.Count} ссылок на объекты Java; все классы " +
                    "этих объектов присутствуют в архивах игры",
                    Severity.Info,
                    "Ссылки на объекты Java, хранимые вне кучи, — это дескрипторы JNI: их " +
                    "заводит любой нативный код, работающий с объектами, от библиотек " +
                    "самой ВМ до LWJGL. Уликой был бы класс, которого нет ни в одном " +
                    "архиве, доступном игре. Таких нет — отрицательный результат " +
                    "зафиксирован явно.")
                .Add("ссылок", hits.Count.ToString())
                .Add("классов", byClass.Count.ToString());
            return;
        }

        var f = ctx.Report.Report("JAVA",
            $"Нативный код держит ссылки на объекты {foreign.Count} классов, которых нет " +
            $"ни в одном архиве игры ({foreign.Sum(x => x.Count)} ссылок)",
            Severity.Critical,
            "Нативный код не может держать адрес объекта Java напрямую: сборщик мусора " +
            "объекты перемещает. Поэтому он регистрирует ссылку через JNI, и виртуальная " +
            "машина хранит её вне кучи — в блоке дескрипторов потока или в общем " +
            "хранилище глобальных ссылок. Такие ссылки есть у любой JVM, и сами по себе " +
            "они ничего не значат. Значение имеет класс объекта: код игры и модов лежит " +
            "на диске, и класс оттуда обязан находиться в архивах. Ссылка на объект " +
            "класса, которого в архивах нет, означает, что нативный код удерживает " +
            "объект, созданный не из кода игры.");
        foreach (var x in foreign.Take(48))
            f.Add(x.Name, $"{x.Count} ссылок, например ячейка 0x{x.Sample.Slot:X} → " +
                          $"объект 0x{x.Sample.Oop:X} ({x.Sample.Where})");
        ctx.Fact("jni.foreignRefs", foreign.Sum(x => x.Count).ToString());
    }
}

internal sealed class JavaObjects
{
    public ulong HeapLo, HeapHi;
    public bool CompressedKlass;
    public ulong NarrowKlassBase;
    public int NarrowKlassShift;
    private ScanContext _ctx = null!;
    private PageCache _cache = null!;
    private HashSet<ulong> _klasses = null!;

    public static JavaObjects? Create(ScanContext ctx)
    {
        var vm = ctx.Vm;
        if (vm is null || !vm.Valid) return null;

        var c = new PageCache(ctx.Target, 65536);
        ulong heapVar = vm.StaticAddr("Universe", "_collectedHeap");
        if (heapVar == 0) return null;
        ulong heap = c.U64(heapVar);
        int offRes = vm.Off("CollectedHeap", "_reserved");
        int offStart = vm.Off("MemRegion", "_start");
        int offWords = vm.Off("MemRegion", "_word_size");
        if (heap is < 0x10000 or > 0x7FFFFFFFFFFF || offRes < 0 || offStart < 0 || offWords < 0)
            return null;

        ulong lo = c.U64(heap + (ulong)(offRes + offStart));
        ulong words = c.U64(heap + (ulong)(offRes + offWords));
        ulong hi = lo + words * 8;
        if (lo is < 0x10000 or > 0x7FFFFFFFFFFF || hi <= lo) return null;

        var o = new JavaObjects
        {
            HeapLo = lo,
            HeapHi = hi,
            _ctx = ctx,
            _cache = c,
            CompressedKlass = vm.Field("oopDesc", "_metadata._compressed_klass") is not null,
        };
        ulong nb = vm.StaticAddrAny(("CompressedKlassPointers", "_narrow_klass._base"),
            ("Universe", "_narrow_klass._base"));
        ulong ns = vm.StaticAddrAny(("CompressedKlassPointers", "_narrow_klass._shift"),
            ("Universe", "_narrow_klass._shift"));
        if (nb != 0) o.NarrowKlassBase = c.U64(nb);
        if (ns != 0) o.NarrowKlassShift = (int)c.U32(ns);

        o._klasses = new HashSet<ulong>(ctx.LiveKlasses.Keys);
        foreach (var k in ctx.AllKlassObjects.Keys) o._klasses.Add(k);
        return o._klasses.Count >= 64 ? o : null;
    }

    public bool InHeap(ulong a) => a >= HeapLo && a < HeapHi && (a & 7) == 0;

    public bool TryObject(ulong oop, out ulong klass)
    {
        klass = 0;
        if (!InHeap(oop)) return false;
        ulong mark = _cache.U64(oop);
        if ((mark & 3) == 3 || (mark >> 56) != 0) return false;
        klass = CompressedKlass
            ? NarrowKlassBase + ((ulong)_cache.U32(oop + 8) << NarrowKlassShift)
            : _cache.U64(oop + 8);
        if (klass == 0 || !_klasses.Contains(klass)) { klass = 0; return false; }
        _ = _ctx;
        return true;
    }
}
