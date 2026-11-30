using System.Text;
using JniScan.Core;
using JniScan.Report;

namespace JniScan.Analysis;

internal static class JniHandleResidueAnalyzer
{
    private const int MaxHits = 20000;

    private sealed class Hit
    {
        public ulong Slot, Oop, Klass;
        public string KlassName = "";
        public int Tid;
        public ulong Block;
        public bool Stale;
        public bool Orphan;
        public bool DeadObject;
        public bool ForeignClass;
    }

    private sealed class Blocks
    {
        public int Chains, Total, Slots, Live, Stale;
    }

    public static void Run(ScanContext ctx)
    {
        var sb = new StringBuilder();
        sb.AppendLine("ОСВОБОЖДЁННЫЕ ДЕСКРИПТОРЫ JNI: ЧТО НАТИВНЫЙ КОД ДЕРЖАЛ И ОТПУСТИЛ");
        sb.AppendLine();

        var vm = ctx.Vm;
        if (vm is null || !vm.Valid)
        {
            sb.AppendLine("  Живая раскладка структур HotSpot недоступна — проверка " +
                          "не выполнялась.");
            ctx.Report.Section("ОСВОБОЖДЁННЫЕ ДЕСКРИПТОРЫ JNI", sb.ToString());
            return;
        }

        int offActive = vm.Off("JavaThread", "_active_handles");
        int offHandles = vm.Off("JNIHandleBlock", "_handles");
        int offTop = vm.Off("JNIHandleBlock", "_top");
        int offNext = vm.Off("JNIHandleBlock", "_next");
        ulong jtVtable = vm.Vtable("JavaThread");

        if (offActive < 0 || offTop < 0 || offNext < 0 || jtVtable == 0)
        {
            sb.AppendLine("  В таблицах ВМ нет полей JavaThread::_active_handles или " +
                          "JNIHandleBlock — проверка не выполнялась.");
            ctx.Report.Section("ОСВОБОЖДЁННЫЕ ДЕСКРИПТОРЫ JNI", sb.ToString());
            return;
        }
        if (offHandles < 0) offHandles = 0;

        int capacity = (offTop - offHandles) / 8;
        if (capacity is < 4 or > 4096)
        {
            sb.AppendLine($"  Ёмкость блока дескрипторов из таблиц ВМ получилась " +
                          $"неправдоподобной ({capacity}) — разбор хвостов не выполнялся.");
            ctx.Report.Section("ОСВОБОЖДЁННЫЕ ДЕСКРИПТОРЫ JNI", sb.ToString());
            return;
        }

        var objs = JavaObjects.Create(ctx);
        if (objs is null)
        {
            sb.AppendLine("  Границы кучи Java или раскладка объектов не определены — " +
                          "проверить, что лежит в ячейках, нечем.");
            ctx.Report.Section("ОСВОБОЖДЁННЫЕ ДЕСКРИПТОРЫ JNI", sb.ToString());
            return;
        }

        sb.AppendLine($"  ёмкость блока (из таблиц ВМ): {capacity} ячеек " +
                      $"(_handles +0x{offHandles:X}, _top +0x{offTop:X}, " +
                      $"_next +0x{offNext:X})");
        sb.AppendLine();

        var cache = new PageCache(ctx.Target, 65536);
        var hits = new List<Hit>();
        var stats = new Blocks();
        var known = new HashSet<ulong>();
        var liveBlocks = new List<ulong>();

        WalkLiveThreads(ctx, cache, objs, offActive, offHandles, offTop, offNext, jtVtable,
            capacity, hits, stats, known, liveBlocks, sb);
        WalkOrphanBlocks(ctx, vm, cache, objs, offHandles, offTop, offNext, capacity,
            liveBlocks, hits, known, sb);

        Render(ctx, hits, stats, sb);
        ctx.Report.Section("ОСВОБОЖДЁННЫЕ ДЕСКРИПТОРЫ JNI", sb.ToString());

        ctx.Fact("jni.staleHandles", hits.Count(h => h.Stale).ToString());
        ctx.Fact("jni.orphanBlocks", known.Count.ToString());

        ReportFindings(ctx, hits);
    }

    private static void WalkLiveThreads(ScanContext ctx, PageCache c, JavaObjects objs,
        int offActive, int offHandles, int offTop, int offNext, ulong jtVtable, int capacity,
        List<Hit> hits, Blocks stats, HashSet<ulong> known, List<ulong> liveBlocks,
        StringBuilder sb)
    {
        sb.AppendLine("ДОРОГА 1: ЦЕПОЧКИ БЛОКОВ ЖИВЫХ ПОТОКОВ");

        foreach (var th in ctx.Threads)
        {
            if (th.Teb == 0) continue;
            ulong jt = FindJavaThread(c, th.Teb, jtVtable);
            if (jt == 0) continue;

            ulong block = c.U64(jt + (ulong)offActive);
            int guard = 0;
            bool first = true;
            stats.Chains++;

            while (block is >= 0x10000 and <= 0x7FFFFFFFFFFF && guard++ < 512)
            {
                if (!known.Add(block)) break;
                liveBlocks.Add(block);
                stats.Total++;

                int top = (int)c.U32(block + (ulong)offTop);
                if (top < 0 || top > capacity) top = first ? 0 : capacity;

                for (int i = 0; i < capacity; i++)
                {
                    ulong slot = block + (ulong)offHandles + (ulong)i * 8;
                    ulong oop = c.U64(slot);
                    if (!objs.InHeap(oop)) continue;
                    stats.Slots++;
                    bool stale = i >= top;
                    if (stale) stats.Stale++; else stats.Live++;

                    var h = Make(ctx, objs, slot, oop, th.Tid, block, stale, false);
                    if (h is not null && hits.Count < MaxHits) hits.Add(h);
                }

                block = c.U64(block + (ulong)offNext);
                first = false;
            }
        }

        sb.AppendLine($"  потоков Java с цепочкой : {stats.Chains}");
        sb.AppendLine($"  блоков в цепочках       : {stats.Total}");
        sb.AppendLine($"  ячеек с адресом объекта : {stats.Slots} " +
                      $"(занятых {stats.Live}, ОТПУЩЕННЫХ {stats.Stale})");
        sb.AppendLine();
    }

    private static ulong FindJavaThread(PageCache c, ulong teb, ulong vtable)
    {
        foreach (ulong basis in new[] { teb + 0x1480, teb + 0x1780 })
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
        return 0;
    }

    private static void WalkOrphanBlocks(ScanContext ctx, VmStructs vm, PageCache c,
        JavaObjects objs, int offHandles, int offTop, int offNext, int capacity,
        List<ulong> liveBlocks, List<Hit> hits, HashSet<ulong> known, StringBuilder sb)
    {
        sb.AppendLine("ДОРОГА 2: БЛОКИ, ДО КОТОРЫХ ОТ ЖИВЫХ ПОТОКОВ НЕ ДОЙТИ");

        int fromList = 0, fromScan = 0, oops = 0;
        ulong listVar = vm.StaticAddrAny(("JNIHandleBlock", "_block_free_list"),
            ("JNIHandles", "_block_free_list"));
        if (listVar != 0)
        {
            ulong b = c.U64(listVar);
            int guard = 0;
            while (b is >= 0x10000 and <= 0x7FFFFFFFFFFF && guard++ < 4096)
            {
                if (!known.Add(b)) break;
                fromList++;
                oops += Harvest(ctx, c, objs, b, offHandles, capacity, hits);
                b = c.U64(b + (ulong)offNext);
            }
            sb.AppendLine($"  свободный список ВМ найден по 0x{listVar:X}: блоков {fromList}");
            sb.AppendLine($"  адресов объектов в них  : {oops}");
            sb.AppendLine();
            return;
        }

        sb.AppendLine("  свободный список блоков в таблицах ВМ не объявлен");

        var heap = ctx.HeapBlockSizes.OrderBy(x => x.Address).ToArray();
        if (heap.Length == 0)
        {
            sb.AppendLine("  структурный обход куч не дал размеров блоков — снять образец " +
                          "не с чего, поиск не выполнялся");
            sb.AppendLine();
            return;
        }

        var pattern = new HashSet<(ulong Size, ulong Offset)>();
        foreach (ulong lb in liveBlocks)
        {
            var hb = FindHeapBlock(heap, lb);
            if (hb is not null) pattern.Add((hb.Value.Size, lb - hb.Value.Address));
        }

        sb.AppendLine($"  образцов «блок кучи под блоком дескрипторов»: {pattern.Count}" +
                      (pattern.Count == 0 ? "" : " — " + string.Join(", ",
                          pattern.Select(x => $"размер {x.Size}, смещение {x.Offset}"))));
        if (pattern.Count == 0)
        {
            sb.AppendLine("  живые блоки дескрипторов не лежат в кучах процесса — " +
                          "разделителя нет, поиск не выполнялся: без него признак формы " +
                          "ловит законное хранилище глобальных ссылок (измерено: 1596 " +
                          "ложных блоков на чистой игре)");
            sb.AppendLine();
            return;
        }

        var slots = new List<ulong>();
        foreach (var ch in MemoryScan.Chunks(ctx,
                     r => MemoryScan.PrivateData(r) &&
                          !(r.Base >= objs.HeapLo && r.End <= objs.HeapHi)))
        {
            var buf = ch.Exact;
            for (int off = 0; off + 8 <= buf.Length; off += 8)
            {
                ulong v = BitConverter.ToUInt64(buf, off);
                if (!objs.InHeap(v)) continue;
                slots.Add(ch.Base + (ulong)off);
                if (slots.Count > 4_000_000) break;
            }
            if (slots.Count > 4_000_000) break;
        }
        slots.Sort();
        sb.AppendLine($"  ячеек с адресом объекта вне кучи Java: {slots.Count}");

        ulong span = (ulong)(capacity * 8);
        var tried = new HashSet<ulong>();
        var cand = new List<(ulong Base, ulong Next, int Valid)>();
        int byShape = 0;
        for (int i = 0; i < slots.Count; i++)
        {
            int j = i;
            while (j + 1 < slots.Count && slots[j + 1] - slots[i] < span) j++;
            if (j - i + 1 < 4) continue;

            for (int k = 0; k < capacity; k++)
            {
                ulong bas = slots[i] - (ulong)offHandles - (ulong)k * 8;
                if (bas < 0x10000 || !tried.Add(bas)) continue;
                if (known.Contains(bas)) continue;

                var hb = FindHeapBlock(heap, bas);
                if (hb is null) continue;
                if (!pattern.Contains((hb.Value.Size, bas - hb.Value.Address))) continue;
                byShape++;

                int top = (int)c.U32(bas + (ulong)offTop);
                if (top < 0 || top > capacity) continue;
                ulong next = c.U64(bas + (ulong)offNext);
                if (next != 0 && (next < 0x10000 || next > 0x7FFFFFFFFFFF)) continue;

                int valid = 0;
                for (int q = 0; q < capacity; q++)
                {
                    ulong v = c.U64(bas + (ulong)offHandles + (ulong)q * 8);
                    if (objs.InHeap(v) && objs.TryObject(v, out _)) valid++;
                }
                if (valid < 4) continue;

                cand.Add((bas, next, valid));
                break;
            }
            if (cand.Count > 4000) break;
        }

        var addrs = cand.Select(x => x.Base).ToHashSet();
        int chained = 0;
        foreach (var x in cand)
        {
            if (x.Next != 0 && !addrs.Contains(x.Next) && !known.Contains(x.Next)) continue;
            if (!known.Add(x.Base)) continue;
            chained++;
            fromScan++;
            oops += Harvest(ctx, c, objs, x.Base, offHandles, capacity, hits);
            if (fromScan > 2000) break;
        }

        sb.AppendLine($"  сгущений, прошедших образец кучи : {byShape}");
        sb.AppendLine($"  из них с правдоподобной формой   : {cand.Count}");
        sb.AppendLine($"  из них связаны в цепочку         : {chained}");
        sb.AppendLine($"  блоков принято                   : {fromScan}");
        sb.AppendLine($"  адресов объектов в них           : {oops}");
        sb.AppendLine();
    }

    private static (ulong Address, ulong Size, bool Used)? FindHeapBlock(
        (ulong Address, ulong Size, bool Used)[] heap, ulong addr)
    {
        int lo = 0, hi = heap.Length - 1, best = -1;
        while (lo <= hi)
        {
            int mid = (lo + hi) / 2;
            if (heap[mid].Address <= addr) { best = mid; lo = mid + 1; }
            else hi = mid - 1;
        }
        if (best < 0) return null;
        var b = heap[best];
        return addr < b.Address + b.Size ? b : null;
    }

    private static int Harvest(ScanContext ctx, PageCache c, JavaObjects objs, ulong block,
        int offHandles, int capacity, List<Hit> hits)
    {
        int n = 0;
        for (int i = 0; i < capacity; i++)
        {
            ulong slot = block + (ulong)offHandles + (ulong)i * 8;
            ulong oop = c.U64(slot);
            if (!objs.InHeap(oop)) continue;
            var h = Make(ctx, objs, slot, oop, -1, block, true, true);
            if (h is null) continue;
            n++;
            if (hits.Count < MaxHits) hits.Add(h);
        }
        return n;
    }

    private static Hit? Make(ScanContext ctx, JavaObjects objs, ulong slot, ulong oop,
        int tid, ulong block, bool stale, bool orphan)
    {
        if (!objs.TryObject(oop, out ulong klass)) return null;
        bool live = ctx.LiveKlasses.TryGetValue(klass, out var name);
        if (!live && !ctx.AllKlassObjects.TryGetValue(klass, out name)) return null;
        if (name is null || name.Length == 0) return null;

        bool foreign = ctx.Jars is { ClassCount: > 100 } &&
                       !JarIndex.IsRuntimeClass(name) &&
                       JarIndex.GeneratedKind(name) is null &&
                       !ctx.Jars.Contains(name);

        return new Hit
        {
            Slot = slot, Oop = oop, Klass = klass, KlassName = name,
            Tid = tid, Block = block, Stale = stale, Orphan = orphan,
            DeadObject = !live, ForeignClass = foreign,
        };
    }

    private static void Render(ScanContext ctx, List<Hit> hits, Blocks stats, StringBuilder sb)
    {
        if (hits.Count == 0)
        {
            sb.AppendLine("Ни одной ячейки с адресом объекта не нашлось.");
            return;
        }

        var stale = hits.Where(h => h.Stale && !h.Orphan).ToList();
        sb.AppendLine($"ВСЕГО ЯЧЕЕК С ОБЪЕКТАМИ: {hits.Count}; в цепочках живых потоков " +
                      $"отпущенных {stale.Count}, в блоках вне потоков " +
                      $"{hits.Count(h => h.Orphan)}");
        sb.AppendLine();

        sb.AppendLine("КЛАССЫ, С КОТОРЫМИ НАТИВНЫЙ КОД РАБОТАЛ И ОТПУСТИЛ " +
                      "(цепочки живых потоков)");
        sb.AppendLine($"{"ЯЧЕЕК",-8} {"ВНЕ АРХИВОВ",-13} {"ОБЪЕКТ СОБРАН",-15} КЛАСС");
        sb.AppendLine(new string('-', 116));
        foreach (var g in stale.GroupBy(h => h.KlassName)
                     .OrderByDescending(g => g.Count()).Take(120))
            sb.AppendLine($"{g.Count(),-8} {(g.First().ForeignClass ? "ДА" : "-"),-13} " +
                          $"{(g.Count(h => h.DeadObject) is var d && d > 0 ? d.ToString() : "-"),-15} " +
                          $"{g.Key}");
        sb.AppendLine();

        var byThread = stale.Where(h => h.Tid > 0).GroupBy(h => h.Tid)
            .OrderByDescending(g => g.Count()).ToList();
        if (byThread.Count > 0)
        {
            sb.AppendLine("ПО ПОТОКАМ (что нативный код трогал на каждом)");
            foreach (var g in byThread.Take(60))
            {
                var th = ctx.Threads.FirstOrDefault(t => t.Tid == g.Key);
                sb.AppendLine($"  поток {g.Key} ({th?.Description ?? "без имени"}): " +
                              $"{g.Count()} отпущенных ячеек, классов " +
                              $"{g.Select(h => h.KlassName).Distinct().Count()}");
                foreach (var k in g.GroupBy(h => h.KlassName)
                             .OrderByDescending(x => x.Count()).Take(10))
                    sb.AppendLine($"      {k.Count(),-5} {k.Key}");
            }
            sb.AppendLine();
        }

        var orphan = hits.Where(h => h.Orphan).ToList();
        if (orphan.Count > 0)
        {
            sb.AppendLine("КЛАССЫ В БЛОКАХ ВНЕ ЖИВЫХ ПОТОКОВ " +
                          "(с чем работали на потоках, которых уже нет)");
            sb.AppendLine($"{"ЯЧЕЕК",-8} {"ВНЕ АРХИВОВ",-13} КЛАСС");
            sb.AppendLine(new string('-', 100));
            foreach (var g in orphan.GroupBy(h => h.KlassName)
                         .OrderByDescending(g => g.Count()).Take(80))
                sb.AppendLine($"{g.Count(),-8} {(g.First().ForeignClass ? "ДА" : "-"),-13} " +
                              $"{g.Key}");
            sb.AppendLine();

            sb.AppendLine("БЛОКИ ВНЕ ЖИВЫХ ПОТОКОВ");
            foreach (var g in orphan.GroupBy(h => h.Block).Take(40))
            {
                sb.AppendLine($"  блок 0x{g.Key:X}: ячеек {g.Count()}");
                foreach (var k in g.GroupBy(h => h.KlassName)
                             .OrderByDescending(x => x.Count()).Take(8))
                    sb.AppendLine($"      {k.Count(),-5} {k.Key}" +
                                  (k.First().ForeignClass ? "   ← нет в архивах" : ""));
            }
            sb.AppendLine();
        }
        _ = stats;
    }

    private static void ReportFindings(ScanContext ctx, List<Hit> hits)
    {
        var stale = hits.Where(h => h.Stale).ToList();
        if (stale.Count == 0) return;

        var foreign = stale.Where(h => h.ForeignClass).ToList();
        if (foreign.Count > 0)
        {
            var f = ctx.Report.Report("JAVA",
                $"Нативный код держал и отпустил объекты " +
                $"{foreign.Select(h => h.KlassName).Distinct().Count()} классов, которых нет " +
                $"ни в одном архиве игры ({foreign.Count} ячеек)",
                Severity.Critical,
                "Локальная ссылка JNI живёт один нативный вызов, и по его окончании " +
                "виртуальная машина не затирает ячейку — она лишь откатывает отметку " +
                "занятости назад. Поэтому в блоках дескрипторов остаются адреса объектов, " +
                "с которыми нативный код работал РАНЬШЕ. Здесь среди них найдены объекты " +
                "классов, отсутствующих во всех архивах, доступных игре: значит, из " +
                "нативного кода работали с объектами, созданными не из кода игры. Этот " +
                "остаток лежит в структурах самой виртуальной машины, а не в памяти того, " +
                "кто его оставил, — освобождение своей памяти и снятие перехватов его не " +
                "трогают.");
            foreach (var g in foreign.GroupBy(h => h.KlassName)
                         .OrderByDescending(g => g.Count()).Take(48))
                f.Add(g.Key, $"{g.Count()} ячеек, например 0x{g.First().Slot:X} → объект " +
                             $"0x{g.First().Oop:X}" +
                             (g.First().Tid > 0 ? $", поток {g.First().Tid}" : ", блок вне потоков"));
        }

        var orphan = stale.Where(h => h.Orphan).ToList();
        if (orphan.Count > 0)
        {
            var f = ctx.Report.Report("JAVA",
                $"{orphan.GroupBy(h => h.Block).Count()} блоков дескрипторов JNI не " +
                $"принадлежат ни одному живому потоку ({orphan.Count} ячеек с объектами)",
                orphan.Any(h => h.ForeignClass) ? Severity.High : Severity.Info,
                "Блоки дескрипторов выдаются потоку Java на время его жизни и " +
                "возвращаются в общий свободный список ВМЕСТЕ С СОДЕРЖИМЫМ, когда поток " +
                "завершается. Блок, до которого от живых потоков не дойти, но в котором " +
                "лежат настоящие адреса объектов, — это след работы с игрой из потока, " +
                "которого больше нет. Само по себе это НЕ улика: игра постоянно создаёт " +
                "и завершает рабочие потоки, и на чистом клиенте таких блоков около " +
                "сотни. Смотреть надо на классы: перечень ниже показывает, с чем именно " +
                "работали из нативного кода на потоках, которых уже нет.");
            foreach (var g in orphan.GroupBy(h => h.Block).Take(24))
                f.Add($"0x{g.Key:X}",
                    $"{g.Count()} ячеек: " + string.Join(", ",
                        g.GroupBy(h => h.KlassName).OrderByDescending(x => x.Count())
                            .Take(8).Select(x => $"{x.Key}×{x.Count()}")));
        }

        var dead = stale.Where(h => h.DeadObject).ToList();
        if (dead.Count > 0)
        {
            var f = ctx.Report.Report("JAVA",
                $"{dead.Count} отпущенных дескрипторов JNI указывают на объекты, чей класс " +
                "уже не числится живым",
                Severity.Medium,
                "Ячейка хранит адрес объекта, класс которого в графе загрузчиков больше " +
                "не значится: класс выгружен либо переопределён. Такая ссылка не могла " +
                "быть создана только что — она пережила выгрузку класса. Это датирует " +
                "остаток: работа с этим объектом велась до того, как класс исчез.");
            foreach (var g in dead.GroupBy(h => h.KlassName)
                         .OrderByDescending(g => g.Count()).Take(32))
                f.Add(g.Key, $"{g.Count()} ячеек, например 0x{g.First().Slot:X} → " +
                             $"0x{g.First().Oop:X}");
        }

        if (foreign.Count == 0 && orphan.Count == 0)
            ctx.Report.Report("JAVA",
                    $"В блоках дескрипторов JNI найдено {stale.Count} отпущенных ссылок; " +
                    "все классы этих объектов есть в архивах игры",
                    Severity.Info,
                    "Хвосты блоков дескрипторов прочитаны целиком, включая ячейки за " +
                    "отметкой занятости. Отпущенные ссылки есть — их оставляет любой " +
                    "нативный код, работающий с объектами, — но все классы этих объектов " +
                    "находятся в архивах, доступных игре, и все блоки принадлежат живым " +
                    "потокам. Отрицательный результат зафиксирован явно.")
                .Add("отпущенных ячеек", stale.Count.ToString())
                .Add("классов", stale.Select(h => h.KlassName).Distinct().Count().ToString());
    }
}
