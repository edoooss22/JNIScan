using System.Text;
using JniScan.Core;
using JniScan.Report;

namespace JniScan.Analysis;

internal static class MethodHandleResidueAnalyzer
{
    private const string Resolved = "java/lang/invoke/ResolvedMethodName";

    private sealed class Row
    {
        public ulong Obj;
        public bool Dead;
        public ulong VmTarget;
        public string Method = "";
        public string Holder = "";
        public string Verdict = "";
    }

    public static void Run(ScanContext ctx)
    {
        var sb = new StringBuilder();
        sb.AppendLine("ДЕСКРИПТОРЫ МЕТОДОВ: ЧТО РАЗРЕШАЛИ ЧЕРЕЗ java.lang.invoke");
        sb.AppendLine();

        var m = ctx.Java;
        var idx = ctx.HeapIndex;
        if (m is null || !m.FieldsAvailable || idx is null || !idx.Valid)
        {
            sb.AppendLine("  карта полей классов или указатель по куче недоступны — " +
                          "проверка пропущена.");
            ctx.Report.Section("ДЕСКРИПТОРЫ МЕТОДОВ", sb.ToString());
            return;
        }

        ulong klass = m.KlassByName(Resolved);
        if (klass == 0)
        {
            sb.AppendLine($"  класс {Resolved} не загружен — дескрипторы не использовались.");
            ctx.Report.Section("ДЕСКРИПТОРЫ МЕТОДОВ", sb.ToString());
            return;
        }

        sb.AppendLine($"  Klass {Resolved} = 0x{klass:X}");
        foreach (var f in m.DeclaredFields(klass))
            sb.AppendLine($"      {(f.Injected ? "внедрено " : "объявлено")} " +
                          $"{(f.Signature.Length > 0 ? f.Signature : "?"),-10} " +
                          $"{(f.Name.Length > 0 ? f.Name : "<имя из таблицы ВМ>")} @ +{f.Offset}");
        sb.AppendLine();

        var stat = idx.Stats.TryGetValue(klass, out var st) ? st : null;
        var live = idx.FullLive.TryGetValue(klass, out var full)
            ? full
            : stat?.LiveSamples ?? new List<ulong>();
        var dead = stat?.DeadSamples ?? new List<ulong>();

        int offTarget = Calibrate(m, klass, live, sb);
        if (offTarget < 0)
        {
            sb.AppendLine("  поле с адресом разрешённого метода не опознано — " +
                          "проверка пропущена.");
            ctx.Report.Section("ДЕСКРИПТОРЫ МЕТОДОВ", sb.ToString());
            return;
        }

        var rows = new List<Row>();

        int moved = 0;
        foreach (var (obj, isDead) in live.Select(o => (o, false))
                     .Concat(dead.Select(o => (o, true))))
        {
            if (!m.ReadLive(obj, klass, offTarget, out ulong target)) { moved++; continue; }
            if (target == 0) continue;

            var row = new Row { Obj = obj, Dead = isDead, VmTarget = target };
            if (m.IsMethodObject(target))
            {
                row.Method = m.DescribeMethod(target);
                ulong holder = m.MethodHolder(target);
                row.Holder = m.KlassName(holder) ?? $"0x{holder:X}";

                bool vmGenerated = row.Holder.StartsWith("java/lang/invoke/",
                    StringComparison.Ordinal);
                row.Verdict = ctx.LiveMethods.Contains(target) || vmGenerated
                    ? (NoOriginOnDisk(ctx, row.Holder)
                        ? "метод класса без происхождения на диске"
                        : "")
                    : "метод не числится среди живых";
            }
            else
            {
                row.Method = $"<по 0x{target:X} объекта Method нет>";
                row.Verdict = "указывает в метапространство, где объекта нет";
            }
            rows.Add(row);
        }

        sb.AppendLine($"  объектов ResolvedMethodName: живых {live.Count}, " +
                      $"в мёртвой зоне {dead.Count}, с адресом метода {rows.Count}");
        sb.AppendLine($"  перемещены или заняты другими объектами после обхода кучи: {moved} " +
                      "(сборщик мусора работал во время проверки — такие объекты не судятся)");
        sb.AppendLine();

        foreach (var g in rows.Where(r => r.Verdict.Length > 0).GroupBy(r => r.Verdict))
        {
            sb.AppendLine($"  {g.Key.ToUpperInvariant()}: {g.Count()}");
            foreach (var r in g.Take(120))
                sb.AppendLine($"      0x{r.Obj:X}{(r.Dead ? " [мёртвая зона]" : "")} → " +
                              $"0x{r.VmTarget:X}  {r.Method}");
        }
        sb.AppendLine();

        sb.AppendLine("  РАЗРЕШЁННЫЕ МЕТОДЫ ПО КЛАССАМ-ВЛАДЕЛЬЦАМ");
        foreach (var g in rows.Where(r => r.Holder.Length > 0)
                     .GroupBy(r => r.Holder).OrderByDescending(g => g.Count()).Take(80))
            sb.AppendLine($"  {g.Count(),6}  {g.Key}");
        sb.AppendLine();

        ReportForeign(ctx, rows);
        ReportDangling(ctx, rows);

        ctx.Fact("mh.resolved", rows.Count.ToString());
        ctx.Report.Section("ДЕСКРИПТОРЫ МЕТОДОВ", sb.ToString());
    }

    private static int Calibrate(JavaMeta m, ulong klass, List<ulong> sample, StringBuilder sb)
    {
        var candidates = m.DeclaredFields(klass)
            .Where(f => !f.IsStatic)
            .Select(f => f.Offset)
            .Distinct()
            .OrderBy(x => x)
            .ToList();
        if (candidates.Count == 0 || sample.Count == 0) return -1;

        sb.AppendLine("  ОПЫТНОЕ ОПОЗНАНИЕ ПОЛЯ С АДРЕСОМ МЕТОДА");
        int best = -1, bestHits = 0;
        int probe = Math.Min(sample.Count, 400);
        foreach (int off in candidates)
        {
            int hits = 0, seen = 0;
            for (int i = 0; i < probe; i++)
            {
                ulong v = m.Cache.U64(sample[i] + (ulong)off);
                if (v == 0) continue;
                seen++;
                if (m.IsMethodObject(v)) hits++;
            }
            sb.AppendLine($"      +{off,-4}: непустых {seen} из {probe}, " +
                          $"настоящих Method {hits}");
            if (hits > bestHits) { bestHits = hits; best = off; }
        }

        bool ok = best >= 0 && bestHits * 2 >= probe;
        sb.AppendLine(ok
            ? $"  опознано: смещение {best} ({bestHits} из {probe} образцов дали " +
              "настоящий объект Method)"
            : "  ни одно поле не дало объектов Method у большинства образцов.");
        sb.AppendLine();
        return ok ? best : -1;
    }

    private static void ReportForeign(ScanContext ctx, List<Row> rows)
    {
        var hits = rows.Where(r => r.Verdict == "метод класса без происхождения на диске")
            .ToList();
        if (hits.Count == 0) return;

        var f = ctx.Report.Report("JAVA",
            $"{hits.Count} дескрипторов ведут на методы классов, у которых нет " +
            "происхождения на диске",
            Severity.Critical,
            "Дескриптор метода хранит ПРЯМОЙ адрес объекта метода в метапространстве — " +
            "виртуальная машина кладёт его во внедрённое поле, которого в исходном " +
            "тексте класса нет. Такой дескриптор создаётся только явным разрешением " +
            "через java.lang.invoke: findVirtual, findStatic, unreflect, " +
            "LambdaMetafactory. Ведущий на метод класса без файла на диске, он означает, " +
            "что для постороннего кода строили быстрый путь вызова — и объект " +
            "дескриптора живёт в куче до тех пор, пока его держит хоть один кеш.");
        foreach (var g in hits.GroupBy(r => r.Holder).Take(40))
        {
            f.Add(g.Key, $"дескрипторов {g.Count()}");
            foreach (var r in g.Take(6)) f.Add("    метод", r.Method);
        }
    }

    private static void ReportDangling(ScanContext ctx, List<Row> rows)
    {
        var hits = rows.Where(r => r.Verdict.StartsWith("указывает", StringComparison.Ordinal) ||
                                   r.Verdict.StartsWith("метод не числится", StringComparison.Ordinal))
            .ToList();
        if (hits.Count == 0) return;

        var liveOnes = hits.Where(r => !r.Dead).ToList();
        if (liveOnes.Count == 0) return;

        var f = ctx.Report.Report("JAVA",
            $"{liveOnes.Count} живых дескрипторов ведут на методы, которых больше нет",
            Severity.High,
            "Во внедрённом поле дескриптора лежит адрес объекта метода. Сборщик мусора " +
            "не знает, что это указатель: для него это обычное длинное число, и он его " +
            "не поправляет. Поэтому когда класс, чей метод был разрешён, выгружают, " +
            "поле остаётся указывать туда, где метода уже нет. Живой объект дескриптора " +
            "с таким полем означает, что через java.lang.invoke вызывали метод класса, " +
            "которого в процессе больше не существует, и что-то до сих пор держит этот " +
            "дескриптор.");
        foreach (var r in liveOnes.Take(60))
            f.Add($"0x{r.Obj:X}", $"→ 0x{r.VmTarget:X}  {r.Method} ({r.Verdict})");
    }

    private static bool NoOriginOnDisk(ScanContext ctx, string name)
    {
        if (name.Length == 0) return false;
        var jars = ctx.Jars;
        if (jars is null) return false;
        if (JarIndex.IsRuntimeClass(name)) return false;
        if (JarIndex.GeneratedKind(name) is not null) return false;
        if (name.StartsWith("[", StringComparison.Ordinal)) return false;
        if (ctx.GameIsRemapped && HotSpot.IsVanillaObf(name)) return true;
        return !jars.Contains(name) && jars.OwningPackage(name) is null;
    }
}
