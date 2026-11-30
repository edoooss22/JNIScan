using System.Diagnostics;
using System.Text;
using JniScan.Core;
using JniScan.Report;

namespace JniScan.Analysis;

internal static class Scanner
{
    public static ScanReport Run(int pid, Options opt)
    {
        var rep = new ScanReport();
        using var target = ProcessTarget.Open(pid);
        var ctx = new ScanContext { Target = target, Report = rep };
        ctx.Names = MappingIndex.Load(opt.MappingsPath);
        if (ctx.Names.Valid)
            rep.AddMeta("Сопоставление имён",
                $"{ctx.Names.Source} (классов {ctx.Names.Classes}, методов {ctx.Names.Methods}, " +
                $"полей {ctx.Names.Fields})");

        Step("Сведения о процессе", () => ProcessInfo(ctx), rep);
        Step("Карта памяти", () => ctx.Regions = MemoryMap.Enumerate(target), rep);
        Step("Список загрузчика", () =>
        {
            ctx.Loader = LoaderModules.Enumerate(target);
            foreach (var e in ctx.Loader.Errors) rep.Errors.Add("Загрузчик: " + e);
        }, rep);
        Step("Модули", () => Images.Build(ctx), rep);
        Step("Потоки", () => Threads.Run(ctx), rep);
        Step("Кучи процесса: разметка блоков", () => HeapBlocks.Run(ctx), rep);
        Step("Архивы игры", () => BuildJars(ctx), rep);
        Step("Раскладка структур HotSpot", () => HotSpot.Layout(ctx), rep);
        Step("Граф классов ВМ", () => HotSpot.ClassGraph(ctx), rep);
        Step("Кодовый кеш ВМ", () => HotSpot.CodeCache(ctx), rep);
        Step("Объекты метапространства и ссылки на таблицу JNI", () => HotSpot.MetaspacePass(ctx), rep);
        Step("Раскладка полей классов Java", () => HotSpot.JavaObjectsLayout(ctx), rep);
        Step("Список потоков ВМ", () => HotSpot.JavaThreadList(ctx), rep);
        Step("Указатель по куче Java", () => JavaHeapIndex.Get(ctx), rep);

        Step("Таблицы JNI в jvm.dll", () => JniTablesAnalyzer.Run(ctx), rep);
        Step("Таблица функций JNIEnv у потоков Java", () => JniEnvTableAnalyzer.Run(ctx), rep);
        Step("Точки подключения к виртуальной машине", () => JvmAttachPointAnalyzer.Run(ctx), rep);
        Step("Граф нативных связей (RegisterNatives)", () => NativeBindingGraphAnalyzer.Run(ctx), rep);
        Step("Освобождённые дескрипторы JNI", () => JniHandleResidueAnalyzer.Run(ctx), rep);
        Step("Ссылки на объекты Java вне кучи (JNI)", () => JavaRefScanAnalyzer.Run(ctx), rep);
        Step("Остовы JavaThread: потоки, подключавшиеся к ВМ", () => JavaThreadResidueAnalyzer.Run(ctx), rep);
        Step("Дескрипторы методов (java.lang.invoke)", () => MethodHandleResidueAnalyzer.Run(ctx), rep);
        Step("Следы отражения: доступ в обход правил", () => ReflectionAccessAnalyzer.Run(ctx), rep);
        Step("Идентификаторы JNI, выданные нативному коду", () => JniIdRegistryAnalyzer.Run(ctx), rep);

        if (ctx.Facts.Count > 0)
            rep.Section("СВОДНЫЕ ЧИСЛА", string.Join("\n",
                ctx.Facts.Select(kv => $"  {kv.Key,-36} {kv.Value}")));
        return rep;
    }

    private static void ProcessInfo(ScanContext ctx)
    {
        var t = ctx.Target;
        var rep = ctx.Report;
        rep.AddMeta("PID", t.Pid.ToString());
        rep.AddMeta("Образ", t.ImagePath.Length > 0 ? t.ImagePath : "-");
        rep.AddMeta("Запущен", t.StartTimeUtc == default
            ? "-" : t.StartTimeUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss"));
        if (t.StartTimeUtc != default)
            rep.AddMeta("Работает на момент проверки", $"{(DateTime.UtcNow - t.StartTimeUtc).TotalMinutes:F1} мин");
        rep.AddMeta("Рабочий каталог", t.GetCurrentDirectory() ?? "-");
        rep.AddMeta("Командная строка", t.GetCommandLine() ?? "-");
        rep.AddMeta("Хендл открыт с правами", t.OpenedWith);
        rep.AddMeta("Права отладки у сканера", Program.DebugPrivilege ? "есть" : "НЕТ — запустите от администратора");
    }

    private static void BuildJars(ScanContext ctx)
    {
        var idx = new JarIndex();
        foreach (var r in ctx.Regions)
        {
            string? p = r.MappedFileDos ?? r.MappedFile;
            if (p is not null && p.EndsWith(".jar", StringComparison.OrdinalIgnoreCase)) idx.AddJar(p);
        }

        string cmd = ctx.Target.GetCommandLine() ?? "";
        foreach (var token in Tokenize(cmd))
        {
            if (token.StartsWith("@", StringComparison.Ordinal))
            {
                try
                {
                    string argFile = token[1..].Trim('"');
                    if (File.Exists(argFile))
                        foreach (var t2 in Tokenize(File.ReadAllText(argFile)))
                            AddClassPath(idx, t2);
                }
                catch { }
            }
            AddClassPath(idx, token);
        }

        string cwd = ctx.Target.GetCurrentDirectory() ?? "";
        if (cwd.Length > 3)
        {
            idx.AddDirectory(Path.Combine(cwd, "mods"), recursive: true);
            idx.AddDirectory(Path.Combine(cwd, "versions"), recursive: true);
            idx.AddDirectory(Path.Combine(cwd, "libraries"), recursive: true);
            idx.AddDirectory(Path.Combine(cwd, "shaderpacks"));
            idx.AddDirectory(Path.Combine(cwd, ".fabric"), recursive: true);
            idx.AddDirectory(Path.Combine(cwd, ".quilt"), recursive: true);
            idx.AddDirectory(cwd);
        }
        ctx.Jars = idx;

        var sb = new StringBuilder();
        sb.AppendLine($"Архивов проиндексировано: {idx.Jars.Count}");
        sb.AppendLine($"Классов в архивах: {idx.ClassCount}");
        sb.AppendLine();
        foreach (var j in idx.Jars) sb.AppendLine("  " + j);
        if (idx.Errors.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine("Ошибки чтения архивов:");
            foreach (var e in idx.Errors.Take(100)) sb.AppendLine("  " + e);
        }
        ctx.Report.Section("АРХИВЫ ИГРЫ", sb.ToString());
    }

    private static void AddClassPath(JarIndex idx, string token)
    {
        string t = token.Trim().Trim('"');
        if (t.Length == 0) return;
        if (t.EndsWith(".jar", StringComparison.OrdinalIgnoreCase)) { idx.AddJar(t); return; }
        if (t.Contains(';') && t.Contains(".jar", StringComparison.OrdinalIgnoreCase))
            foreach (var part in t.Split(';', StringSplitOptions.RemoveEmptyEntries))
                if (part.EndsWith(".jar", StringComparison.OrdinalIgnoreCase)) idx.AddJar(part);
    }

    private static IEnumerable<string> Tokenize(string s)
    {
        bool q = false;
        var cur = new StringBuilder();
        foreach (char ch in s)
        {
            if (ch == '"') { q = !q; continue; }
            if (!q && (ch == ' ' || ch == '\r' || ch == '\n' || ch == '\t'))
            {
                if (cur.Length > 0) { yield return cur.ToString(); cur.Clear(); }
                continue;
            }
            cur.Append(ch);
        }
        if (cur.Length > 0) yield return cur.ToString();
    }

    private static void Step(string name, Action a, ScanReport rep)
    {
        var sw = Stopwatch.StartNew();
        Console.Error.Write($"  [..] {name}");
        try
        {
            a();
            Console.Error.WriteLine($"\r  [ok] {name} ({sw.ElapsedMilliseconds} мс)".PadRight(70));
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"\r  [!!] {name}: {ex.GetType().Name}: {ex.Message}".PadRight(70));
            rep.Errors.Add($"{name}: {ex}");
        }
    }
}
