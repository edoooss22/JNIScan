using System.Text;
using JniScan.Core;
using JniScan.Report;

namespace JniScan.Analysis;

internal static class JniIdRegistryAnalyzer
{
    private sealed class Row
    {
        public ulong Klass;
        public string Name = "";
        public bool InJars;
        public bool RuntimeClass;
        public bool GameClass;
        public string? OwningPackage;

        public ulong JmidArray;
        public long JmidCapacity;
        public readonly List<(int Slot, ulong Id, ulong Method, string Desc, bool Live)>
            Methods = new();

        public readonly Dictionary<ulong, bool> Invoked = new();

        public readonly List<(ulong Id, int Offset, string Field, bool HolderOk)> Fields = new();
    }

    public static void Run(ScanContext ctx)
    {
        var sb = new StringBuilder();
        sb.AppendLine("РЕЕСТР ИДЕНТИФИКАТОРОВ JNI");
        sb.AppendLine();

        var vm = ctx.Vm;
        var m = ctx.Java;
        if (vm is null || !vm.Valid || m is null)
        {
            sb.AppendLine("  раскладка структур HotSpot или карта классов недоступны — " +
                          "проверка пропущена.");
            ctx.Report.Section("ИДЕНТИФИКАТОРЫ JNI", sb.ToString());
            return;
        }

        int offJmid = vm.Off("InstanceKlass", "_methods_jmethod_ids");
        int offJni = vm.Off("InstanceKlass", "_jni_ids");
        int oHolder = vm.Off("JNIid", "_holder");
        int oNext = vm.Off("JNIid", "_next");
        int oOffset = vm.Off("JNIid", "_offset");

        sb.AppendLine($"  InstanceKlass::_methods_jmethod_ids = {Off(offJmid)}");
        sb.AppendLine($"  InstanceKlass::_jni_ids             = {Off(offJni)}");
        sb.AppendLine($"  JNIid::_holder/_next/_offset        = " +
                      $"{Off(oHolder)}/{Off(oNext)}/{Off(oOffset)}");
        sb.AppendLine();

        if (offJmid < 0 && offJni < 0)
        {
            sb.AppendLine("  ни один из реестров в этой сборке не описан — проверка пропущена.");
            ctx.Report.Section("ИДЕНТИФИКАТОРЫ JNI", sb.ToString());
            return;
        }

        var c = m.Cache;
        var rows = new List<Row>();
        int scanned = 0;

        foreach (var kv in ctx.LiveKlasses)
        {
            scanned++;
            ulong k = kv.Key;
            var row = new Row { Klass = k, Name = kv.Value };

            if (offJmid >= 0) ReadJmethodIds(ctx, m, c, k, offJmid, row);
            if (offJni >= 0 && oHolder >= 0 && oNext >= 0 && oOffset >= 0)
                ReadJniIds(m, c, k, offJni, oHolder, oNext, oOffset, row);

            if (row.Methods.Count == 0 && row.Fields.Count == 0 && row.JmidArray == 0) continue;

            Classify(ctx, row);
            rows.Add(row);
        }

        sb.AppendLine($"  просмотрено живых классов                : {scanned}");
        sb.AppendLine($"  классов с записями в реестрах            : {rows.Count}");
        sb.AppendLine($"  выдано идентификаторов методов           : {rows.Sum(r => r.Methods.Count)}");
        if (rows.Any(r => r.Invoked.Count > 0))
            sb.AppendLine($"    из них методов, вызывавшихся хотя бы раз : " +
                          $"{rows.Sum(r => r.Invoked.Count(kv => kv.Value))} " +
                          "(по счётчикам вызовов ВМ; у классов игры см. пометки ниже)");
        sb.AppendLine($"  выдано идентификаторов статических полей : {rows.Sum(r => r.Fields.Count)}");
        if (ctx.Jars is null)
            sb.AppendLine("  индекс архивов не построен — вывод «класса нет на диске» " +
                          "не делается, приведён только список.");
        sb.AppendLine();
        sb.AppendLine("  ИЗМЕРЕННЫЙ УРОВЕНЬ ЧИСТОГО КЛИЕНТА (Minecraft 1.21 на Fabric, пять");
        sb.AppendLine("  независимых процессов, включая контрольный):");
        sb.AppendLine("      классов с записями в реестрах            : 45…52");
        sb.AppendLine("      идентификаторов методов                  : 70…80");
        sb.AppendLine("      идентификаторов статических полей        : 33…35");
        sb.AppendLine("      классов ИГРЫ с записями                  : 0");
        sb.AppendLine("  Числа приведены не для красоты: разброс между запусками — единицы,");
        sb.AppendLine("  и это делает сотни и тысячи в этой строке самостоятельным признаком,");
        sb.AppendLine("  а не поводом смотреть внимательнее.");
        sb.AppendLine();
        if (!ctx.Names.Valid)
            sb.AppendLine("  Файл сопоставления имён не подключён: имена методов игры выводятся " +
                          "в промежуточном виде (class_310.method_1551). Чтобы видеть читаемые " +
                          "имена, положите mappings.tiny рядом со сканером или укажите " +
                          "--mappings <файл>.");
        else
            sb.AppendLine($"  Сопоставление имён подключено: {ctx.Names.Source}");
        sb.AppendLine();

        RenderTable(rows, sb);

        ReportReflectionApi(ctx, rows);
        ReportForeign(ctx, rows);
        ReportGameMethods(ctx, rows);
        ReportGameClasses(ctx, rows);
        ReportMassEnumeration(ctx, rows);
        ReportStaleIds(ctx, rows);
        ReportEmptyArrays(ctx, rows);
        ReportKnown(ctx, rows);

        ctx.Fact("jniids.classes", rows.Count.ToString());
        ctx.Fact("jniids.methods", rows.Sum(r => r.Methods.Count).ToString());
        ctx.Fact("jniids.fields", rows.Sum(r => r.Fields.Count).ToString());
        ctx.Fact("jniids.gameclasses", rows.Count(r => r.GameClass).ToString());
        ctx.Fact("jniids.gamemethods",
            rows.Where(r => r.GameClass).Sum(r => r.Methods.Count).ToString());

        ctx.Report.Section("ИДЕНТИФИКАТОРЫ JNI", sb.ToString());
    }

    private static string Off(int v) => v >= 0 ? v.ToString() : "нет в этой сборке";

    private static readonly Dictionary<string, string[]> ReflectionApi = new(StringComparer.Ordinal)
    {
        ["java/lang/Class"] = new[]
        {
            "forName", "getDeclaredField", "getDeclaredFields", "getDeclaredMethod",
            "getDeclaredMethods", "getDeclaredConstructor", "getDeclaredConstructors",
            "getField", "getFields", "getMethod", "getMethods", "getConstructor",
            "getConstructors", "getClassLoader", "getName", "descriptorString",
            "newInstance", "getSuperclass", "getDeclaredClasses",
        },
        ["java/lang/reflect/Method"] = new[] { "invoke", "getName", "setAccessible", "getModifiers" },
        ["java/lang/reflect/Field"] = new[]
        {
            "get", "set", "getInt", "setInt", "getLong", "setLong", "getBoolean", "setBoolean",
            "getFloat", "setFloat", "getDouble", "setDouble", "getName", "setAccessible",
            "getType", "getModifiers",
        },
        ["java/lang/reflect/Constructor"] = new[] { "newInstance", "getParameterCount", "setAccessible" },
        ["java/lang/reflect/AccessibleObject"] = new[] { "setAccessible", "trySetAccessible" },
        ["java/lang/reflect/Executable"] = new[] { "getParameterTypes", "getParameterCount" },
        ["java/lang/Thread"] = new[] { "currentThread", "getContextClassLoader", "setContextClassLoader" },
        ["java/lang/ClassLoader"] = new[]
        {
            "loadClass", "findClass", "defineClass", "getSystemClassLoader",
            "getPlatformClassLoader", "findLoadedClass",
        },
        ["java/lang/invoke/MethodHandles"] = new[] { "lookup", "privateLookupIn" },
        ["java/lang/invoke/MethodHandles$Lookup"] = new[]
        {
            "findVirtual", "findStatic", "findSpecial", "findGetter", "findSetter",
            "findStaticGetter", "findStaticSetter", "findVarHandle", "unreflect",
            "unreflectGetter", "unreflectSetter", "findClass", "defineClass",
        },
        ["java/lang/invoke/MethodHandle"] = new[] { "invoke", "invokeExact", "invokeWithArguments" },
        ["sun/misc/Unsafe"] = new[] { "*" },
        ["jdk/internal/misc/Unsafe"] = new[] { "*" },
        ["java/lang/Runtime"] = new[] { "exec", "load", "loadLibrary" },
        ["java/lang/System"] = new[] { "load", "loadLibrary", "setProperty" },
        ["java/lang/ProcessBuilder"] = new[] { "start" },
        ["java/lang/instrument/Instrumentation"] = new[] { "*" },
    };

    private static void ReportReflectionApi(ScanContext ctx, List<Row> rows)
    {
        var hits = new List<(string Class, string Method)>();
        foreach (var r in rows)
        {
            if (!ReflectionApi.TryGetValue(r.Name, out var names)) continue;
            bool any = names.Length == 1 && names[0] == "*";
            foreach (var (_, _, _, desc, _) in r.Methods)
            {
                int dot = desc.IndexOf('.');
                int par = desc.IndexOf('(');
                if (dot < 0 || par < 0 || par <= dot) continue;
                string mname = desc.Substring(dot + 1, par - dot - 1);
                if (any || Array.IndexOf(names, mname) >= 0)
                    hits.Add((r.Name, desc));
            }
            if (any)
                foreach (var (_, _, field, _) in r.Fields)
                    hits.Add((r.Name, "поле " + field));
        }
        if (hits.Count == 0) return;

        var classes = hits.Select(h => h.Class).Distinct().ToList();
        bool bootstrap = hits.Any(h => h.Method.Contains("getContextClassLoader")) &&
                         hits.Any(h => h.Method.Contains("Class.forName"));

        var f = ctx.Report.Report("JVM",
            $"Нативный код пользуется рефлексией через JNI: идентификаторы {hits.Count} " +
            $"методов платформы у {classes.Count} классов",
            Severity.Critical,
            "Идентификатор метода нативный код берёт затем, чтобы этот метод вызвать. " +
            "Здесь взяты идентификаторы у методов, которыми ПЛАТФОРМУ заставляют " +
            "работать вместо себя: найти загрузчик классов, найти класс по имени, снять " +
            "проверку доступа, прочитать поле, позвать метод, создать объект. Так " +
            "устроен нативный код, у которого нет ни одного собственного класса Java и " +
            "который поэтому не виден ни одной проверке классов: он не грузит байт-код, " +
            "не подменяет методы и не оставляет объектов своих типов. Игра, виртуальная " +
            "машина, JNA, LWJGL и драйверы этими методами через JNI не пользуются — на " +
            "пяти чистых процессах в реестре не было ни одного из них. Освободить " +
            "выданный идентификатор в JNI нечем: запись живёт столько же, сколько класс " +
            "платформы, то есть до конца процесса, и переживает выгрузку того, кто её " +
            "запросил.");
        f.Add("классов платформы", string.Join(", ", classes));
        if (bootstrap)
            f.Add("почерк", "currentThread → getContextClassLoader → Class.forName: вход в " +
                            "Java с нуля через загрузчик текущего потока — так делают, когда " +
                            "нужен загрузчик модов, чтобы найти классы игры по имени");
        foreach (var (cls, desc) in hits.OrderBy(h => h.Class, StringComparer.Ordinal).Take(60))
            f.Add(cls, desc);

        bool setAcc = hits.Any(h => h.Method.Contains("setAccessible"));
        var opened = ctx.OpenedReflection
            .Where(o => o.Owner.StartsWith("net/minecraft/", StringComparison.Ordinal) ||
                        o.Owner.StartsWith("com/mojang/", StringComparison.Ordinal))
            .GroupBy(o => o.Owner)
            .ToList();
        if (setAcc && opened.Count > 0)
        {
            var sb = new StringBuilder();
            sb.AppendLine("Идентификатор setAccessible взят нативным кодом, и в куче лежат объекты");
            sb.AppendLine("отражения классов ИГРЫ со снятой проверкой доступа. Объект отражения");
            sb.AppendLine("называет класс и член поимённо и переживает уход того, кто его создал:");
            foreach (var g in opened.OrderByDescending(g => g.Count()).Take(30))
                sb.AppendLine($"  {ctx.Names.Annotate(g.Key)}  ({g.Count()}): " +
                              string.Join(", ", g.Select(x => $"{x.Kind} {x.Name}").Distinct().Take(12)));
            f.Block("Открытые члены классов игры (вторая сторона того же действия)", sb.ToString().TrimEnd());
        }

        ctx.Fact("jniids.reflection", hits.Count.ToString());
    }

    private static string InvokedMark(Row r, ulong method) =>
        r.Invoked.TryGetValue(method, out bool inv)
            ? (inv ? "   [вызывался]" : "   [идентификатор взят, вызовов не было]")
            : "";

    private static void ReadJmethodIds(ScanContext ctx, JavaMeta m, PageCache c, ulong klass,
        int off, Row row)
    {
        int offCounters = ctx.Vm?.Off("Method", "_method_counters") ?? -1;
        ulong arr = c.U64(klass + (ulong)off);
        if (arr is < 0x10000 or > 0x7FFFFFFFFFFFFF) return;

        ulong cap = c.U64(arr);
        if (cap is 0 or > 65536) return;
        row.JmidArray = arr;
        row.JmidCapacity = (long)cap;

        for (ulong i = 1; i <= cap; i++)
        {
            ulong id = c.U64(arr + i * 8);
            if (id is < 0x10000 or > 0x7FFFFFFFFFFFFF) continue;
            ulong meth = c.U64(id);
            bool ok = m.IsMethodObject(meth);
            if (ok && offCounters >= 0)
                row.Invoked[meth] = c.U64(meth + (ulong)offCounters) != 0;
            row.Methods.Add(((int)i, id, meth,
                ok ? m.DescribeMethod(meth) : $"<по 0x{meth:X} не объект Method>",
                ok && ctx.LiveMethods.Contains(meth)));
        }
    }

    private static void ReadJniIds(JavaMeta m, PageCache c, ulong klass, int off,
        int oHolder, int oNext, int oOffset, Row row)
    {
        ulong p = c.U64(klass + (ulong)off);
        int guard = 0;
        while (p is >= 0x10000 and <= 0x7FFFFFFFFFFFFF && guard++ < 4096)
        {
            ulong holder = c.U64(p + (ulong)oHolder);
            int fo = (int)c.U32(p + (ulong)oOffset);
            row.Fields.Add((p, fo, FieldNameAt(m, klass, fo), holder == klass));
            p = c.U64(p + (ulong)oNext);
        }
    }

    private static string FieldNameAt(JavaMeta m, ulong klass, int offset)
    {
        foreach (var f in m.DeclaredFields(klass))
            if (f.IsStatic && f.Offset == offset) return $"{f.Signature} {f.Name}";
        return $"<смещение {offset}, поле не опознано>";
    }

    private static void Classify(ScanContext ctx, Row row)
    {
        string n = row.Name;
        row.RuntimeClass = JarIndex.IsRuntimeClass(n);
        var jars = ctx.Jars;
        if (jars is not null)
        {
            row.InJars = jars.Contains(n);
            if (!row.InJars) row.OwningPackage = jars.OwningPackage(n)?.Package;
        }

        row.GameClass = n.StartsWith("net/minecraft/", StringComparison.Ordinal) ||
                        n.StartsWith("com/mojang/", StringComparison.Ordinal);
    }

    private static void RenderTable(List<Row> rows, StringBuilder sb)
    {
        sb.AppendLine("КЛАССЫ, У КОТОРЫХ ЗАПРАШИВАЛИ ИДЕНТИФИКАТОРЫ");
        sb.AppendLine();
        foreach (var r in rows.OrderByDescending(x => x.Methods.Count + x.Fields.Count * 4)
                     .ThenBy(x => x.Name, StringComparer.Ordinal))
        {
            string origin = r.InJars ? "есть в архивах"
                : r.RuntimeClass ? "класс среды исполнения"
                : r.OwningPackage is not null ? $"нет в архивах, пакет-предок «{r.OwningPackage}» есть"
                : "НЕТ В АРХИВАХ И ПАКЕТА-ПРЕДКА НЕТ";
            sb.AppendLine($"  {r.Name}   [{origin}]");
            if (r.JmidArray != 0)
                sb.AppendLine($"      массив идентификаторов методов 0x{r.JmidArray:X}, " +
                              $"ёмкость {r.JmidCapacity}, заполнено {r.Methods.Count}");
            foreach (var (slot, id, meth, desc, live) in r.Methods.Take(64))
                sb.AppendLine($"          [{slot}] 0x{id:X}  {desc}" +
                              (live ? "" : "   ← метод НЕ в списке живых") +
                              InvokedMark(r, meth));
            if (r.Methods.Count > 64)
                sb.AppendLine($"          … ещё {r.Methods.Count - 64}");
            foreach (var (id, off, field, holderOk) in r.Fields.Take(64))
                sb.AppendLine($"          статическое поле: {field}   (JNIid 0x{id:X}, " +
                              $"смещение {off}{(holderOk ? "" : ", ВЛАДЕЛЕЦ НЕ СОВПАДАЕТ")})");
            if (r.Fields.Count > 64)
                sb.AppendLine($"          … ещё {r.Fields.Count - 64} полей");
        }
        sb.AppendLine();
    }

    private static bool NoOriginOnDisk(ScanContext ctx, string name)
    {
        if (name.Length == 0) return false;
        var jars = ctx.Jars;
        if (jars is null) return false;
        if (JarIndex.IsRuntimeClass(name)) return false;
        if (JarIndex.GeneratedKind(name) is not null) return false;
        if (ctx.GameIsRemapped && HotSpot.IsVanillaObf(name)) return true;
        return !jars.Contains(name) && jars.OwningPackage(name) is null;
    }

    private static void ReportForeign(ScanContext ctx, List<Row> rows)
    {
        if (ctx.Jars is null) return;

        var hits = rows.Where(r => NoOriginOnDisk(ctx, r.Name) && !OnlyLauncherEntryPoint(r))
            .OrderByDescending(r => r.Methods.Count)
            .ThenByDescending(r => r.Fields.Count)
            .ThenBy(r => r.Name, StringComparer.Ordinal)
            .ToList();
        if (hits.Count == 0) return;

        var f = ctx.Report.Report("JVM",
            $"Нативный код запрашивал идентификаторы у {hits.Count} классов, которых нет " +
            "ни в одном архиве, доступном игре",
            Severity.Critical,
            "Идентификатор метода или статического поля виртуальная машина выдаёт только по " +
            "запросу нативного кода: GetMethodID, GetStaticFieldID и их разновидности. Из " +
            "Java этих функций не существует. Выдача записывается в сам класс и не " +
            "освобождается никогда — интерфейса, отменяющего идентификатор, в JNI нет. " +
            "Класс, у которого их спрашивали, но которого нет на диске ни в одном архиве " +
            "игры и у которого нет даже пакета-предка в архивах, принёс в процесс кто-то " +
            "посторонний, и у него была нативная часть.");
        foreach (var r in hits.Take(40))
        {
            f.Add(ctx.Names.Annotate(r.Name),
                $"методов {r.Methods.Count}, статических полей {r.Fields.Count}");
            foreach (var mth in r.Methods.Take(6))
                f.Add("    метод", ctx.Names.Annotate(mth.Desc));
            foreach (var fl in r.Fields.Take(6)) f.Add("    поле", fl.Field);
        }
    }

    private static bool OnlyLauncherEntryPoint(Row r) =>
        r.Fields.Count == 0 && r.Methods.Count == 1 &&
        r.Methods[0].Desc.EndsWith(".main([Ljava/lang/String;)V", StringComparison.Ordinal);

    private static void ReportGameMethods(ScanContext ctx, List<Row> rows)
    {
        var hits = rows.Where(r => r.GameClass && r.Methods.Count > 0)
            .OrderByDescending(r => r.Methods.Count)
            .ThenBy(r => r.Name, StringComparer.Ordinal)
            .ToList();
        if (hits.Count == 0) return;

        int total = hits.Sum(r => r.Methods.Count);
        var f = ctx.Report.Report("JVM",
            $"Нативному коду выданы идентификаторы {total} методов игры " +
            $"(классов затронуто: {hits.Count})",
            Severity.Critical,
            "Идентификатор метода (jmethodID) виртуальная машина выдаёт только по запросу " +
            "нативного кода — GetMethodID либо GetStaticMethodID. Из Java этих функций не " +
            "существует, и берут идентификатор не для того, чтобы посмотреть, а для того, " +
            "чтобы метод ВЫЗВАТЬ: другого применения у него нет. Список методов поэтому " +
            "прямо описывает, что именно посторонний код собирался делать с игрой. " +
            "Отменить выдачу нечем: интерфейса, освобождающего jmethodID, в JNI нет, и " +
            "массив идентификаторов живёт столько же, сколько сам класс, — то есть до " +
            "конца работы игры. На чистом клиенте идентификаторов у классов игры не " +
            "бывает вовсе: её методы вызываются из Java." +
            (ctx.Names.Valid
                ? ""
                : " Имена приведены в промежуточном виде Fabric — подключите файл " +
                  "сопоставления (--mappings), чтобы видеть их читаемыми."));

        f.Add("методов всего", total.ToString());
        f.Add("классов игры", hits.Count.ToString());
        f.Add("сопоставление имён", ctx.Names.Valid ? ctx.Names.Source : "не подключено");

        const int MaxLines = 4000;
        var body = new StringBuilder();
        int lines = 0, shownMethods = 0, shownClasses = 0;
        foreach (var r in hits)
        {
            if (lines >= MaxLines) break;
            body.AppendLine(ctx.Names.Annotate(r.Name));
            lines++; shownClasses++;
            foreach (var (slot, id, method, desc, live) in r.Methods.OrderBy(x => x.Slot))
            {
                if (lines >= MaxLines) break;
                body.AppendLine($"    [{slot}] jmethodID 0x{id:X} → Method 0x{method:X}");
                body.AppendLine($"          {ctx.Names.Annotate(desc)}" +
                                (live ? "" : "   ← метод НЕ в списке живых") +
                                InvokedMark(r, method));
                lines += 2; shownMethods++;
            }
        }
        if (shownMethods < total)
            body.AppendLine($"… показано {shownMethods} методов у {shownClasses} классов из " +
                            $"{total} у {hits.Count}; полный перечень по классам — " +
                            "в разделе «ИДЕНТИФИКАТОРЫ JNI»");
        f.Block("Методы, на которые выданы идентификаторы", body.ToString().TrimEnd());

        foreach (var r in hits)
            foreach (var mth in r.Methods)
            {
                if (f.Data.Count > 40) return;
                f.Add("метод", ctx.Names.Annotate(mth.Desc));
            }
    }

    private static void ReportMassEnumeration(ScanContext ctx, List<Row> rows)
    {
        int fields = rows.Sum(r => r.Fields.Count);
        int classes = rows.Count(r => r.Fields.Count > 0);
        var game = rows.Where(r => r.GameClass && r.Fields.Count > 0).ToList();

        if (fields < 500 || classes < 100) return;

        var f = ctx.Report.Report("JVM",
            $"Сплошное перечисление классов нативным кодом: {fields} идентификаторов " +
            $"статических полей у {classes} классов",
            Severity.Critical,
            "Идентификатор статического поля виртуальная машина выдаёт по запросу " +
            "GetStaticFieldID и записывает в сам класс списком JNIid. Освободить запись " +
            "нечем — она живёт столько же, сколько класс. Измеренная норма чистого " +
            "клиента Minecraft на Fabric: 33…35 идентификаторов у 45…52 классов, и разброс " +
            "между запусками — единицы, потому что берут их несколько служебных " +
            "классов среды исполнения и связывающие библиотеки — всегда у СВОИХ классов. " +
            "Десятки тысяч записей у тысяч классов такой природы не имеют: так выглядит " +
            "проход по всем загруженным классам подряд с запросом каждого статического " +
            "поля. Делают это ровно с одной целью — построить собственную таблицу " +
            "соответствий для обфусцированной сборки, чтобы дальше не зависеть от имён.");
        f.Add("идентификаторов статических полей", fields.ToString())
         .Add("классов с записями", classes.ToString())
         .Add("норма чистого клиента", "33…35 идентификаторов у 45…52 классов")
         .Add("из них классов самой игры", game.Count.ToString())
         .Add("полей у классов игры", game.Sum(r => r.Fields.Count).ToString());
        f.Block("Классы игры с наибольшим числом запрошенных полей", string.Join("\n",
            game.OrderByDescending(r => r.Fields.Count).Take(40)
                .Select(r => $"{ctx.Names.Annotate(r.Name)} — полей {r.Fields.Count}")));
    }

    private static void ReportGameClasses(ScanContext ctx, List<Row> rows)
    {
        var hits = rows.Where(r => r.GameClass)
            .OrderByDescending(r => r.Methods.Count)
            .ThenByDescending(r => r.Fields.Count)
            .ThenBy(r => r.Name, StringComparer.Ordinal)
            .ToList();
        if (hits.Count == 0) return;

        var f = ctx.Report.Report("JVM",
            $"Нативный код запрашивал идентификаторы у {hits.Count} классов самой игры",
            Severity.Critical,
            "Классы игры вызываются только из Java. Ни один штатный участник процесса не " +
            "обращается к ним из нативного кода: связывающие библиотеки (JNA, LWJGL) берут " +
            "идентификаторы исключительно у собственных классов, среда исполнения — у " +
            "нескольких своих служебных. Запрос идентификатора у класса игры означает, что " +
            "звать её методы или читать её поля собирался код, работающий вне виртуальной " +
            "машины: библиотека чита либо агент JVMTI. Запись об этом остаётся в классе " +
            "игры навсегда, потому что классы игры не выгружаются.");
        foreach (var r in hits.Take(40))
        {
            f.Add(ctx.Names.Annotate(r.Name),
                $"методов {r.Methods.Count}, статических полей {r.Fields.Count}");
            foreach (var mth in r.Methods.Take(8))
                f.Add("    метод", ctx.Names.Annotate(mth.Desc));
            foreach (var fl in r.Fields.Take(8)) f.Add("    поле", fl.Field);
        }
    }

    private static void ReportStaleIds(ScanContext ctx, List<Row> rows)
    {
        var hits = rows.SelectMany(r => r.Methods.Select(mm => (r, mm)))
            .Where(x => !x.mm.Live).ToList();
        if (hits.Count == 0) return;

        var f = ctx.Report.Report("JVM",
            $"{hits.Count} выданных идентификаторов ведут на объекты Method, которых нет " +
            "среди методов живых классов",
            Severity.High,
            "Идентификатор метода — указатель на ячейку, где лежит адрес объекта Method. " +
            "При обычной работе он ведёт на метод живого класса. Ведёт мимо он в двух " +
            "случаях: класс подменяли на ходу (тогда старый объект метода остаётся " +
            "устаревшим, а ячейку переставляют на новый) либо класс, у которого брали " +
            "идентификатор, уже выгружен. И то, и другое — след работы агента, умеющего " +
            "подменять код.");
        foreach (var (r, mm) in hits.Take(40))
            f.Add(r.Name, $"[{mm.Slot}] 0x{mm.Id:X} → 0x{mm.Method:X}  {mm.Desc}");
    }

    private static void ReportEmptyArrays(ScanContext ctx, List<Row> rows)
    {
        var hits = rows.Where(r => r.JmidArray != 0 && r.Methods.Count == 0).ToList();
        if (hits.Count == 0) return;

        var f = ctx.Report.Report("JVM",
            $"У {hits.Count} классов массив идентификаторов методов создан, но пуст",
            Severity.Medium,
            "Виртуальная машина создаёт массив идентификаторов методов лениво: только когда " +
            "нативный код впервые спросил идентификатор у этого класса, и тут же " +
            "заполняет ячейку. Существующий, но целиком пустой массив означает, что " +
            "идентификаторы у класса брали, а потом ячейки обнулили — сама ВМ этого не " +
            "делает.");
        foreach (var r in hits.Take(40))
            f.Add(r.Name, $"массив 0x{r.JmidArray:X}, ёмкость {r.JmidCapacity}, заполнено 0");
    }

    private static void ReportKnown(ScanContext ctx, List<Row> rows)
    {
        var rest = rows.Where(r => !r.GameClass && !NoOriginOnDisk(ctx, r.Name)).ToList();
        if (rest.Count == 0) return;

        var f = ctx.Report.Report("JVM",
            $"Идентификаторы JNI выданы у {rest.Count} классов связывающих библиотек и " +
            "среды исполнения",
            Severity.Info,
            "Штатная картина: идентификаторы берут JNA, LWJGL и несколько служебных классов " +
            "среды исполнения — всегда у СВОИХ классов. Список приведён целиком, чтобы " +
            "чужую библиотеку в нём было видно глазами.");
        foreach (var r in rest.OrderByDescending(x => x.Methods.Count + x.Fields.Count).Take(80))
            f.Add(r.Name, $"методов {r.Methods.Count}, полей {r.Fields.Count}");
    }
}
