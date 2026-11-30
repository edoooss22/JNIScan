using System.Text;
using JniScan.Core;
using JniScan.Report;

namespace JniScan.Analysis;

internal static class NativeBindingGraphAnalyzer
{
    private const uint ACC_NATIVE = 0x0100;

    private sealed class Binding
    {
        public string Klass = "";
        public string Method = "";
        public string Signature = "";
        public ulong MethodObj;
        public ulong Function;
        public string Module = "";
        public bool InModule;
        public bool LoaderVisible;
        public string? ExpectedExport;
        public bool MatchesExport;
        public ulong ExportAddress;
        public string ResolvedSymbol = "";
    }

    private sealed class EntryAnomaly
    {
        public string Klass = "";
        public string Method = "";
        public ulong MethodObj;
        public string Field = "";
        public ulong Value;
        public string Where = "";
    }

    public static void Run(ScanContext ctx)
    {
        var vm = ctx.Vm;
        var sb = new StringBuilder();

        if (vm is null || !vm.Valid || ctx.LiveKlasses.Count == 0)
        {
            sb.AppendLine("Раскладка структур HotSpot недоступна или граф загрузчиков не " +
                          "построен — граф нативных связей не строится.");
            ctx.Report.Section("ГРАФ НАТИВНЫХ СВЯЗЕЙ (Java ↔ нативный код)", sb.ToString());
            return;
        }

        var (bindings, entries, stats) = Collect(ctx, vm);
        Render(ctx, bindings, entries, stats, sb);
        ReportRegisterNatives(ctx, bindings);
        ReportAlienModules(ctx, bindings);
        ReportEntryHijack(ctx, entries);

        ctx.Fact("native.bindings", bindings.Count.ToString());
        ctx.Report.Section("ГРАФ НАТИВНЫХ СВЯЗЕЙ (Java ↔ нативный код)", sb.ToString());
    }

    private sealed class Stats
    {
        public int Classes, Methods, Native, Bound, Unbound;
        public int MatchedByName, Registered;
        public int MethodsChecked;
        public int StubBound;
        public List<(ulong Addr, int Count)> Stubs = new();
        public Dictionary<string, int> ByModule = new(StringComparer.OrdinalIgnoreCase);
    }

    private static (List<Binding>, List<EntryAnomaly>, Stats) Collect(ScanContext ctx, VmStructs vm)
    {
        var c = new PageCache(ctx.Target, 131072);
        var bindings = new List<Binding>();
        var entries = new List<EntryAnomaly>();
        var st = new Stats();

        int offAcc = vm.Off("Method", "_access_flags");
        int offConstMethod = vm.Off("Method", "_constMethod");
        int offIkMethods = vm.Off("InstanceKlass", "_methods");
        int offCmConstants = vm.Off("ConstMethod", "_constants");
        int offCmName = vm.Off("ConstMethod", "_name_index");
        int offCmSig = vm.Off("ConstMethod", "_signature_index");
        int offI2i = vm.Off("Method", "_i2i_entry");
        int offFromCompiled = vm.Off("Method", "_from_compiled_entry");
        int offFromInterp = vm.Off("Method", "_from_interpreted_entry");
        int offCode = vm.Off("Method", "_code");
        ulong methodSize = vm.TypeSize("Method");
        ulong cpSize = vm.TypeSize("ConstantPool");

        if (offAcc < 0 || offIkMethods < 0 || methodSize is < 32 or > 512)
            return (bindings, entries, st);

        var codeRanges = new List<(ulong Lo, ulong Hi)>(ctx.CodeCacheBounds);

        foreach (var kv in ctx.LiveKlasses)
        {
            ulong arr = c.U64(kv.Key + (ulong)offIkMethods);
            if (arr is < 0x10000 or > 0x7FFFFFFFFFFF) continue;
            int len = (int)c.U32(arr);
            if (len is <= 0 or > 100_000) continue;
            st.Classes++;

            for (int i = 0; i < len; i++)
            {
                ulong m = c.U64(arr + 8 + (ulong)i * 8);
                if (m is < 0x10000 or > 0x7FFFFFFFFFFF) continue;
                st.Methods++;
                uint acc = c.U32(m + (ulong)offAcc);

                string name = "", sig = "";
                if (offConstMethod >= 0 && offCmConstants >= 0 && offCmName >= 0 &&
                    cpSize is >= 0x20 and <= 0x200)
                {
                    ulong cm = c.U64(m + (ulong)offConstMethod);
                    if (cm is >= 0x10000 and <= 0x7FFFFFFFFFFF)
                    {
                        ulong cp = c.U64(cm + (ulong)offCmConstants);
                        if (cp is >= 0x10000 and <= 0x7FFFFFFFFFFF)
                        {
                            int ni = (int)(c.U32(cm + (ulong)offCmName) & 0xFFFF);
                            int si = offCmSig >= 0 ? (int)(c.U32(cm + (ulong)offCmSig) & 0xFFFF) : 0;
                            if (ni > 0) name = ReadSymbol(c, vm, c.U64(cp + cpSize + (ulong)ni * 8)) ?? "";
                            if (si > 0) sig = ReadSymbol(c, vm, c.U64(cp + cpSize + (ulong)si * 8)) ?? "";
                        }
                    }
                }

                st.MethodsChecked++;
                CheckEntry(ctx, c, codeRanges, entries, kv.Value, name, m, "_i2i_entry",
                    offI2i >= 0 ? c.U64(m + (ulong)offI2i) : 0);
                CheckEntry(ctx, c, codeRanges, entries, kv.Value, name, m, "_from_interpreted_entry",
                    offFromInterp >= 0 ? c.U64(m + (ulong)offFromInterp) : 0);
                CheckEntry(ctx, c, codeRanges, entries, kv.Value, name, m, "_from_compiled_entry",
                    offFromCompiled >= 0 ? c.U64(m + (ulong)offFromCompiled) : 0);
                _ = offCode;

                if ((acc & ACC_NATIVE) == 0) continue;
                st.Native++;

                ulong fn = c.U64(m + methodSize);
                if (fn is < 0x10000 or > 0x7FFFFFFFFFFF) { st.Unbound++; continue; }
                st.Bound++;

                var b = new Binding
                {
                    Klass = kv.Value, Method = name, Signature = sig,
                    MethodObj = m, Function = fn,
                };

                var im = ctx.ImageAt(fn);
                b.InModule = im is not null;
                b.LoaderVisible = im?.Ldr is not null;
                b.Module = im?.Name ?? "<вне модулей>";
                st.ByModule[b.Module] = st.ByModule.GetValueOrDefault(b.Module) + 1;

                if (im is not null)
                {
                    string sym = im.Exports.ResolveNearest(fn - im.Base, out ulong d);
                    b.ResolvedSymbol = sym.Length > 0
                        ? (d == 0 ? sym : $"{sym}+0x{d:X}") : $"+0x{fn - im.Base:X}";
                }

                if (name.Length > 0)
                {
                    string shortName = JniMangle(kv.Value, name);

                    string? longName = null;
                    int close = sig.IndexOf(')');
                    if (sig.StartsWith('(') && close > 0)
                        longName = shortName + "__" + MangleChars(sig[1..close]);
                    b.ExpectedExport = longName is not null
                        ? $"{shortName} либо {longName}" : shortName;

                    foreach (var img in ctx.Images)
                    {
                        if (!img.Pe.Valid) continue;
                        foreach (var e in img.Exports.Entries)
                        {
                            if (e.Forwarder is not null) continue;
                            bool nameOk = e.Name.Equals(shortName, StringComparison.Ordinal) ||
                                          (longName is not null &&
                                           e.Name.Equals(longName, StringComparison.Ordinal)) ||
                                          e.Name.StartsWith(shortName + "__", StringComparison.Ordinal);
                            if (!nameOk) continue;
                            ulong addr = img.Base + e.Rva;
                            if (addr != fn) continue;
                            b.MatchesExport = true;
                            b.ExportAddress = addr;
                            break;
                        }
                        if (b.MatchesExport) break;
                    }
                }

                bindings.Add(b);
            }
        }

        var histogram = bindings.GroupBy(b => b.Function)
            .Where(g => g.Count() >= 32 &&
                        g.Select(x => x.Klass).Distinct().Count() >= 8 &&
                        ctx.ImageAt(g.Key) is { } im &&
                        im.Name.Equals("jvm.dll", StringComparison.OrdinalIgnoreCase))
            .ToDictionary(g => g.Key, g => g.Count());

        if (histogram.Count > 0)
        {
            st.Stubs = histogram.Select(kv => (kv.Key, kv.Value))
                                .OrderByDescending(x => x.Value).ToList();
            st.StubBound = histogram.Values.Sum();
            bindings.RemoveAll(b => histogram.ContainsKey(b.Function));
            st.Bound -= st.StubBound;
            st.Unbound += st.StubBound;
            foreach (var (addr, n) in st.Stubs)
            {
                var im = ctx.ImageAt(addr);
                if (im is null) continue;
                st.ByModule[im.Name] -= n;
                if (st.ByModule[im.Name] <= 0) st.ByModule.Remove(im.Name);
            }
        }

        foreach (var b in bindings)
            if (b.MatchesExport) st.MatchedByName++; else st.Registered++;

        return (bindings, entries, st);
    }

    private static void CheckEntry(ScanContext ctx, PageCache c,
        List<(ulong Lo, ulong Hi)> codeRanges, List<EntryAnomaly> sink,
        string klass, string method, ulong m, string field, ulong value)
    {
        if (value is < 0x10000 or > 0x7FFFFFFFFFFF) return;
        if (sink.Count > 512) return;

        foreach (var (lo, hi) in codeRanges)
            if (value >= lo && value < hi) return;
        if (ctx.InCodeCache(value)) return;
        if (ctx.IsKnownExecAt(value)) return;

        var reg = ctx.RegionAt(value);
        if (reg is null || !reg.IsCommitted || !reg.IsExecutable) return;

        var im = ctx.ImageAt(value);
        if (im is not null && im.Name.Equals("jvm.dll", StringComparison.OrdinalIgnoreCase)) return;

        sink.Add(new EntryAnomaly
        {
            Klass = klass, Method = method, MethodObj = m, Field = field, Value = value,
            Where = im is not null ? $"{im.Name}+0x{value - im.Base:X}"
                                   : reg.ToString(),
        });
        _ = c;
    }

    private static readonly HashSet<string> JdkModules = new(StringComparer.OrdinalIgnoreCase)
    {
        "jvm.dll", "java.dll", "net.dll", "nio.dll", "zip.dll", "jimage.dll", "verify.dll",
        "management.dll", "management_ext.dll", "management_agent.dll", "instrument.dll",
        "extnet.dll", "sunmscapi.dll", "jaas.dll", "jsound.dll", "awt.dll", "jawt.dll",
        "lcms.dll", "mlib_image.dll", "fontmanager.dll", "freetype.dll", "splashscreen.dll",
        "sunec.dll", "j2pkcs11.dll", "j2pcsc.dll", "prefs.dll", "rmi.dll", "jsvml.dll",
        "syslookup.dll", "jsig.dll", "dt_socket.dll", "dt_shmem.dll", "attach.dll",
        "javaaccessbridge.dll", "w2k_lsa_auth.dll",
    };

    private static bool IsJdkModule(string name) => JdkModules.Contains(name);

    private static bool IsJdkClass(string name) =>
        name.StartsWith("java/", StringComparison.Ordinal) ||
        name.StartsWith("javax/", StringComparison.Ordinal) ||
        name.StartsWith("jdk/", StringComparison.Ordinal) ||
        name.StartsWith("sun/", StringComparison.Ordinal) ||
        name.StartsWith("com/sun/", StringComparison.Ordinal);

    private static string JniMangle(string klass, string method) =>
        "Java_" + MangleChars(klass) + "_" + MangleChars(method);

    private static string MangleChars(string s)
    {
        var sb = new StringBuilder(s.Length + 8);
        foreach (char ch in s)
        {
            if (ch == '/' || ch == '.') sb.Append('_');
            else if (ch == '_') sb.Append("_1");
            else if (ch == ';') sb.Append("_2");
            else if (ch == '[') sb.Append("_3");
            else if (ch is >= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9')
                sb.Append(ch);
            else sb.Append("_0").Append(((int)ch).ToString("x4"));
        }
        return sb.ToString();
    }

    private static string? ReadSymbol(PageCache c, VmStructs vm, ulong sym)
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

    private static void Render(ScanContext ctx, List<Binding> bindings,
        List<EntryAnomaly> entries, Stats st, StringBuilder sb)
    {
        sb.AppendLine("Связка «класс Java → нативный метод → адрес реализации → модуль».");
        sb.AppendLine("Ключевая проверка: у метода, привязанного ШТАТНО, адрес реализации");
        sb.AppendLine("совпадает с экспортом, имя которого однозначно выводится из имени");
        sb.AppendLine("самого метода по правилам кодирования JNI. Несовпадение означает");
        sb.AppendLine("привязку вызовом RegisterNatives.");
        sb.AppendLine();
        sb.AppendLine($"Классов обойдено              : {st.Classes}");
        sb.AppendLine($"Методов всего                 : {st.Methods}");
        sb.AppendLine($"Из них нативных               : {st.Native}");
        sb.AppendLine($"  привязаны                   : {st.Bound}");
        sb.AppendLine($"  ещё не привязаны            : {st.Unbound}" +
                      (st.StubBound > 0
                          ? $" (из них {st.StubBound} указывают на общую заглушку ВМ, " +
                            "бросающую UnsatisfiedLinkError)"
                          : ""));
        foreach (var (addr, n) in st.Stubs)
            sb.AppendLine($"      заглушка 0x{addr:X} ({ctx.Describe(addr)}) — {n} методов");
        sb.AppendLine($"  адрес совпал с экспортом по имени : {st.MatchedByName}");
        sb.AppendLine($"  привязаны через RegisterNatives   : {st.Registered}");
        sb.AppendLine();

        sb.AppendLine("РАСПРЕДЕЛЕНИЕ ПО МОДУЛЯМ:");
        foreach (var kv in st.ByModule.OrderByDescending(x => x.Value))
        {
            var img = ctx.Images.FirstOrDefault(
                x => x.Name.Equals(kv.Key, StringComparison.OrdinalIgnoreCase));
            sb.AppendLine($"  {kv.Value,7}  {kv.Key,-40} " +
                          (img is null ? "МОДУЛЯ НЕТ"
                              : (img.Ldr is null ? "скрыт от загрузчика" : "в списках загрузчика") +
                                $", подпись: {img.SignatureShort}"));
        }
        sb.AppendLine();

        sb.AppendLine("ГРАФ «МОДУЛЬ → КЛАССЫ JAVA»:");
        foreach (var g in bindings.GroupBy(b => b.Module).OrderByDescending(g => g.Count()))
        {
            var classes = g.Select(b => b.Klass).Distinct().ToList();
            sb.AppendLine($"  {g.Key}  ({g.Count()} методов, {classes.Count} классов, " +
                          $"по имени совпало {g.Count(x => x.MatchesExport)})");
            foreach (var cl in classes.Take(12))
                sb.AppendLine($"        {cl}  " +
                              $"({g.Count(x => x.Klass == cl)} методов)");
            if (classes.Count > 12) sb.AppendLine($"        ... и ещё {classes.Count - 12} классов");
        }
        sb.AppendLine();

        var suspicious = bindings.Where(b => !b.MatchesExport).ToList();
        sb.AppendLine($"МЕТОДЫ, ПРИВЯЗАННЫЕ НЕ ПО ИМЕНИ (RegisterNatives): {suspicious.Count}");
        sb.AppendLine($"{"КЛАСС",-58} {"МЕТОД",-26} {"АДРЕС",-16} МОДУЛЬ / ОЖИДАЛОСЬ");
        sb.AppendLine(new string('-', 150));
        foreach (var b in suspicious.Take(300))
        {
            sb.AppendLine($"{Trim(b.Klass, 57),-58} {Trim(b.Method, 25),-26} " +
                          $"0x{b.Function:X12}  {b.Module}" +
                          (b.ResolvedSymbol.Length > 0 ? $"!{b.ResolvedSymbol}" : ""));
            if (b.ExpectedExport is not null)
                sb.AppendLine($"{"",-58} ожидался экспорт {b.ExpectedExport}");
        }
        sb.AppendLine();

        if (entries.Count > 0)
        {
            sb.AppendLine($"ТОЧКИ ВХОДА МЕТОДОВ ВНЕ КОДОВОГО КЕША: {entries.Count}");
            foreach (var e in entries.Take(120))
                sb.AppendLine($"    {e.Klass}.{e.Method}  {e.Field} = 0x{e.Value:X}  → {e.Where}");
            sb.AppendLine();
        }
    }

    private static string Trim(string s, int n) => s.Length <= n ? s : "…" + s[^(n - 1)..];

    private static void ReportRegisterNatives(ScanContext ctx, List<Binding> bindings)
    {
        var registered = bindings.Where(b => !b.MatchesExport).ToList();
        if (registered.Count == 0) return;

        var byModule = registered.GroupBy(b => b.Module).ToList();

        foreach (var g in byModule)
        {
            var img = ctx.Images.FirstOrDefault(
                x => x.Name.Equals(g.Key, StringComparison.OrdinalIgnoreCase));
            bool outsideModules = img is null;
            bool hidden = img is not null && img.Ldr is null;
            bool unsigned = img is not null && !img.SignatureValid;

            int jniExports = img?.Pe.Valid == true
                ? img.Pe.Exports.Entries.Count(x =>
                    x.Name.StartsWith("Java_", StringComparison.Ordinal) ||
                    x.Name.StartsWith("JNI_On", StringComparison.Ordinal))
                : 0;
            bool bulkSelfRegistration = !outsideModules && !hidden && g.Count() >= 8 &&
                                        jniExports > 0;

            bool vmInternal = !outsideModules && !hidden &&
                              IsJdkModule(g.Key) &&
                              g.All(x => IsJdkClass(x.Klass));

            Severity sev = outsideModules ? Severity.Critical
                : hidden ? Severity.Critical
                : vmInternal || bulkSelfRegistration ? Severity.Info
                : unsigned ? Severity.High
                : Severity.Medium;

            string title = outsideModules
                ? $"{g.Count()} нативных методов Java привязаны к памяти, которой не владеет " +
                  "ни один модуль"
                : hidden
                    ? $"{g.Count()} нативных методов Java привязаны к модулю {g.Key}, " +
                      "скрытому от списков загрузчика"
                    : $"{g.Count()} нативных методов Java привязаны к {g.Key} вызовом " +
                      "RegisterNatives, а не по имени";

            var f = ctx.Report.Report("JVM", title, sev,
                "Штатная привязка нативного метода идёт ПО ИМЕНИ: загрузчик кодирует имя " +
                "метода по правилам JNI и ищет экспорт с этим именем. Здесь адрес " +
                "реализации не совпал с экспортом ожидаемого имени, значит метод " +
                "зарегистрирован явным вызовом RegisterNatives из нативного кода. " +
                (vmInternal
                    ? "ВАЖНО О ТРАКТОВКЕ: здесь это штатный механизм самой виртуальной " +
                      "машины. Нативные методы стандартной библиотеки Java реализованы " +
                      "внутри jvm.dll и библиотек JDK и регистрируются при старте вызовом " +
                      "registerNatives, поэтому экспортов вида «Java_…» у них нет и быть " +
                      "не должно. Все классы в этом списке принадлежат стандартной " +
                      "библиотеке — проверено на чистом клиенте. Приводится как справка, " +
                      "чтобы картина связей была полной."
                    : bulkSelfRegistration
                    ? "ВАЖНО О ТРАКТОВКЕ: сам по себе этот способ штатен — так делают JNA, " +
                      "LWJGL и часть библиотек JDK, регистрируя свои методы оптом при " +
                      "загрузке. Здесь именно такой случай: методов много и все они ведут " +
                      "в одну нормальную библиотеку из списков загрузчика. Приводится как " +
                      "справка, чтобы картина связей была полной."
                    : outsideModules
                        ? "Адрес реализации ведёт в память, которой не владеет ни один " +
                          "загруженный модуль. Это прямая связка Java-части чита с его " +
                          "нативной частью: обычный с виду вызов метода Java уходит в " +
                          "код, отображённый в обход загрузчика."
                        : hidden
                            ? "Модуль присутствует в памяти, но отсутствует в списках " +
                              "загрузчика — то есть отвязан от них намеренно. Привязка " +
                              "методов игры к такому модулю объяснения не имеет."
                            : "Регистрация единичных методов в чужую библиотеку — приём, " +
                              "которым нативная часть чита подключается к коду на Java."));

            f.Add("модуль", g.Key);
            f.Add("методов", g.Count().ToString());
            f.Add("классов", g.Select(x => x.Klass).Distinct().Count().ToString());
            if (img is not null)
            {
                f.Add("подпись модуля", img.SignatureStatusString);
                f.Add("путь модуля", img.Path);
                f.Add("в списках загрузчика", img.Ldr is not null ? "да" : "НЕТ");
                f.Add("экспортов вида Java_* / JNI_On*", jniExports.ToString() +
                    (jniExports == 0
                        ? " — модуль НЕ является библиотекой JNI, но методы Java привязаны к нему"
                        : ""));
            }

            var body = new StringBuilder();
            foreach (var b in g.Take(120))
            {
                body.AppendLine($"  {b.Klass}.{b.Method}{b.Signature}");
                body.AppendLine($"        Method 0x{b.MethodObj:X} → 0x{b.Function:X} " +
                                $"({b.Module}" +
                                (b.ResolvedSymbol.Length > 0 ? $"!{b.ResolvedSymbol}" : "") + ")");
                if (b.ExpectedExport is not null)
                    body.AppendLine($"        ожидался экспорт: {b.ExpectedExport}");
            }
            f.Block("Методы", body.ToString().TrimEnd());

            if (outsideModules)
                foreach (var b in g.Take(3))
                {
                    var code = ctx.Target.ReadBytes(b.Function, 96);
                    if (code is not null)
                        f.Block($"Код реализации 0x{b.Function:X}",
                            HexDump.Format(code, b.Function));
                }
        }
    }

    private static void ReportAlienModules(ScanContext ctx, List<Binding> bindings)
    {
        var hits = new List<Binding>();
        foreach (var b in bindings)
        {
            if (!b.InModule) continue;
            bool gameClass = b.Klass.StartsWith("net/minecraft/", StringComparison.Ordinal) ||
                             b.Klass.StartsWith("com/mojang/", StringComparison.Ordinal);
            if (!gameClass) continue;
            hits.Add(b);
        }
        if (hits.Count == 0) return;

        var f = ctx.Report.Report("JVM",
            $"У классов самой игры есть нативные методы ({hits.Count} шт.) — их " +
            "обслуживают модули: " +
            string.Join(", ", hits.Select(x => x.Module).Distinct()),
            Severity.High,
            "У классов Minecraft нативных методов нет: игра целиком написана на Java, а " +
            "работа с системой идёт через LWJGL и стандартную библиотеку, у которых " +
            "СВОИ классы. Нативный метод, объявленный в классе игры, означает, что класс " +
            "игры был изменён — в него добавили объявление native-метода и привязали его " +
            "к своей нативной функции. Это самый прямой способ связать Java-часть чита " +
            "с его нативной частью.");
        foreach (var b in hits.Take(60))
            f.Add($"{b.Klass}.{b.Method}",
                $"{b.Signature} → 0x{b.Function:X} ({b.Module}!{b.ResolvedSymbol}), " +
                (b.MatchesExport ? "привязан по имени" : "привязан через RegisterNatives"));
    }

    private static void ReportEntryHijack(ScanContext ctx, List<EntryAnomaly> entries)
    {
        if (entries.Count == 0) return;

        var f = ctx.Report.Report("JVM",
            $"У {entries.Count} методов Java точка входа ведёт вне кодового кеша " +
            "виртуальной машины",
            Severity.Critical,
            "У каждого объекта Method есть адреса точек входа: _i2i_entry (вход из " +
            "интерпретатора), _from_interpreted_entry и _from_compiled_entry (вход из " +
            "скомпилированного кода). Их выставляет сама виртуальная машина, и все они " +
            "обязаны вести в её собственную исполняемую память: в кодовый кеш, где лежат " +
            "заготовки интерпретатора, адаптеры и скомпилированные методы, либо в код " +
            "самой jvm.dll. Адрес, ведущий куда-то ещё, означает, что вызов метода Java " +
            "перенаправлен на посторонний код на уровне структур ВМ. Это перехват, " +
            "которого не видно ни в байт-коде класса, ни в списке классов: сам класс " +
            "остаётся нетронутым.");
        foreach (var e in entries.Take(60))
            f.Add($"{e.Klass}.{e.Method}",
                $"{e.Field} = 0x{e.Value:X} → {e.Where} (Method 0x{e.MethodObj:X})");

        foreach (var e in entries.Take(3))
        {
            var code = ctx.Target.ReadBytes(e.Value, 96);
            if (code is not null)
                f.Block($"Код по 0x{e.Value:X}", HexDump.Format(code, e.Value));
        }
    }
}
