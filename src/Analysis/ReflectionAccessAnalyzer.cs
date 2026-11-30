using System.Text;
using JniScan.Core;
using JniScan.Report;

namespace JniScan.Analysis;

internal static class ReflectionAccessAnalyzer
{
    private sealed class Member
    {
        public ulong Obj;
        public string Kind = "";
        public string Owner = "";
        public string Name = "";
        public bool Override;
        public bool Dead;

        public bool Used;

        public bool HasRoot;
    }

    private sealed class Lookup
    {
        public ulong Obj;
        public string LookupClass = "";
        public int Modes;

        public bool Trusted => Modes == -1;
        public bool HasPrivate => Modes >= 0 && (Modes & 0x2) != 0;
    }

    public static void Run(ScanContext ctx)
    {
        var sb = new StringBuilder();
        Preamble(sb);

        var java = ctx.Java;
        if (java is null || !java.FieldsAvailable)
        {
            sb.AppendLine("  Раскладка полей классов не получена — проверка не применима.");
            ctx.Report.Section("СЛЕДЫ ОТРАЖЕНИЯ: ДОСТУП В ОБХОД ПРАВИЛ", sb.ToString());
            return;
        }
        var idx = JavaHeapIndex.Get(ctx);
        if (idx is null || !idx.Valid)
        {
            sb.AppendLine("  Указатель по куче Java не построен — проверка не применима.");
            ctx.Report.Section("СЛЕДЫ ОТРАЖЕНИЯ: ДОСТУП В ОБХОД ПРАВИЛ", sb.ToString());
            return;
        }

        var mirror = new MirrorNames(ctx, java, sb);
        var members = CollectMembers(ctx, java, idx, mirror, sb);
        var lookups = CollectLookups(ctx, java, idx, mirror, sb);
        var marks = CollectMirrorMarks(ctx, java, sb);

        Render(ctx, members, lookups, sb);
        Verdicts(ctx, members, lookups);
        MirrorVerdicts(ctx, members, marks);

        foreach (var mb in members.Where(x => x.Override))
            ctx.OpenedReflection.Add((mb.Owner, mb.Kind, mb.Name, mb.Obj));

        ctx.Fact("reflect.members", members.Count.ToString());
        ctx.Fact("reflect.opened", members.Count(x => x.Override).ToString());
        ctx.Fact("reflect.trustedLookups", lookups.Count(x => x.Trusted).ToString());
        ctx.Report.Section("СЛЕДЫ ОТРАЖЕНИЯ: ДОСТУП В ОБХОД ПРАВИЛ", sb.ToString());
    }

    private static void Preamble(StringBuilder sb)
    {
        sb.AppendLine("СЛЕДЫ ОТРАЖЕНИЯ И ДЕСКРИПТОРОВ МЕТОДОВ");
        sb.AppendLine();
        sb.AppendLine("Дотянуться до приватного состояния игры код на Java может только двумя");
        sb.AppendLine("способами: снять проверку доступа у объекта отражения либо получить");
        sb.AppendLine("расширенный дескриптор доступа. Оба оставляют в куче объекты, которые");
        sb.AppendLine("НАЗЫВАЮТ СЕБЯ: класс-владелец и имя члена лежат прямо в объекте.");
        sb.AppendLine();
        sb.AppendLine("Отражением пользуются все, поэтому уликой считается не сам факт, а то,");
        sb.AppendLine("к ЧЕМУ обращались и открывали ли доступ принудительно.");
        sb.AppendLine();
    }

    private sealed class MirrorNames
    {
        private readonly JavaMeta _java;
        private readonly ScanContext _ctx;
        private readonly int _offKlass;

        public MirrorNames(ScanContext ctx, JavaMeta java, StringBuilder sb)
        {
            _ctx = ctx;
            _java = java;
            _offKlass = -1;
            ulong cls = java.KlassByName("java/lang/Class");
            if (cls != 0)
                foreach (var f in java.DeclaredFields(cls))
                    if (f.Injected && f.Name == "klass") { _offKlass = f.Offset; break; }

            sb.AppendLine("ОПОРА ДЛЯ ИМЁН КЛАССОВ-ВЛАДЕЛЬЦЕВ");
            sb.AppendLine(_offKlass >= 0
                ? $"  внедрённое поле java/lang/Class.klass = +{_offKlass} " +
                  "(имя берётся из метаданных)"
                : "  внедрённого поля нет — имя берётся из поля name объекта Class");
            sb.AppendLine();
        }

        public string Name(ulong mirrorObj)
        {
            if (mirrorObj == 0) return "";
            if (_offKlass >= 0)
            {
                ulong k = _java.Cache.U64(mirrorObj + (ulong)_offKlass);
                if (k is >= 0x10000 and <= 0x7FFFFFFFFFFF)
                {
                    string? n = _java.KlassName(k);
                    if (!string.IsNullOrEmpty(n)) return n;
                }
            }
            return _java.StringField(mirrorObj, "name") ?? "";
        }
    }

    private static List<Member> CollectMembers(ScanContext ctx, JavaMeta java,
        JavaHeapIndex idx, MirrorNames mirror, StringBuilder sb)
    {
        var res = new List<Member>();
        var kinds = new (string Cls, string Kind)[]
        {
            ("java/lang/reflect/Field", "поле"),
            ("java/lang/reflect/Method", "метод"),
            ("java/lang/reflect/Constructor", "конструктор"),
        };

        sb.AppendLine("ОБЪЕКТЫ ОТРАЖЕНИЯ В КУЧЕ");
        foreach (var (cls, kind) in kinds)
        {
            ulong klass = java.KlassByName(cls);
            if (klass == 0) { sb.AppendLine($"  {cls}: класс не загружен"); continue; }

            var live = idx.FullLive.TryGetValue(klass, out var full) && full.Count > 0
                ? full
                : idx.LiveInstancesOf(cls);
            int taken = 0;
            foreach (ulong obj in live)
            {
                if (taken++ > 200_000) break;
                var m = ReadMember(java, mirror, obj, klass, kind, dead: false);
                if (m is not null) res.Add(m);
            }
            sb.AppendLine($"  {cls}: живых объектов {live.Count}");
        }

        int deadFound = 0;
        foreach (var st in idx.Stats.Values)
        {
            if (st.Dead <= 0) continue;
            string kind = st.Name switch
            {
                "java/lang/reflect/Field" => "поле",
                "java/lang/reflect/Method" => "метод",
                "java/lang/reflect/Constructor" => "конструктор",
                _ => "",
            };
            if (kind.Length == 0) continue;
            foreach (ulong obj in st.DeadSamples)
            {
                var m = ReadMember(java, mirror, obj, st.Klass, kind, dead: true);
                if (m is not null) { res.Add(m); deadFound++; }
            }
        }
        sb.AppendLine($"  из мёртвой зоны восстановлено: {deadFound}");
        sb.AppendLine($"  ВСЕГО разобрано              : {res.Count}");
        sb.AppendLine($"  из них с ОТКРЫТЫМ доступом  : {res.Count(x => x.Override)}");
        sb.AppendLine($"  из них ИСПОЛЬЗОВАНЫ (аксессор создан): {res.Count(x => x.Used)}");
        sb.AppendLine($"  открыты И использованы      : {res.Count(x => x.Override && x.Used)}");
        sb.AppendLine();
        return res;
    }

    private static Member? ReadMember(JavaMeta java, MirrorNames mirror, ulong obj, ulong klass,
        string kind, bool dead)
    {
        if (!java.ReadLive(obj, klass, 0, out _)) return null;
        ulong clazz = java.OopField(obj, "clazz");
        if (clazz == 0) return null;
        string owner = mirror.Name(clazz);
        if (owner.Length == 0) return null;

        string name = java.StringField(obj, "name") ?? "";

        bool ovr = java.IntField(obj, "override") != 0;

        bool used = kind switch
        {
            "поле" => java.OopField(obj, "fieldAccessor") != 0 ||
                      java.OopField(obj, "overrideFieldAccessor") != 0,
            "метод" => java.OopField(obj, "methodAccessor") != 0,
            _ => java.OopField(obj, "constructorAccessor") != 0,
        };
        bool hasRoot = java.OopField(obj, "root") != 0;

        return new Member
        {
            Obj = obj, Kind = kind, Owner = owner.Replace('.', '/'),
            Name = name, Override = ovr, Dead = dead, Used = used, HasRoot = hasRoot,
        };
    }

    private static List<Lookup> CollectLookups(ScanContext ctx, JavaMeta java,
        JavaHeapIndex idx, MirrorNames mirror, StringBuilder sb)
    {
        var res = new List<Lookup>();
        const string cls = "java/lang/invoke/MethodHandles$Lookup";
        sb.AppendLine("ДЕСКРИПТОРЫ ДОСТУПА (MethodHandles.Lookup)");
        ulong klass = java.KlassByName(cls);
        if (klass == 0)
        {
            sb.AppendLine("  Класс не загружен.");
            sb.AppendLine();
            return res;
        }

        var all = idx.FullLive.TryGetValue(klass, out var fullL) && fullL.Count > 0
            ? fullL
            : idx.LiveInstancesOf(cls);
        foreach (ulong obj in all)
        {
            if (!java.ReadLive(obj, klass, 0, out _)) continue;
            ulong lc = java.OopField(obj, "lookupClass");
            int modes = java.IntField(obj, "allowedModes");
            res.Add(new Lookup
            {
                Obj = obj, LookupClass = mirror.Name(lc).Replace('.', '/'), Modes = modes,
            });
            if (res.Count > 100_000) break;
        }

        sb.AppendLine($"  объектов: {res.Count}");
        sb.AppendLine($"  из них ДОВЕРЕННЫХ (полный доступ): {res.Count(x => x.Trusted)}");
        sb.AppendLine($"  с правом на приватное            : {res.Count(x => x.HasPrivate)}");
        sb.AppendLine();
        return res;
    }

    private sealed class MirrorMark
    {
        public ulong Klass;
        public string Name = "";
        public string Which = "";
        public bool InJar;
    }

    private static List<MirrorMark> CollectMirrorMarks(ScanContext ctx, JavaMeta java,
        StringBuilder sb)
    {
        var res = new List<MirrorMark>();
        int offMirror = ctx.Vm?.Off("Klass", "_java_mirror") ?? -1;
        sb.AppendLine("ОТМЕТКИ В ЗЕРКАЛАХ КЛАССОВ (Class.reflectionData)");
        if (offMirror < 0)
        {
            sb.AppendLine("  Klass::_java_mirror в таблицах ВМ нет — зеркала не читались.");
            sb.AppendLine();
            return res;
        }

        string[] lists =
        {
            "declaredFields", "declaredMethods", "declaredConstructors",
            "publicFields", "publicMethods", "publicConstructors",
            "declaredPublicFields", "declaredPublicMethods",
        };

        int scanned = 0, withData = 0;
        foreach (var kv in ctx.LiveKlasses)
        {
            string name = kv.Value;
            if (Platform(name)) continue;
            ulong handle = java.Cache.U64(kv.Key + (ulong)offMirror);
            if (handle is < 0x1000 or > 0x7FFFFFFFFFFF) continue;
            ulong mirrorObj = java.Cache.U64(handle);
            if (mirrorObj is < 0x1000 or > 0x7FFFFFFFFFFF) continue;
            scanned++;

            var mark = new MirrorMark
            {
                Klass = kv.Key, Name = name,
                InJar = ctx.Jars?.Contains(name) == true,
            };

            ulong soft = java.OopField(mirrorObj, "reflectionData");
            if (soft != 0)
            {
                ulong rd = java.OopField(soft, "referent");
                if (rd != 0)
                {
                    var which = new List<string>();
                    foreach (string l in lists)
                        if (java.OopField(rd, l) != 0) which.Add(l);
                    if (which.Count > 0) mark.Which = string.Join(",", which);
                }
            }

            if (mark.Which.Length == 0) continue;
            withData++;
            res.Add(mark);
        }

        sb.AppendLine($"  зеркал классов вне платформы прочитано : {scanned}");
        sb.AppendLine($"  с заполненным кешем списков членов     : {withData}");
        if (withData > 0)
        {
            sb.AppendLine();
            sb.AppendLine("  КЛАССЫ, У КОТОРЫХ ЗАПРАШИВАЛИ СПИСОК ЧЛЕНОВ (первые 80):");
            foreach (var m in res.Where(x => x.Which.Length > 0).Take(80))
                sb.AppendLine($"    {Cut(m.Name, 72),-74} {(m.InJar ? "в архивах" : "НЕТ В АРХИВАХ"),-14} {m.Which}");
        }
        sb.AppendLine();

        ctx.Fact("reflect.reflectionData", withData.ToString());
        return res;
    }

    private static void MirrorVerdicts(ScanContext ctx, List<Member> members, List<MirrorMark> marks)
    {
        var openedOwners = members.Where(m => m.Override).Select(m => m.Owner).ToHashSet();
        var both = marks.Where(m => m.Which.Length > 0 && openedOwners.Contains(m.Name)).ToList();
        var only = marks.Where(m => m.Which.Length > 0 && !openedOwners.Contains(m.Name)).ToList();

        var game = both.Where(m => GameClass(m.Name)).ToList();
        if (game.Count > 0)
        {
            var f = ctx.Report.Report("JAVA",
                $"У {game.Count} классов игры запрашивали полный список членов через отражение, и " +
                "доступ к их членам открыт принудительно",
                Severity.Low,
                "Кеш списков членов в зеркале класса заполняется только вопросом " +
                "getDeclaredFields / getDeclaredMethods / getDeclaredConstructors и живёт " +
                "мягкой ссылкой. Открытый доступ к членам того же класса — вторая, " +
                "независимая отметка. Вместе они описывают код, который сначала " +
                "перечислил члены класса, а потом открыл нужные, — так работает и " +
                "нативный модуль через рефлексию поверх JNI, и загрузчик чит-клиента. " +
                "Загрузчик модов и Mixin работают с байт-кодом и таких отметок на " +
                "классах игры не оставляют. Но моды, копирующие настройки игры через отражение " +
                "(Fabric API и подобные), оставляют ровно такие же отметки, поэтому сам по себе " +
                "признак слабый: сильной его делает идентификатор setAccessible, взятый нативным " +
                "кодом, — эта связка выносится в находку реестра идентификаторов JNI. Классы " +
                "событий JFR и authlib из списка исключены: их члены перебирают сама платформа и " +
                "сериализатор Gson.");
            foreach (var m in game.Take(30))
                f.Add(m.Name, $"{m.Which}{(m.InJar ? "" : "; в архивах нет")}");
        }
        if (both.Count > game.Count)
            ctx.Report.Report("JAVA",
                    $"У {both.Count - game.Count} классов модов и библиотек запрашивали список членов " +
                    "через отражение и открывали доступ к ним",
                    Severity.Info,
                    "Так работают библиотеки, которым нужны смещения полей (Netty, Guava, kotlinx " +
                    "через Unsafe), сериализаторы и сами моды. На классах вне игры это штатная " +
                    "картина; список приведён как опись.")
                .Block("Классы", string.Join("\n", both.Where(m => !GameClass(m.Name)).Take(120)
                    .Select(m => $"  {m.Name}: {m.Which}")));

        var onlyNoJar = only.Where(m => !m.InJar && JarIndex.GeneratedKind(m.Name) is null &&
                                        ctx.Jars?.OwningPackage(m.Name) is null).ToList();
        if (onlyNoJar.Count > 0)
        {
            var f = ctx.Report.Report("JAVA",
                $"У {onlyNoJar.Count} классов, которых нет в архивах, запрашивали список " +
                "членов через отражение",
                Severity.Low,
                "Кеш списков членов заполняется только вопросом getDeclared*, и у классов " +
                "вне архивов такой вопрос задаёт либо сериализация мода, либо код, " +
                "изучающий класс, чтобы к нему обратиться. Сам по себе признак слабый и " +
                "приведён как опись: кто именно интересовался, видно по именам.");
            foreach (var m in onlyNoJar.Take(40)) f.Add(m.Name, m.Which);
        }
    }

    private static bool GameClass(string cls) =>
        (cls.StartsWith("net/minecraft/", StringComparison.Ordinal) ||
         cls.StartsWith("com/mojang/", StringComparison.Ordinal)) &&
        !cls.StartsWith("net/minecraft/util/profiling/jfr/", StringComparison.Ordinal) &&
        !cls.StartsWith("com/mojang/authlib/", StringComparison.Ordinal);

    private static bool Platform(string cls) =>
        JarIndex.IsRuntimeClass(cls) || cls.Length == 0;

    private static void Render(ScanContext ctx, List<Member> members, List<Lookup> lookups,
        StringBuilder sb)
    {
        var opened = members.Where(m => m.Override && !Platform(m.Owner)).ToList();

        sb.AppendLine("К ЧЕМУ ОТКРЫВАЛИ ДОСТУП ПРИНУДИТЕЛЬНО (без классов платформы)");
        sb.AppendLine($"  объектов: {opened.Count}, различных классов-владельцев: " +
                      $"{opened.Select(x => x.Owner).Distinct().Count()}");
        sb.AppendLine();

        if (opened.Count > 0)
        {
            sb.AppendLine($"{"КЛАСС-ВЛАДЕЛЕЦ",-72} {"ЧЛЕНОВ",-8} ЧТО ИМЕННО");
            sb.AppendLine(new string('-', 140));
            foreach (var g in opened.GroupBy(x => x.Owner)
                                    .OrderByDescending(g => g.Count()).Take(120))
            {
                var names = g.Select(x => $"{x.Kind} {x.Name}{(x.Used ? " [исп.]" : "")}")
                              .Distinct().Take(8);
                sb.AppendLine($"{Cut(g.Key, 71),-72} {g.Count(),-8} " +
                              string.Join(", ", names));
            }
            sb.AppendLine();
        }

        var interestingLookups = lookups
            .Where(l => l.Trusted || (l.HasPrivate && !Platform(l.LookupClass)))
            .ToList();
        if (interestingLookups.Count > 0)
        {
            sb.AppendLine("ДЕСКРИПТОРЫ С РАСШИРЕННЫМИ ПРАВАМИ");
            foreach (var g in interestingLookups.GroupBy(l => (l.LookupClass, l.Modes))
                                                .OrderByDescending(g => g.Count()).Take(60))
                sb.AppendLine($"  {Cut(g.Key.LookupClass, 80),-82} " +
                              $"права 0x{g.Key.Modes:X}" +
                              (g.Key.Modes == -1 ? " (ДОВЕРЕННЫЙ)" : "") +
                              $"  × {g.Count()}");
            sb.AppendLine();
        }
    }

    private static void Verdicts(ScanContext ctx, List<Member> members, List<Lookup> lookups)
    {
        var trusted = lookups.Where(l => l.Trusted && !Platform(l.LookupClass)).ToList();
        if (trusted.Count > 0)
        {
            var f = ctx.Report.Report("JAVA",
                $"{trusted.Count} доверенных дескрипторов доступа принадлежат классам вне " +
                "платформы",
                Severity.Critical,
                "Доверенный дескриптор доступа (MethodHandles.Lookup с полными правами) — " +
                "это главный ключ от виртуальной машины: он даёт доступ к любому полю и " +
                "методу любого класса, минуя все проверки. Платформа не выдаёт такой " +
                "дескриптор никому: он существует в единственном экземпляре как её " +
                "внутреннее поле. Получить его можно ровно одним способом — отражением " +
                "над этим внутренним полем, то есть намеренным обходом правил доступа. " +
                "Дескриптор, принадлежащий классу вне платформы, означает, что кто-то этот " +
                "обход выполнил. Имя класса-владельца названо ниже: это и есть тот, кто " +
                "получил полный доступ к игре.");
            foreach (var g in trusted.GroupBy(l => l.LookupClass).Take(30))
                f.Add(g.Key, $"{g.Count()} дескрипторов, например 0x{g.First().Obj:X}");
        }

        var opened = members.Where(m => m.Override && !Platform(m.Owner)).ToList();
        if (opened.Count == 0) return;

        bool jarsKnown = ctx.Jars is not null && ctx.Jars.ClassCount > 0;
        var noJar = jarsKnown
            ? opened.Where(m => !ctx.Jars!.Contains(m.Owner) &&
                                ctx.Jars.OwningPackage(m.Owner) is null &&
                                JarIndex.GeneratedKind(m.Owner) is null).ToList()
            : new List<Member>();

        if (noJar.Count > 0)
        {
            var f = ctx.Report.Report("JAVA",
                $"{noJar.Count} объектов отражения открывают доступ к членам классов, " +
                "которых нет в архивах игры",
                Severity.High,
                "Объект отражения со снятой проверкой доступа называет и класс, и член, к " +
                "которому доступ открывали. Здесь перечислены те, чей класс-владелец не " +
                "найден ни в одном архиве, доступном игре, и чей пакет архивам тоже не " +
                "принадлежит. То есть кто-то принудительно открывал доступ к членам кода, " +
                "которого на диске нет. Такие объекты живут в кучах отражения долго и " +
                "переживают отключение того, кто их создал.");
            foreach (var g in noJar.GroupBy(x => x.Owner).Take(30))
                f.Add(g.Key, string.Join(", ",
                    g.Select(x => $"{x.Kind} {x.Name}{(x.Used ? " [ИСПОЛЬЗОВАН]" : "")}")
                     .Distinct().Take(10)));

            var used = noJar.Where(m => m.Used).ToList();
            if (used.Count > 0)
            {
                var fu = ctx.Report.Report("JAVA",
                    $"{used.Count} членов классов вне архивов не только открыты, но и " +
                    "ИСПОЛЬЗОВАНЫ через отражение",
                    Severity.High,
                    "У объекта отражения аксессор (methodAccessor, fieldAccessor, " +
                    "constructorAccessor) создаётся платформой лениво — при первом " +
                    "Method.invoke, Field.get/set или Constructor.newInstance — и больше " +
                    "не убирается. Его наличие означает, что член не просто получили и " +
                    "открыли, а действительно читали или вызывали. Для кода, которого нет " +
                    "на диске, это след РАБОТЫ с ним, а не интереса к нему. Так выглядит, " +
                    "в частности, нативный модуль, управляющий игрой через рефлексию " +
                    "поверх JNI: он не грузит собственных классов и оставляет после себя " +
                    "ровно такие объекты.");
                foreach (var g in used.GroupBy(x => x.Owner).Take(30))
                    fu.Add(g.Key, string.Join(", ",
                        g.Select(x => $"{x.Kind} {x.Name}").Distinct().Take(12)));
            }
        }

        var game = opened.Where(m => !m.Owner.StartsWith("net/fabricmc/", StringComparison.Ordinal))
                         .GroupBy(m => m.Owner)
                         .OrderByDescending(g => g.Count())
                         .Take(40)
                         .ToList();
        if (game.Count > 0)
            ctx.Report.Report("JAVA",
                    $"Принудительно открыт доступ к членам {opened.Select(x => x.Owner).Distinct().Count()} " +
                    "классов вне платформы",
                    Severity.Info,
                    "Отражение со снятой проверкой доступа — обычный инструмент: им " +
                    "пользуются загрузчик модов, библиотеки сериализации и сама игра. " +
                    "Поэтому список приводится как КАРТА ИНТЕРЕСА, а не как обвинение: по " +
                    "нему видно, к каким именно частям игры кто-то обращался в обход " +
                    "правил. Смотреть стоит на классы, отвечающие за состояние игрока, " +
                    "сущностей и сетевое соединение: интерес к ним со стороны кода, " +
                    "которому это не нужно по назначению, и есть повод для разбора.")
                .Add("классов", opened.Select(x => x.Owner).Distinct().Count().ToString())
                .Add("объектов", opened.Count.ToString())
                .Block("Классы и открытые члены", string.Join("\n", game.Select(g =>
                    $"  {g.Key}  ({g.Count()}): " +
                    string.Join(", ", g.Select(x => $"{x.Kind} {x.Name}").Distinct().Take(8)))));
    }

    private static string Cut(string s, int n) =>
        s.Length <= n ? s : s.Substring(0, n - 1) + "…";
}
