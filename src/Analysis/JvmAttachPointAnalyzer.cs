using System.Text;
using JniScan.Core;
using JniScan.Report;

namespace JniScan.Analysis;

internal static class JvmAttachPointAnalyzer
{
    private static readonly (string Export, string Attack)[] AttachExports =
    {
        ("JVM_Sleep", "Sleep — перехват засыпания потока"),
        ("JVM_StartThread", "StartThread — перехват запуска потока"),
        ("JVM_IsThreadAlive", "IsThreadAlive — перехват проверки «поток жив»"),
        ("JVM_IsInterrupted", "IsInterrupted — перехват проверки прерывания"),
        ("JVM_Interrupt", "Interrupt — перехват прерывания потока"),
        ("JVM_MonitorWait", "MonitorWait — перехват ожидания на мониторе"),
        ("JVM_MonitorNotify", "MonitorNotify — перехват уведомления монитора"),
        ("JVM_MonitorNotifyAll", "MonitorNotifyAll — перехват общего уведомления"),
        ("JVM_DoPrivileged", "DoPrivilege — перехват вызова привилегированного блока"),
        ("JVM_GetSystemPackage", "GetSystemPackage — перехват получения системного пакета"),
        ("JVM_GetSystemPackages", "GetSystemPackages — перехват перечисления пакетов"),
        ("JVM_CurrentThread", "CurrentThread — перехват получения текущего потока"),
        ("JVM_Yield", "Yield — перехват уступки процессора"),
        ("JVM_DefineClass", "DefineClass — перехват определения класса"),
        ("JVM_DefineClassWithSource", "DefineClassWithSource — перехват определения класса"),
        ("JVM_FindClassFromCaller", "FindClassFromCaller — перехват поиска класса"),
        ("JVM_FindLoadedClass", "FindLoadedClass — перехват поиска загруженного класса"),
        ("JVM_NewInstanceFromConstructor", "NewInstanceFromConstructor — перехват создания объекта"),
        ("JVM_InvokeMethod", "InvokeMethod — перехват вызова метода через рефлексию"),
        ("JVM_GetStackAccessControlContext", "GetStackAccessControlContext — перехват контекста доступа"),
        ("JVM_RegisterSignal", "RegisterSignal — перехват регистрации обработчика сигнала"),
        ("JNI_CreateJavaVM", "CreateJavaVM — перехват создания виртуальной машины"),
        ("JNI_GetCreatedJavaVMs", "GetCreatedJavaVMs — получение указателя на живую ВМ"),
    };

    private static readonly HashSet<string> JdkLibraries = new(StringComparer.OrdinalIgnoreCase)
    {
        "jvm.dll", "java.dll", "net.dll", "nio.dll", "zip.dll", "jimage.dll",
        "verify.dll", "management.dll", "management_ext.dll", "management_agent.dll",
        "instrument.dll", "extnet.dll", "sunmscapi.dll", "w2k_lsa_auth.dll",
        "jaas.dll", "jsound.dll", "awt.dll", "freetype.dll", "fontmanager.dll",
        "javaaccessbridge.dll", "jawt.dll", "lcms.dll", "mlib_image.dll",
        "splashscreen.dll", "sunec.dll", "j2pkcs11.dll", "j2pcsc.dll",
        "prefs.dll", "rmi.dll", "dt_socket.dll", "dt_shmem.dll", "attach.dll",
        "jsvml.dll", "syslookup.dll", "jsig.dll", "vcruntime140.dll", "msvcp140.dll",
    };

    public static void Run(ScanContext ctx)
    {
        var sb = new StringBuilder();
        CheckExportPrologues(ctx, sb);
        CheckJdkNativeBindings(ctx, sb);
        ctx.Report.Section("ТОЧКИ ПОДКЛЮЧЕНИЯ К ВИРТУАЛЬНОЙ МАШИНЕ", sb.ToString());
    }

    private static void CheckExportPrologues(ScanContext ctx, StringBuilder sb)
    {
        var jvm = ctx.Jvm;
        sb.AppendLine("ПРОЛОГИ ФУНКЦИЙ ПОДКЛЮЧЕНИЯ В jvm.dll (сверка с файлом на диске)");
        if (jvm is null || !jvm.Pe.Valid)
        {
            sb.AppendLine("  jvm.dll не найдена — проверка не выполнялась.");
            sb.AppendLine();
            return;
        }
        if (!File.Exists(jvm.Path))
        {
            sb.AppendLine($"  файл {jvm.Path} недоступен — сверка невозможна.");
            sb.AppendLine();
            return;
        }

        var loaded = FileImageReader.Load(jvm.Path, relocs: true);
        if (loaded is null)
        {
            sb.AppendLine("  файл jvm.dll не разобран — сверка невозможна.");
            sb.AppendLine();
            return;
        }
        var (filePe, reader) = loaded.Value;

        var relocs = new HashSet<uint>(filePe.RelocRvas);
        bool Relocated(uint rva)
        {
            for (uint r = rva > 8 ? rva - 8 : 0; r <= rva + 8; r++)
                if (relocs.Contains(r)) return true;
            return false;
        }

        sb.AppendLine($"{"ФУНКЦИЯ",-34} {"АДРЕС",-16} {"В ПАМЯТИ",-27} НА ДИСКЕ");
        sb.AppendLine(new string('-', 130));

        int checkedCount = 0;
        foreach (var (export, attack) in AttachExports)
        {
            var e = jvm.Pe.Exports.ByName(export);
            if (e is null) continue;
            checkedCount++;

            var mem = ctx.Target.ReadBytes(jvm.Base + e.Rva, 24);
            var disk = new byte[24];
            if (mem is null || !reader.Read(e.Rva, disk)) continue;

            sb.AppendLine($"{export,-34} 0x{jvm.Base + e.Rva:X12}  {Hex(mem, 8),-27} {Hex(disk, 8)}");

            int diff = -1;
            for (int i = 0; i < 16; i++)
            {
                if (mem[i] == disk[i]) continue;
                if (Relocated((uint)(e.Rva + i))) continue;
                diff = i;
                break;
            }
            if (diff < 0) continue;

            bool branch = mem[0] is 0xE9 or 0xEB ||
                          (mem[0] == 0xFF && mem[1] == 0x25) ||
                          (mem[0] == 0x48 && mem[1] == 0xB8 && mem[10] == 0xFF) ||
                          mem[0] == 0x68 || mem[0] == 0xC3 || mem[0] == 0xCC;

            ulong target = 0;
            if (mem[0] == 0xE9)
                target = jvm.Base + e.Rva + 5 + (ulong)(long)BitConverter.ToInt32(mem, 1);
            else if (mem[0] == 0xFF && mem[1] == 0x25)
                target = ctx.Target.ReadU64(jvm.Base + e.Rva + 6 +
                                            (ulong)(long)BitConverter.ToInt32(mem, 2));
            else if (mem[0] == 0x48 && mem[1] == 0xB8)
                target = BitConverter.ToUInt64(mem, 2);

            var f = ctx.Report.Report("ПЕРЕХВАТЫ",
                $"jvm.dll!{export}: код в памяти отличается от файла на диске" +
                (branch ? " и начинается с передачи управления" : ""),
                branch ? Severity.Critical : Severity.High,
                "Это одна из функций, через которые подключаются к работающей виртуальной " +
                "машине. Способ называется «" + attack + "». Смысл приёма в том, чтобы " +
                "получить исполнение не в своём потоке, а НА ПОТОКЕ ИГРЫ, где уже есть " +
                "действующее окружение JNI: игра сама постоянно вызывает эту функцию, и " +
                "перехватчик получает управление вместе с полным контекстом виртуальной " +
                "машины. Код jvm.dll в памяти обязан совпадать с файлом на диске — байты, " +
                "которые правит загрузчик при переносе модуля, из сравнения исключены. " +
                "Расхождение с первого же байта, да ещё в виде перехода, означает " +
                "установленный перехват.");
            f.Add("функция", $"{export} (0x{jvm.Base + e.Rva:X})");
            f.Add("способ подключения", attack);
            f.Add("первое расхождение", $"смещение +{diff}");
            f.Add("байты в памяти", Hex(mem, 24));
            f.Add("байты на диске", Hex(disk, 24));
            if (target != 0)
            {
                f.Add("переход ведёт", $"0x{target:X} → {ctx.Describe(target)}");
                var code = ctx.Target.ReadBytes(target, 96);
                if (code is not null)
                    f.Block($"Код перехватчика 0x{target:X}", HexDump.Format(code, target));
            }
            f.Block("Код в памяти", HexDump.Format(mem, jvm.Base + e.Rva));
            f.Block("Код на диске", HexDump.Format(disk, jvm.Base + e.Rva));
        }

        sb.AppendLine();
        sb.AppendLine($"  проверено функций: {checkedCount} из {AttachExports.Length} известных");
        sb.AppendLine();
    }

    private static string Hex(byte[] b, int n) =>
        string.Join(" ", b.Take(Math.Min(n, b.Length)).Select(x => x.ToString("X2")));

    private const uint ACC_NATIVE = 0x0100;

    private static bool IsJdkClass(string name) =>
        name.StartsWith("java/", StringComparison.Ordinal) ||
        name.StartsWith("javax/", StringComparison.Ordinal) ||
        name.StartsWith("jdk/", StringComparison.Ordinal) ||
        name.StartsWith("sun/", StringComparison.Ordinal);

    private static void CheckJdkNativeBindings(ScanContext ctx, StringBuilder sb)
    {
        var vm = ctx.Vm;
        sb.AppendLine("РЕАЛИЗАЦИИ НАТИВНЫХ МЕТОДОВ СТАНДАРТНОЙ БИБЛИОТЕКИ");
        if (vm is null || !vm.Valid || ctx.LiveKlasses.Count == 0)
        {
            sb.AppendLine("  граф классов не построен — проверка не выполнялась.");
            sb.AppendLine();
            return;
        }

        int offAcc = vm.Off("Method", "_access_flags");
        int offIkMethods = vm.Off("InstanceKlass", "_methods");
        ulong methodSize = vm.TypeSize("Method");
        if (offAcc < 0 || offIkMethods < 0 || methodSize is < 32 or > 512)
        {
            sb.AppendLine("  нужных полей в таблицах ВМ нет — проверка не выполнялась.");
            sb.AppendLine();
            return;
        }

        var c = new PageCache(ctx.Target, 65536);
        var byModule = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var alien = new List<(string Klass, ulong Method, ulong Fn, string Where)>();
        int total = 0;

        foreach (var kv in ctx.LiveKlasses)
        {
            string name = kv.Value;

            if (!IsJdkClass(name)) continue;

            ulong arr = c.U64(kv.Key + (ulong)offIkMethods);
            if (arr is < 0x10000 or > 0x7FFFFFFFFFFF) continue;
            int len = (int)c.U32(arr);
            if (len is <= 0 or > 100_000) continue;

            for (int i = 0; i < len; i++)
            {
                ulong m = c.U64(arr + 8 + (ulong)i * 8);
                if (m is < 0x10000 or > 0x7FFFFFFFFFFF) continue;
                if ((c.U32(m + (ulong)offAcc) & ACC_NATIVE) == 0) continue;

                ulong fn = c.U64(m + methodSize);
                if (fn is < 0x10000 or > 0x7FFFFFFFFFFF) continue;
                total++;

                var im = ctx.ImageAt(fn);
                string where = im?.Name ?? "<вне модулей>";
                byModule[where] = byModule.GetValueOrDefault(where) + 1;

                bool ok = im is not null && im.Ldr is not null && JdkLibraries.Contains(im.Name);
                if (!ok && alien.Count < 256) alien.Add((name, m, fn, where));
            }
        }

        sb.AppendLine($"  нативных методов классов java/jdk/sun: {total}");
        sb.AppendLine("  по библиотекам:");
        foreach (var kv in byModule.OrderByDescending(x => x.Value))
            sb.AppendLine($"      {kv.Value,6}  {kv.Key}" +
                          (JdkLibraries.Contains(kv.Key) ? "" : "   ← НЕ библиотека JDK"));
        sb.AppendLine();
        foreach (var a in alien.Take(48))
            sb.AppendLine($"      {a.Klass}  Method 0x{a.Method:X} → {ctx.Describe(a.Fn)}");
        sb.AppendLine();

        if (alien.Count == 0) return;

        var f = ctx.Report.Report("JVM",
            $"{alien.Count} нативных методов стандартной библиотеки Java реализованы вне " +
            "библиотек JDK",
            Severity.Critical,
            "Реализация нативного метода класса из java/, jdk/ или sun/ обязана находиться " +
            "внутри одной из библиотек JDK — их список закрыт и поставляется вместе с " +
            "виртуальной машиной. Адрес, ведущий куда-то ещё, означает, что метод привязан " +
            "заново вызовом RegisterNatives: теперь обычный вызов из кода игры уходит в " +
            "чужой код. Так подключаются к живой ВМ, не трогая код jvm.dll: игра сама " +
            "вызывает эти методы постоянно, и перехватчик получает управление на потоке " +
            "игры, с готовым окружением JNI. Именно этим способом работают варианты " +
            "подключения, известные как Sleep, StartThread, IsThreadAlive, MonitorWait и " +
            "им подобные.");
        foreach (var a in alien.Take(48))
            f.Add(a.Klass, $"Method 0x{a.Method:X}, реализация 0x{a.Fn:X} " +
                           $"({a.Where}) → {ctx.Describe(a.Fn)}");
        f.Block("Распределение по библиотекам", string.Join("\n",
            byModule.OrderByDescending(x => x.Value)
                .Select(kv => $"  {kv.Value,6}  {kv.Key}" +
                              (JdkLibraries.Contains(kv.Key) ? "" : "   ← НЕ библиотека JDK"))));
        foreach (var a in alien.Take(3))
        {
            var code = ctx.Target.ReadBytes(a.Fn, 96);
            if (code is not null) f.Block($"Код по 0x{a.Fn:X}", HexDump.Format(code, a.Fn));
        }
    }
}
