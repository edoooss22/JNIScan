using System.Text;
using JniScan.Core;
using JniScan.Report;

namespace JniScan.Analysis;

internal static class JniEnvTableAnalyzer
{
    public static void Run(ScanContext ctx)
    {
        var sb = new StringBuilder();
        sb.AppendLine("ТАБЛИЦА ФУНКЦИЙ JNIEnv У ПОТОКОВ JAVA");
        sb.AppendLine();

        var vm = ctx.Vm;
        var jvm = ctx.Jvm;
        if (vm is null || !vm.Valid || jvm is null)
        {
            sb.AppendLine("  раскладка структур HotSpot или образ jvm.dll недоступны — " +
                          "проверка пропущена.");
            ctx.Report.Section("ТАБЛИЦА JNIEnv У ПОТОКОВ", sb.ToString());
            return;
        }

        ulong listVar = vm.StaticAddrAny(
            ("ThreadsSMRSupport", "_java_thread_list"),
            ("Threads", "_thread_list"));
        int offLen = vm.OffAnyOf(("ThreadsList", "_length"));
        int offArr = vm.OffAnyOf(("ThreadsList", "_threads"));
        int offOsThread = vm.OffAnyOf(("JavaThread", "_osthread"), ("Thread", "_osthread"));
        int offTid = vm.OffAnyOf(("OSThread", "_thread_id"));

        sb.AppendLine($"  ThreadsSMRSupport::_java_thread_list : 0x{listVar:X}");

        if (listVar == 0 || offLen < 0 || offArr < 0)
        {
            sb.AppendLine("  списка потоков ВМ в таблицах нет — проверка невозможна.");
            ctx.Report.Section("ТАБЛИЦА JNIEnv У ПОТОКОВ", sb.ToString());
            return;
        }

        var c = new PageCache(ctx.Target);
        ulong list = c.U64(listVar);
        if (list is < 0x10000 or > 0x7FFFFFFFFFFF)
        {
            sb.AppendLine($"  указатель на список потоков неправдоподобен (0x{list:X}).");
            ctx.Report.Section("ТАБЛИЦА JNIEnv У ПОТОКОВ", sb.ToString());
            return;
        }

        uint len = c.U32(list + (ulong)offLen);
        ulong arr = c.U64(list + (ulong)offArr);
        if (len is 0 or > 100_000 || arr is < 0x10000 or > 0x7FFFFFFFFFFF)
        {
            sb.AppendLine($"  длина списка {len}, массив 0x{arr:X} — значения неправдоподобны.");
            ctx.Report.Section("ТАБЛИЦА JNIEnv У ПОТОКОВ", sb.ToString());
            return;
        }

        var dataSections = jvm.Pe.Valid
            ? jvm.Pe.Sections.Where(s => !s.IsExecutable && s.VirtualSize > 0)
                .Select(s => (Lo: jvm.Base + s.VirtualAddress,
                              Hi: jvm.Base + s.VirtualAddress + s.VirtualSize, s.Name))
                .ToList()
            : new List<(ulong Lo, ulong Hi, string Name)>();

        var threads = new List<ulong>();
        for (uint i = 0; i < len; i++)
        {
            ulong jt = c.U64(arr + i * 8);
            if (jt is >= 0x10000 and <= 0x7FFFFFFFFFFF) threads.Add(jt);
        }
        sb.AppendLine($"  потоков Java в списке ВМ     : {threads.Count} (заявлено {len})");
        if (threads.Count == 0)
        {
            sb.AppendLine("  список пуст — проверять нечего.");
            ctx.Report.Section("ТАБЛИЦА JNIEnv У ПОТОКОВ", sb.ToString());
            return;
        }

        ulong known = ctx.MainJniTable?.Address ?? 0;
        sb.AppendLine($"  таблица JNINativeInterface_  : " +
                      (known != 0 ? $"0x{known:X} (найдена разбором данных jvm.dll)"
                                  : "разбором данных jvm.dll не найдена"));

        int offJni = FindOffset(c, threads, known, jvm, out int agree);
        ctx.JniEnvOffset = offJni;
        foreach (var line in Trace) sb.AppendLine(line);
        sb.AppendLine($"  смещение JNIEnv_ в JavaThread: " +
                      (offJni >= 0
                          ? $"+0x{offJni:X} (выведено опытом, совпало у {agree} потоков из {threads.Count})"
                          : "вывести не удалось"));
        if (offJni < 0)
        {
            sb.AppendLine();
            sb.AppendLine("  Ни на одном смещении в начале JavaThread не нашлось указателя на");
            sb.AppendLine("  таблицу функций JNI, одинакового у большинства потоков. Проверка не");
            sb.AppendLine("  выполнена — и это сказано прямо, а не выдано за отсутствие подмены.");
            ctx.Report.Section("ТАБЛИЦА JNIEnv У ПОТОКОВ", sb.ToString());
            return;
        }

        var rows = new List<(int Tid, ulong Thread, ulong Functions)>();
        foreach (ulong jt in threads)
        {
            ulong functions = c.U64(jt + (ulong)offJni);
            int tid = 0;
            if (offOsThread >= 0 && offTid >= 0)
            {
                ulong os = c.U64(jt + (ulong)offOsThread);
                if (os is >= 0x10000 and <= 0x7FFFFFFFFFFF) tid = (int)c.U32(os + (ulong)offTid);
            }
            rows.Add((tid, jt, functions));
        }

        var groups = rows.GroupBy(r => r.Functions)
            .OrderByDescending(g => g.Count())
            .ToList();
        ulong main = groups[0].Key;
        string where = Where(dataSections, main);

        var shape = new Dictionary<ulong, (int Score, int Code, int Nulls)>();
        foreach (var g in groups)
        {
            int sc = TableScore(c, g.Key, jvm, out int code, out int nulls);
            shape[g.Key] = (sc, code, nulls);
        }
        bool LooksLikeTable(ulong v) => shape[v].Code >= 24 && shape[v].Score >= 20;

        sb.AppendLine($"  различных таблиц функций     : {groups.Count}");
        sb.AppendLine();
        sb.AppendLine($"{"ТАБЛИЦА",-20} {"ПОТОКОВ",-9} {"СЛОТОВ В КОД",-13} ГДЕ ЛЕЖИТ");
        sb.AppendLine(new string('-', 110));
        foreach (var g in groups)
            sb.AppendLine($"0x{g.Key:X16}   {g.Count(),-9} {shape[g.Key].Code + "/48",-13} " +
                          $"{Where(dataSections, g.Key)} {ctx.DescribeShort(g.Key)}" +
                          (LooksLikeTable(g.Key) ? "" : "   ← не таблица функций"));
        sb.AppendLine();

        ctx.Fact("jnienv.tables", groups.Count.ToString());
        ctx.Fact("jnienv.main", $"0x{main:X}");

        var real = groups.Where(g => LooksLikeTable(g.Key)).ToList();

        if (real.Count > 0 && real[0].Key != main)
        {
            main = real[0].Key;
            where = Where(dataSections, main);
        }

        foreach (var g in real.Skip(1))
        {
            var d = DiffTables(c, main, g.Key, JniSlotNames.Length);
            sb.AppendLine($"  копия 0x{g.Key:X}: отличается слотов {d.Count} из {JniSlotNames.Length}" +
                          (d.Count == 0 ? " — копия ничего не меняет" : ""));
            foreach (var (slot, orig, cp) in d.Take(24))
                sb.AppendLine($"      [{slot,3}] {SlotName(slot),-32} 0x{orig:X} -> 0x{cp:X}");
            sb.AppendLine();
        }
        var junk = groups.Where(g => !LooksLikeTable(g.Key)).ToList();
        if (junk.Count > 0)
        {
            sb.AppendLine($"  Значений, не похожих на таблицу функций: {junk.Count} " +
                          $"(потоков {junk.Sum(g => g.Count())}). Уликой не считаются: так");
            sb.AppendLine("  выглядит поток, завершившийся между чтением списка и чтением поля,");
            sb.AppendLine("  — его JavaThread освобождён, и в поле остаётся что попало.");
            foreach (var g in junk)
                foreach (var r in g.Take(8))
                    sb.AppendLine($"    поток {r.Tid}, JavaThread 0x{r.Thread:X}, " +
                                  $"значение 0x{r.Functions:X}");
            sb.AppendLine();
        }

        var hooked = real.Skip(1)
            .Where(g => DiffTables(c, main, g.Key, JniSlotNames.Length).Count > 0)
            .ToList();
        if (hooked.Count > 0)
        {
            var odd = hooked;
            var f = ctx.Report.Report("JVM",
                $"У потоков Java подменена таблица функций JNIEnv: копий с изменёнными " +
                $"функциями {hooked.Count}, потоков на них {odd.Sum(g => g.Count())} из {rows.Count}",
                Severity.Critical,
                "В HotSpot таблица функций JNI одна на всю виртуальную машину: поле " +
                "functions структуры JNIEnv_ у КАЖДОГО потока Java указывает на один и тот " +
                "же адрес. Разные значения означают, что отдельным потокам подсунули " +
                "отдельную таблицу. Через эту таблицу проходит каждый переход между Java и " +
                "нативным кодом — чтение полей, вызов методов, доступ к массивам, " +
                "регистрация нативных методов, — поэтому подмена даёт полный контроль над " +
                "границей, не требуя менять ни байта кода: ни в jvm.dll, ни в игре. " +
                "Точечная подмена у одного-двух потоков — это перехват именно того потока, " +
                "который интересен: сетевого, игрового такта или отрисовки.");
            f.Add("таблица большинства", $"0x{main:X} — {where}");
            foreach (var g in odd)
                foreach (var r in g.Take(20))
                    f.Add($"поток {r.Tid}",
                        $"JavaThread 0x{r.Thread:X}, таблица 0x{r.Functions:X} — " +
                        $"{Where(dataSections, r.Functions)} {ctx.DescribeShort(r.Functions)}");
        }

        foreach (var g in real)
        {
            if (InData(dataSections, g.Key)) continue;

            if (!ReferenceEquals(g, real[0]) &&
                DiffTables(c, main, g.Key, JniSlotNames.Length).Count == 0) continue;

            var reg = ctx.RegionAt(g.Key);
            var f = ctx.Report.Report("JVM",
                $"Таблица функций JNIEnv лежит ВНЕ данных jvm.dll: 0x{g.Key:X} " +
                $"(потоков на ней: {g.Count()})",
                Severity.Critical,
                "Единственная законная таблица JNI — это массив jni_NativeInterface_ в " +
                "данных самой jvm.dll. Если поток смотрит на таблицу, лежащую где-то ещё, " +
                "значит ему подсунули КОПИЮ: оригинал при этом остаётся нетронутым, и " +
                "проверка «слоты таблицы ведут внутрь jvm.dll» его исправно подтверждает — " +
                "глядя не туда. Ровно для такой подмены в JVMTI есть функция " +
                "SetJNIFunctionTable, и другого применения у неё нет. Проверьте, куда " +
                "ведут слоты самой копии: слот, уходящий из jvm.dll, называет " +
                "перехваченную функцию JNI поимённо.");
            f.Add("адрес таблицы", g.Key)
             .Add("потоков на этой таблице", g.Count().ToString())
             .Add("область", reg is null ? "не отображена"
                 : $"{reg.TypeString} {reg.ProtectString}, база 0x{reg.AllocationBase:X}")
             .Add("описание", ctx.Describe(g.Key));
            foreach (var r in g.Take(16))
                f.Add($"поток {r.Tid}", $"JavaThread 0x{r.Thread:X}");

            var diff = DiffTables(c, main, g.Key, JniSlotNames.Length);
            f.Add("слотов сравнено", JniSlotNames.Length.ToString())
             .Add("слотов отличается от оригинала", diff.Count.ToString());

            if (diff.Count == 0)
            {
                f.Add("что это значит",
                    "копия ПОБАЙТОВО совпадает с оригиналом — она ничего не перехватывает. " +
                    "Такую копию делает и сама виртуальная машина; смотрите, кто её создал, " +
                    "прежде чем делать вывод");
            }
            else
            {
                var body = new StringBuilder();
                foreach (var (slot, orig, cp) in diff.Take(64))
                {
                    bool inJvm = cp >= jvm.Base && cp < jvm.End;
                    body.AppendLine($"  [{slot,3}] {SlotName(slot),-32} " +
                                    $"оригинал 0x{orig:X}  копия 0x{cp:X}  " +
                                    (inJvm ? "(внутри jvm.dll)" : "ВНЕ jvm.dll — " +
                                             ctx.DescribeShort(cp)));
                }
                if (diff.Count > 64) body.AppendLine($"  … ещё {diff.Count - 64}");
                f.Block("Отличающиеся слоты — это и есть перехваченные функции JNI",
                    body.ToString().TrimEnd());
                foreach (var (slot, _, _) in diff.Take(12))
                    f.Add("перехвачено", SlotName(slot));
            }
        }

        if (real.Count == 1 && InData(dataSections, main))
            sb.AppendLine($"  Таблица одна на все потоки и лежит в данных jvm.dll ({where}) — " +
                          "подмены нет.");

        ctx.Report.Section("ТАБЛИЦА JNIEnv У ПОТОКОВ", sb.ToString());
    }

    private static readonly List<string> Trace = new();

    private static int FindOffset(PageCache c, List<ulong> threads, ulong known,
        ImageInMemory jvm, out int agree)
    {
        Trace.Clear();
        agree = 0;

        const int Window = 0x2000;
        int sample = Math.Min(threads.Count, 64);

        var votes = new Dictionary<int, Dictionary<ulong, int>>();
        for (int t = 0; t < sample; t++)
        {
            ulong jt = threads[t];
            for (int off = 0; off < Window; off += 8)
            {
                ulong v = c.U64(jt + (ulong)off);
                if (v < jvm.Base || v >= jvm.End) continue;
                if (!InNonExecSection(jvm, v)) continue;
                if (!votes.TryGetValue(off, out var m)) votes[off] = m = new();
                m[v] = m.GetValueOrDefault(v) + 1;
            }
        }

        var cands = votes
            .Select(kv => (Off: kv.Key, Val: kv.Value.MaxBy(x => x.Value).Key,
                           Count: kv.Value.Values.Max()))
            .Where(x => x.Count * 2 >= sample)
            .OrderByDescending(x => x.Count)
            .ToList();

        Trace.Add($"  смещений с согласием большинства: {cands.Count} " +
                  $"(потоков в выборке {sample})");

        (int Off, ulong Val, int Count) best = default;
        int bestScore = -1;
        foreach (var x in cands.Take(24))
        {
            int score = TableScore(c, x.Val, jvm, out int code, out int nulls);
            Trace.Add($"    +0x{x.Off:X4}  0x{x.Val:X}  потоков {x.Count,3}  " +
                      $"слотов в код jvm.dll {code}/48, нулей {nulls}  " +
                      (known != 0 && x.Val == known ? "= найденная таблица JNI" : $"оценка {score}"));
            if (known != 0 && x.Val == known) score += 1000;
            if (score > bestScore) { bestScore = score; best = x; }
        }

        if (bestScore < 30) return -1;
        agree = best.Count;
        return best.Off;
    }

    private static bool InNonExecSection(ImageInMemory jvm, ulong v)
    {
        if (!jvm.Pe.Valid) return false;
        uint rva = (uint)(v - jvm.Base);
        foreach (var s in jvm.Pe.Sections)
            if (rva >= s.VirtualAddress && rva < s.VirtualAddress + s.VirtualSize)
                return !s.IsExecutable;
        return false;
    }

    private static int TableScore(PageCache c, ulong addr, ImageInMemory jvm,
        out int code, out int nulls)
    {
        code = 0; nulls = 0;
        int alien = 0;
        for (int i = 0; i < 48; i++)
        {
            ulong v = c.U64(addr + (ulong)i * 8);
            if (v == 0) { nulls++; continue; }
            if (v >= jvm.Base && v < jvm.End)
            {
                uint r = (uint)(v - jvm.Base);
                if (jvm.Pe.Sections.Any(s => s.IsExecutable &&
                                             r >= s.VirtualAddress &&
                                             r < s.VirtualAddress + s.VirtualSize))
                { code++; continue; }
            }
            alien++;
        }
        return code - alien * 2;
    }

    private static readonly string[] JniSlotNames =
    {
        "reserved0", "reserved1", "reserved2", "reserved3",
        "GetVersion", "DefineClass", "FindClass",
        "FromReflectedMethod", "FromReflectedField", "ToReflectedMethod",
        "GetSuperclass", "IsAssignableFrom", "ToReflectedField",
        "Throw", "ThrowNew", "ExceptionOccurred", "ExceptionDescribe", "ExceptionClear",
        "FatalError", "PushLocalFrame", "PopLocalFrame",
        "NewGlobalRef", "DeleteGlobalRef", "DeleteLocalRef", "IsSameObject",
        "NewLocalRef", "EnsureLocalCapacity",
        "AllocObject", "NewObject", "NewObjectV", "NewObjectA",
        "GetObjectClass", "IsInstanceOf", "GetMethodID",
        "CallObjectMethod", "CallObjectMethodV", "CallObjectMethodA",
        "CallBooleanMethod", "CallBooleanMethodV", "CallBooleanMethodA",
        "CallByteMethod", "CallByteMethodV", "CallByteMethodA",
        "CallCharMethod", "CallCharMethodV", "CallCharMethodA",
        "CallShortMethod", "CallShortMethodV", "CallShortMethodA",
        "CallIntMethod", "CallIntMethodV", "CallIntMethodA",
        "CallLongMethod", "CallLongMethodV", "CallLongMethodA",
        "CallFloatMethod", "CallFloatMethodV", "CallFloatMethodA",
        "CallDoubleMethod", "CallDoubleMethodV", "CallDoubleMethodA",
        "CallVoidMethod", "CallVoidMethodV", "CallVoidMethodA",
        "CallNonvirtualObjectMethod", "CallNonvirtualObjectMethodV", "CallNonvirtualObjectMethodA",
        "CallNonvirtualBooleanMethod", "CallNonvirtualBooleanMethodV", "CallNonvirtualBooleanMethodA",
        "CallNonvirtualByteMethod", "CallNonvirtualByteMethodV", "CallNonvirtualByteMethodA",
        "CallNonvirtualCharMethod", "CallNonvirtualCharMethodV", "CallNonvirtualCharMethodA",
        "CallNonvirtualShortMethod", "CallNonvirtualShortMethodV", "CallNonvirtualShortMethodA",
        "CallNonvirtualIntMethod", "CallNonvirtualIntMethodV", "CallNonvirtualIntMethodA",
        "CallNonvirtualLongMethod", "CallNonvirtualLongMethodV", "CallNonvirtualLongMethodA",
        "CallNonvirtualFloatMethod", "CallNonvirtualFloatMethodV", "CallNonvirtualFloatMethodA",
        "CallNonvirtualDoubleMethod", "CallNonvirtualDoubleMethodV", "CallNonvirtualDoubleMethodA",
        "CallNonvirtualVoidMethod", "CallNonvirtualVoidMethodV", "CallNonvirtualVoidMethodA",
        "GetFieldID",
        "GetObjectField", "GetBooleanField", "GetByteField", "GetCharField",
        "GetShortField", "GetIntField", "GetLongField", "GetFloatField", "GetDoubleField",
        "SetObjectField", "SetBooleanField", "SetByteField", "SetCharField",
        "SetShortField", "SetIntField", "SetLongField", "SetFloatField", "SetDoubleField",
        "GetStaticMethodID",
        "CallStaticObjectMethod", "CallStaticObjectMethodV", "CallStaticObjectMethodA",
        "CallStaticBooleanMethod", "CallStaticBooleanMethodV", "CallStaticBooleanMethodA",
        "CallStaticByteMethod", "CallStaticByteMethodV", "CallStaticByteMethodA",
        "CallStaticCharMethod", "CallStaticCharMethodV", "CallStaticCharMethodA",
        "CallStaticShortMethod", "CallStaticShortMethodV", "CallStaticShortMethodA",
        "CallStaticIntMethod", "CallStaticIntMethodV", "CallStaticIntMethodA",
        "CallStaticLongMethod", "CallStaticLongMethodV", "CallStaticLongMethodA",
        "CallStaticFloatMethod", "CallStaticFloatMethodV", "CallStaticFloatMethodA",
        "CallStaticDoubleMethod", "CallStaticDoubleMethodV", "CallStaticDoubleMethodA",
        "CallStaticVoidMethod", "CallStaticVoidMethodV", "CallStaticVoidMethodA",
        "GetStaticFieldID",
        "GetStaticObjectField", "GetStaticBooleanField", "GetStaticByteField",
        "GetStaticCharField", "GetStaticShortField", "GetStaticIntField",
        "GetStaticLongField", "GetStaticFloatField", "GetStaticDoubleField",
        "SetStaticObjectField", "SetStaticBooleanField", "SetStaticByteField",
        "SetStaticCharField", "SetStaticShortField", "SetStaticIntField",
        "SetStaticLongField", "SetStaticFloatField", "SetStaticDoubleField",
        "NewString", "GetStringLength", "GetStringChars", "ReleaseStringChars",
        "NewStringUTF", "GetStringUTFLength", "GetStringUTFChars", "ReleaseStringUTFChars",
        "GetArrayLength", "NewObjectArray", "GetObjectArrayElement", "SetObjectArrayElement",
        "NewBooleanArray", "NewByteArray", "NewCharArray", "NewShortArray",
        "NewIntArray", "NewLongArray", "NewFloatArray", "NewDoubleArray",
        "GetBooleanArrayElements", "GetByteArrayElements", "GetCharArrayElements",
        "GetShortArrayElements", "GetIntArrayElements", "GetLongArrayElements",
        "GetFloatArrayElements", "GetDoubleArrayElements",
        "ReleaseBooleanArrayElements", "ReleaseByteArrayElements", "ReleaseCharArrayElements",
        "ReleaseShortArrayElements", "ReleaseIntArrayElements", "ReleaseLongArrayElements",
        "ReleaseFloatArrayElements", "ReleaseDoubleArrayElements",
        "GetBooleanArrayRegion", "GetByteArrayRegion", "GetCharArrayRegion",
        "GetShortArrayRegion", "GetIntArrayRegion", "GetLongArrayRegion",
        "GetFloatArrayRegion", "GetDoubleArrayRegion",
        "SetBooleanArrayRegion", "SetByteArrayRegion", "SetCharArrayRegion",
        "SetShortArrayRegion", "SetIntArrayRegion", "SetLongArrayRegion",
        "SetFloatArrayRegion", "SetDoubleArrayRegion",
        "RegisterNatives", "UnregisterNatives",
        "MonitorEnter", "MonitorExit", "GetJavaVM",
        "GetStringRegion", "GetStringUTFRegion",
        "GetPrimitiveArrayCritical", "ReleasePrimitiveArrayCritical",
        "GetStringCritical", "ReleaseStringCritical",
        "NewWeakGlobalRef", "DeleteWeakGlobalRef",
        "ExceptionCheck",
        "NewDirectByteBuffer", "GetDirectBufferAddress", "GetDirectBufferCapacity",
        "GetObjectRefType", "GetModule", "IsVirtualThread",
    };

    public static string SlotName(int i) =>
        i < JniSlotNames.Length ? JniSlotNames[i] : $"слот {i}";

    private const int FirstFunctionSlot = 4;

    private static List<(int Slot, ulong Orig, ulong Copy)> DiffTables(PageCache c,
        ulong original, ulong copy, int slots)
    {
        var res = new List<(int, ulong, ulong)>();
        for (int i = FirstFunctionSlot; i < slots; i++)
        {
            ulong a = c.U64(original + (ulong)i * 8);
            ulong b = c.U64(copy + (ulong)i * 8);
            if (a != b) res.Add((i, a, b));
        }
        return res;
    }

    private static bool InData(List<(ulong Lo, ulong Hi, string Name)> data, ulong v) =>
        data.Any(s => v >= s.Lo && v < s.Hi);

    private static string Where(List<(ulong Lo, ulong Hi, string Name)> data, ulong v)
    {
        foreach (var s in data)
            if (v >= s.Lo && v < s.Hi) return $"jvm.dll {s.Name}";
        return "ВНЕ ДАННЫХ jvm.dll";
    }
}
