using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;
using JniScan.Analysis;
using JniScan.Core;
using JniScan.Report;

namespace JniScan;

internal static class Program
{
    public const string Version = "1.0";
    public const string Tool = "JniScan";

    public static bool DebugPrivilege;

    private static int Main(string[] args)
    {
        try { Console.OutputEncoding = Encoding.UTF8; } catch { }
        bool ownConsole = OwnsConsole();
        int code;
        try { code = Run(Options.Parse(args), ownConsole); }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Фатальная ошибка: {ex}");
            code = 3;
        }
        if (ownConsole)
        {
            Console.WriteLine();
            Console.Write("Нажмите любую клавишу, чтобы закрыть окно…");
            try { Console.ReadKey(true); } catch { }
        }
        return code;
    }

    private static int Run(Options opt, bool ownConsole)
    {
        if (opt.ShowHelp) { Options.PrintHelp(); return 0; }

        DebugPrivilege = Native.NativeApi.EnablePrivilege("SeDebugPrivilege");
        if (!DebugPrivilege)
            Console.Error.WriteLine(
                "ВНИМАНИЕ: не удалось включить SeDebugPrivilege. Запустите сканер от " +
                "администратора — иначе часть памяти игры может не прочитаться.");

        if (opt.ListOnly)
        {
            PrintCandidates();
            return 0;
        }

        int pid = opt.Pid;
        if (pid <= 0)
        {
            var mc = ProcessTarget.FindJavaProcesses().Where(c => c.LooksLikeMinecraft).ToList();
            if (mc.Count == 0)
            {
                Console.Error.WriteLine("Не найден процесс Minecraft (java/javaw). " +
                                        "Укажите PID вручную: --pid <N>");
                PrintCandidates();
                return 2;
            }
            if (mc.Count > 1)
            {
                Console.Error.WriteLine("Найдено несколько подходящих процессов, укажите --pid:");
                foreach (var c in mc)
                    Console.Error.WriteLine($"  PID {c.Pid}  {c.Name}  ({c.Reason})");
                return 2;
            }
            pid = mc[0].Pid;
        }

        Console.Error.WriteLine($"{Tool} {Version}: проверка процесса {pid}");
        var sw = Stopwatch.StartNew();
        ScanReport report;
        try
        {
            report = Scanner.Run(pid, opt);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Фатальная ошибка: {ex}");
            return 3;
        }
        sw.Stop();

        new ConsoleWriter(opt.Verbose).Write(report, sw.Elapsed);

        string outDir = opt.OutputDir ?? Path.Combine(AppContext.BaseDirectory, "reports");
        try { Directory.CreateDirectory(outDir); }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Не удалось создать каталог отчётов {outDir}: {ex.Message}");
        }

        string st = DateTime.Now.ToString("yyyyMMdd-HHmmss");
        Console.WriteLine();
        string html = Path.Combine(outDir, $"jniscan-{pid}-{st}.html");
        bool htmlOk = WriteReport("Отчёт HTML  ", html,
            () => HtmlReport.Render(report, pid, sw.Elapsed), false, "   ← открыть в браузере");
        WriteReport("Полный текст", Path.Combine(outDir, $"jniscan-{pid}-{st}.txt"),
            () => TextReport.Render(report, pid, sw.Elapsed), true);
        WriteReport("JSON        ", Path.Combine(outDir, $"jniscan-{pid}-{st}.json"),
            () => JsonReport.Render(report, pid, sw.Elapsed), false);

        if (htmlOk && (opt.Open || ownConsole)) OpenInBrowser(html);

        if (report.Count(Severity.Critical) > 0) return 10;
        if (report.Count(Severity.High) > 0) return 9;
        if (report.Count(Severity.Medium) > 0) return 8;
        return 0;
    }

    private static bool WriteReport(string label, string path, Func<string> render, bool bom,
        string suffix = "")
    {
        try
        {
            File.WriteAllText(path, render(), new UTF8Encoding(bom));
            Console.WriteLine($"{label}: {path}{suffix}");
            return true;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"{label}: НЕ ЗАПИСАН — {ex.GetType().Name}: {ex.Message}");
            return false;
        }
    }

    [DllImport("kernel32.dll")]
    private static extern unsafe uint GetConsoleProcessList(uint* list, uint count);

    private static unsafe bool OwnsConsole()
    {
        try
        {
            uint* list = stackalloc uint[2];
            return GetConsoleProcessList(list, 2) == 1;
        }
        catch { return false; }
    }

    private static void OpenInBrowser(string path)
    {
        try
        {
            string? exe = BrowserExe();
            if (exe is not null)
                Process.Start(new ProcessStartInfo(exe, $"\"{new Uri(path).AbsoluteUri}\"") { UseShellExecute = false });
            else
                Process.Start(new ProcessStartInfo(path) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Открыть отчёт не удалось: {ex.Message}");
        }
    }

    private static string? BrowserExe()
    {
        using var choice = Registry.CurrentUser.OpenSubKey(
            @"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\http\UserChoice");
        if (choice?.GetValue("ProgId") is not string progId) return null;
        using var command = Registry.ClassesRoot.OpenSubKey(progId + @"\shell\open\command");
        if (command?.GetValue(null) is not string line) return null;
        line = line.Trim();
        int close = line.StartsWith('"') ? line.IndexOf('"', 1) : -1;
        string exe = close > 0 ? line.Substring(1, close - 1) : line.Split(' ')[0];
        return File.Exists(exe) ? exe : null;
    }

    private static void PrintCandidates()
    {
        Console.WriteLine("Java-процессы в системе:");
        foreach (var c in ProcessTarget.FindJavaProcesses())
        {
            Console.WriteLine($"  PID {c.Pid,-8} {c.Name,-8} MC={(c.LooksLikeMinecraft ? "да" : "нет"),-4} " +
                              $"start={c.StartUtc.ToLocalTime():HH:mm:ss}  {c.ExePath}");
            if (c.CommandLine.Length > 0)
                Console.WriteLine($"      cmd: {Truncate(c.CommandLine, 300)}");
        }
    }

    internal static string Truncate(string s, int n) =>
        s.Length <= n ? s : s.Substring(0, n) + $"... (+{s.Length - n} симв.)";
}

internal sealed class Options
{
    public int Pid;
    public bool ListOnly;
    public bool ShowHelp;
    public bool Verbose;
    public bool Open;
    public string? OutputDir;
    public string? MappingsPath;

    public static Options Parse(string[] args)
    {
        var o = new Options();
        for (int i = 0; i < args.Length; i++)
        {
            string a = args[i];
            switch (a.ToLowerInvariant())
            {
                case "-h" or "--help" or "/?": o.ShowHelp = true; break;
                case "-l" or "--list": o.ListOnly = true; break;
                case "-v" or "--verbose": o.Verbose = true; break;
                case "--open": o.Open = true; break;
                case "-p" or "--pid":
                    if (i + 1 < args.Length && int.TryParse(args[++i], out int p)) o.Pid = p;
                    break;
                case "-o" or "--out":
                    if (i + 1 < args.Length) o.OutputDir = args[++i];
                    break;
                case "--mappings":
                    if (i + 1 < args.Length) o.MappingsPath = args[++i];
                    break;
                default:
                    if (int.TryParse(a, out int bare) && o.Pid == 0) o.Pid = bare;
                    break;
            }
        }
        return o;
    }

    public static void PrintHelp()
    {
        Console.WriteLine($"""
        {Program.Tool} {Program.Version} — сканер процесса Minecraft на следы работы через JNI:
        выданные jmethodID/jfieldID, таблицы JNIEnv и JavaVM, привязка RegisterNatives,
        точки подключения JVM_*, дескрипторы JNI, остовы JavaThread, рефлексия и
        дескрипторы методов.

        После проверки пишутся три файла: .html (для разбора глазами), .txt (полный
        текст) и .json (для автоматизации).

        Использование:
          {Program.Tool}.exe [--pid <N>] [опции]

          --pid, -p <N>     PID процесса игры (по умолчанию ищется автоматически)
          --list, -l        показать java-процессы и выйти
          --out, -o <dir>   каталог для отчётов (по умолчанию ./reports)
          --mappings <файл> сопоставление имён Fabric (Tiny v1/v2, .tiny или .jar);
                            по умолчанию ищется mappings.tiny рядом с {Program.Tool}.exe
          --verbose, -v     подробный вывод в консоль
          --open            открыть отчёт в браузере после проверки

        При запуске двойным щелчком отчёт открывается в браузере сам, а окно ждёт клавишу.
        Коды возврата: 10 — есть КРИТИЧНО, 9 — ВЫСОКАЯ, 8 — СРЕДНЯЯ, 0 — чисто,
        2 — процесс не найден, 3 — ошибка.

        Запускать от имени администратора.
        """);
    }
}
