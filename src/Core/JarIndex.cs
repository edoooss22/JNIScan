using System.IO.Compression;

namespace JniScan.Core;

internal sealed class JarIndex
{
    private readonly Dictionary<string, List<string>> _classes = new(StringComparer.Ordinal);

    public List<string> Jars { get; } = new();
    public List<string> Errors { get; } = new();
    public int ClassCount => _classes.Count;

    public bool Contains(string internalName) => _classes.ContainsKey(internalName);

    public IEnumerable<string> AllClasses => _classes.Keys;

    private Dictionary<string, List<string>>? _packages;

    private Dictionary<string, List<string>> Packages()
    {
        if (_packages is not null) return _packages;
        var res = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        foreach (var kv in _classes)
        {
            int slash = kv.Key.LastIndexOf('/');
            if (slash <= 0) continue;
            string pkg = kv.Key.Substring(0, slash);
            if (!res.TryGetValue(pkg, out var l)) res[pkg] = l = new List<string>();
            foreach (string j in kv.Value)
                if (!l.Contains(j)) l.Add(j);
        }
        _packages = res;
        return res;
    }

    public (string Package, IReadOnlyList<string> Jars)? OwningPackage(string internalName)
    {
        if (internalName.Length == 0) return null;
        var pkgs = Packages();
        int cut = internalName.LastIndexOf('/');
        while (cut > 0)
        {
            string pkg = internalName.Substring(0, cut);
            if (pkg.Count(c => c == '/') >= 1 && pkgs.TryGetValue(pkg, out var jars))
                return (pkg, jars);
            cut = pkg.LastIndexOf('/');
        }
        return null;
    }

    public void AddJar(string path)
    {
        string full;
        try { full = Path.GetFullPath(path); }
        catch { return; }
        if (Jars.Contains(full, StringComparer.OrdinalIgnoreCase)) return;
        if (!File.Exists(full)) return;

        Jars.Add(full);
        try
        {
            using var zip = ZipFile.OpenRead(full);
            foreach (var e in zip.Entries)
            {
                string n = e.FullName;
                if (n.EndsWith(".class", StringComparison.OrdinalIgnoreCase))
                {
                    string cn = n[..^6].Replace('\\', '/');
                    if (!_classes.TryGetValue(cn, out var list))
                        _classes[cn] = list = new List<string>(1);
                    if (list.Count < 8) list.Add(full);
                }
                else if (n.EndsWith(".jar", StringComparison.OrdinalIgnoreCase) &&
                         e.Length is > 0 and < 64 * 1024 * 1024)
                {
                    AddNestedJar(full, e);
                }
            }
        }
        catch (Exception ex)
        {
            Errors.Add($"{Path.GetFileName(full)}: {ex.GetType().Name}: {ex.Message}");
        }
    }

    private void AddNestedJar(string outerPath, ZipArchiveEntry entry)
    {
        try
        {
            using var s = entry.Open();
            using var ms = new MemoryStream();
            s.CopyTo(ms);
            ms.Position = 0;
            using var inner = new ZipArchive(ms, ZipArchiveMode.Read);
            string tag = $"{outerPath}!{entry.FullName}";
            foreach (var e in inner.Entries)
            {
                if (e.FullName.EndsWith(".class", StringComparison.OrdinalIgnoreCase))
                {
                    string cn = e.FullName[..^6].Replace('\\', '/');
                    if (!_classes.TryGetValue(cn, out var list))
                        _classes[cn] = list = new List<string>(1);
                    if (list.Count < 8) list.Add(tag);
                }
            }
        }
        catch { }
    }

    public void AddDirectory(string dir, bool recursive = false, int limit = 4000)
    {
        try
        {
            if (!Directory.Exists(dir)) return;
            var opt = recursive ? SearchOption.AllDirectories : SearchOption.TopDirectoryOnly;
            int n = 0;
            foreach (var f in Directory.EnumerateFiles(dir, "*.jar", opt))
            {
                AddJar(f);
                if (++n >= limit) break;
            }
        }
        catch (Exception ex) { Errors.Add($"{dir}: {ex.Message}"); }
    }

    public static bool IsRuntimeClass(string name) =>
        name.StartsWith("java/", StringComparison.Ordinal) ||
        name.StartsWith("javax/", StringComparison.Ordinal) ||
        name.StartsWith("jdk/", StringComparison.Ordinal) ||
        name.StartsWith("sun/", StringComparison.Ordinal) ||
        name.StartsWith("com/sun/", StringComparison.Ordinal) ||
        name.StartsWith("org/w3c/", StringComparison.Ordinal) ||
        name.StartsWith("org/xml/", StringComparison.Ordinal) ||
        name.StartsWith("org/ietf/", StringComparison.Ordinal) ||
        name.StartsWith("org/jcp/", StringComparison.Ordinal) ||
        name.StartsWith("netscape/", StringComparison.Ordinal);

    public static string? GeneratedKind(string name)
    {
        if (name.Contains("$$Lambda", StringComparison.Ordinal)) return "лямбда JVM";
        if (name.Contains("/0x", StringComparison.Ordinal)) return "скрытый класс (defineHiddenClass)";
        if (name.StartsWith("com/sun/proxy/", StringComparison.Ordinal) ||
            name.Contains("$Proxy", StringComparison.Ordinal)) return "динамический прокси";
        if (name.Contains("GeneratedMethodAccessor", StringComparison.Ordinal) ||
            name.Contains("GeneratedConstructorAccessor", StringComparison.Ordinal) ||
            name.Contains("GeneratedSerializationConstructor", StringComparison.Ordinal))
            return "акцессор рефлексии";
        if (name.Contains("$$EnhancerBy", StringComparison.Ordinal) ||
            name.Contains("$$FastClassBy", StringComparison.Ordinal)) return "CGLIB";
        if (name.StartsWith("org/spongepowered/asm/synthetic/", StringComparison.Ordinal))
            return "синтетика Mixin";
        if (name.Contains("$Anonymous$", StringComparison.Ordinal)) return "анонимный класс Mixin";
        if (name.Contains("mixinextras/sugar/impl/ref/generated/", StringComparison.Ordinal))
            return "генерация MixinExtras";
        if (name.Contains("$$InjectedInvoker", StringComparison.Ordinal) ||
            name.EndsWith("InjectedInvoker", StringComparison.Ordinal))
            return "инвокер ByteBuddy/Mixin";
        if (name.StartsWith("net/bytebuddy/renamed/", StringComparison.Ordinal) ||
            name.Contains("$ByteBuddy$", StringComparison.Ordinal)) return "генерация ByteBuddy";
        if (name.StartsWith("[", StringComparison.Ordinal)) return "массив";
        return null;
    }
}
