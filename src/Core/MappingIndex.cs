using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;

namespace JniScan.Core;

internal sealed class MappingIndex
{
    private readonly Dictionary<string, string> _map = new(StringComparer.Ordinal);

    public int Classes { get; private set; }
    public int Methods { get; private set; }
    public int Fields { get; private set; }
    public string Source { get; private set; } = "";

    public bool Valid => _map.Count > 0;

    private static readonly Regex Token = new(
        @"net/minecraft/class_\d+(\$class_\d+)*|(?<![A-Za-z0-9_])(method|field|comp)_\d+",
        RegexOptions.Compiled);

    public static MappingIndex Load(string? explicitPath)
    {
        var res = new MappingIndex();
        var candidates = new List<string>();
        if (!string.IsNullOrWhiteSpace(explicitPath)) candidates.Add(explicitPath);
        foreach (var n in new[]
                 {
                     "mappings.tiny", "mappings.jar", "yarn.tiny", "yarn-mappings.tiny",
                     "yarn-mappings.jar", "mappings-named.tiny",
                 })
            candidates.Add(Path.Combine(AppContext.BaseDirectory, n));

        foreach (var p in candidates)
        {
            try
            {
                if (!File.Exists(p)) continue;
                if (p.EndsWith(".jar", StringComparison.OrdinalIgnoreCase) ||
                    p.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
                {
                    using var zip = ZipFile.OpenRead(p);
                    var entry = zip.GetEntry("mappings/mappings.tiny")
                                ?? zip.Entries.FirstOrDefault(e =>
                                    e.FullName.EndsWith(".tiny", StringComparison.OrdinalIgnoreCase));
                    if (entry is null) continue;
                    using var s = entry.Open();
                    using var r = new StreamReader(s, Encoding.UTF8);
                    if (res.Parse(r)) { res.Source = p + "!" + entry.FullName; return res; }
                }
                else
                {
                    using var r = new StreamReader(p, Encoding.UTF8);
                    if (res.Parse(r)) { res.Source = p; return res; }
                }
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"сопоставление имён не загружено ({p}): {ex.Message}");
            }
        }
        return res;
    }

    private bool Parse(TextReader r)
    {
        string? head = r.ReadLine();
        if (head is null) return false;
        var h = head.Split('\t');

        int nsStart;
        bool v2;
        if (h.Length >= 3 && h[0] == "tiny" && h[1] == "2") { nsStart = 3; v2 = true; }
        else if (h.Length >= 3 && h[0] == "v1") { nsStart = 1; v2 = false; }
        else return false;

        int src = -1, dst = -1;
        for (int i = nsStart; i < h.Length; i++)
        {
            if (h[i].Equals("intermediary", StringComparison.OrdinalIgnoreCase)) src = i - nsStart;
            if (h[i].Equals("named", StringComparison.OrdinalIgnoreCase)) dst = i - nsStart;
        }
        if (src < 0 || dst < 0) return false;

        string? line;
        while ((line = r.ReadLine()) is not null)
        {
            if (line.Length == 0) continue;
            var p = line.Split('\t');

            if (v2)
            {
                if (p[0] == "c" && p.Length > 1 + Math.Max(src, dst))
                    AddClass(p[1 + src], p[1 + dst]);
                else if (p.Length > 2 && p[0].Length == 0 && (p[1] == "m" || p[1] == "f") &&
                         p.Length > 3 + Math.Max(src, dst))
                    AddMember(p[3 + src], p[3 + dst], p[1] == "m");
            }
            else
            {
                if (p[0] == "CLASS" && p.Length > 1 + Math.Max(src, dst))
                    AddClass(p[1 + src], p[1 + dst]);
                else if ((p[0] == "METHOD" || p[0] == "FIELD") &&
                         p.Length > 3 + Math.Max(src, dst))
                    AddMember(p[3 + src], p[3 + dst], p[0] == "METHOD");
            }
        }
        return _map.Count > 0;
    }

    private void AddClass(string from, string to)
    {
        if (from.Length == 0 || to.Length == 0 || from == to) return;
        if (_map.TryAdd(from, to)) Classes++;
    }

    private void AddMember(string from, string to, bool method)
    {
        if (from.Length == 0 || to.Length == 0 || from == to) return;

        if (!from.StartsWith("method_", StringComparison.Ordinal) &&
            !from.StartsWith("field_", StringComparison.Ordinal) &&
            !from.StartsWith("comp_", StringComparison.Ordinal)) return;
        if (_map.TryAdd(from, to)) { if (method) Methods++; else Fields++; }
    }

    private static string Short(string internalName)
    {
        int i = internalName.LastIndexOf('/');
        return i < 0 ? internalName : internalName[(i + 1)..];
    }

    public string Humanize(string text)
    {
        if (!Valid || text.Length == 0) return text;
        return Token.Replace(text, m =>
            _map.TryGetValue(m.Value, out var named)
                ? (m.Value.StartsWith("net/minecraft/", StringComparison.Ordinal)
                    ? Short(named)
                    : named)
                : m.Value);
    }

    public string Annotate(string text)
    {
        string h = Humanize(text);
        return h == text ? text : $"{text}   →   {h}";
    }
}
