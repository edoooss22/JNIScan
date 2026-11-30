using JniScan.Core;
using JniScan.Report;

namespace JniScan.Analysis;

internal sealed class ScanContext
{
    public required ProcessTarget Target { get; init; }
    public required ScanReport Report { get; init; }

    public List<MemRegion> Regions { get; set; } = new();
    public LoaderModules.Result Loader { get; set; } = new();
    public List<ImageInMemory> Images { get; set; } = new();
    public List<ThreadInfo> Threads { get; set; } = new();

    public JarIndex? Jars { get; set; }
    public MappingIndex Names { get; set; } = new();
    public bool GameIsRemapped { get; set; }

    public VmStructs? Vm { get; set; }
    public JavaMeta? Java { get; set; }
    public JavaHeapIndex? HeapIndex { get; set; }

    public Dictionary<ulong, string> LiveKlasses { get; } = new();
    public HashSet<ulong> LiveMethods { get; } = new();
    public Dictionary<ulong, string> AllKlassObjects { get; } = new();
    public List<VmTable> VmTables { get; set; } = new();
    public VmTable? MainJniTable => VmTables.OrderByDescending(t => t.TotalRefs).FirstOrDefault();
    public List<(ulong Lo, ulong Hi)> CodeCacheBounds { get; } = new();
    public (ulong Lo, ulong Hi) SharedMetaspace { get; set; }
    public HashSet<ulong> CodeCacheAllocations { get; } = new();
    public List<(ulong Address, ulong Size, bool Used)> HeapBlockSizes { get; } = new();
    public List<(string Owner, string Kind, string Name, ulong Obj)> OpenedReflection { get; } = new();
    public List<(ulong Addr, int Tid, string Name, ulong ThreadObj)> LiveJavaThreads { get; } = new();
    public int JniEnvOffset { get; set; } = -1;
    public Dictionary<string, string> Facts { get; } = new(StringComparer.Ordinal);

    public void Fact(string key, string value) => Facts[key] = value;

    public bool InCodeCache(ulong addr)
    {
        foreach (var (lo, hi) in CodeCacheBounds)
            if (addr >= lo && addr < hi) return true;
        return false;
    }

    public bool IsKnownExecAlloc(MemRegion r) => CodeCacheAllocations.Contains(r.AllocationBase);

    public bool IsKnownExecAt(ulong addr)
    {
        var r = RegionAt(addr);
        return r is not null && IsKnownExecAlloc(r);
    }

    private List<MemRegion>? _sortedRegions;

    public MemRegion? RegionAt(ulong addr)
    {
        _sortedRegions ??= Regions.OrderBy(r => r.Base).ToList();
        int lo = 0, hi = _sortedRegions.Count - 1;
        while (lo <= hi)
        {
            int mid = (lo + hi) / 2;
            var r = _sortedRegions[mid];
            if (addr < r.Base) hi = mid - 1;
            else if (addr >= r.End) lo = mid + 1;
            else return r;
        }
        return null;
    }

    private HashSet<ulong>? _heapAllocs;

    public HashSet<ulong> HeapAllocations()
    {
        if (_heapAllocs is not null) return _heapAllocs;
        var res = new HashSet<ulong>();
        foreach (var h in Target.GetProcessHeaps())
        {
            var r = RegionAt(h);
            if (r is not null) res.Add(r.AllocationBase);
        }
        foreach (var g in Regions.Where(r => r.IsPrivate && r.AllocationBase != 0)
                     .GroupBy(r => r.AllocationBase))
        {
            if (res.Contains(g.Key)) continue;
            var first = g.OrderBy(r => r.Base).First();
            if (!first.IsCommitted || first.IsNoAccess || first.IsGuard) continue;
            if (first.Base != g.Key) continue;
            uint sig = Target.ReadU32(g.Key + 0x10);
            if (sig is 0xFFEEFFEE or 0xDDEEDDEE) res.Add(g.Key);
        }
        _heapAllocs = res;
        return res;
    }

    public ImageInMemory? ImageAt(ulong addr)
    {
        foreach (var im in Images)
            if (addr >= im.Base && addr < im.Base + im.Size) return im;
        return null;
    }

    public ImageInMemory? Jvm =>
        Images.FirstOrDefault(i => i.Name.Equals("jvm.dll", StringComparison.OrdinalIgnoreCase));

    public string Describe(ulong addr)
    {
        if (addr == 0) return "NULL";
        var im = ImageAt(addr);
        if (im is not null)
        {
            string sym = im.Exports.ResolveNearest(addr - im.Base, out ulong delta);
            if (sym.Length > 0)
                return delta == 0 ? $"{im.Name}!{sym}" : $"{im.Name}!{sym}+0x{delta:X}";
            return $"{im.Name}+0x{addr - im.Base:X}";
        }
        var r = RegionAt(addr);
        if (r is null) return $"0x{addr:X} <не отображено>";
        string? tag = r.MappedFileDos ?? r.MappedFile;
        if (tag is not null) return $"0x{addr:X} <{r.TypeString} {Path.GetFileName(tag)}+0x{addr - r.Base:X}>";
        return $"0x{addr:X} <{r.TypeString}/{r.ProtectString}, база 0x{r.AllocationBase:X}>";
    }

    public string DescribeShort(ulong addr)
    {
        var im = ImageAt(addr);
        return im is not null ? $"{im.Name}+0x{addr - im.Base:X}" : $"0x{addr:X}";
    }
}
