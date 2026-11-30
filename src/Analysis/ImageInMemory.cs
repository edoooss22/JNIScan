using JniScan.Core;

namespace JniScan.Analysis;

internal sealed class ImageInMemory
{
    public ulong Base;
    public uint Size;
    public string Name = "";
    public string Path = "";
    public LdrModule? Ldr;
    public string MapKind = "?";
    public PeInfo Pe = new();
    public ExportTable Exports => Pe.Exports;

    private Native.SignatureResult? _signature;
    private readonly object _lock = new();

    public Native.SignatureResult Signature
    {
        get
        {
            lock (_lock)
            {
                if (_signature is not null) return _signature;
                _signature = new Native.SignatureResult();
                if (Path.Length > 0 && File.Exists(Path))
                    try { _signature = Native.Authenticode.Verify(Path); } catch { }
                return _signature;
            }
        }
    }

    public ulong End => Base + Size;

    public string SignatureStatusString => Signature.Describe();

    public bool SignatureValid => Signature.Valid;

    public string SignatureShort => Signature.Status switch
    {
        -1 => "-",
        0 => Signature.Method == "каталог" ? "OK (каталог)" : "OK",
        unchecked((int)0x800B0100) => "не подписан",
        unchecked((int)0x80096010) => "ПОДПИСЬ БИТА",
        _ => $"0x{Signature.Status:X8}",
    };

    public override string ToString() => $"{Base:X16}+{Size:X8} {Name}";
}

internal static class Images
{
    public static void Build(ScanContext ctx)
    {
        var t = ctx.Target;
        var byBase = new Dictionary<ulong, ImageInMemory>();

        foreach (var m in ctx.Loader.Modules)
        {
            byBase[m.DllBase] = new ImageInMemory
            {
                Base = m.DllBase,
                Size = m.SizeOfImage,
                Name = m.BaseDllName.Length > 0 ? m.BaseDllName : $"base_{m.DllBase:X}",
                Path = m.FullDllName,
                Ldr = m,
            };
        }

        foreach (var g in ctx.Regions.Where(r => r.IsImage && r.AllocationBase != 0)
                     .GroupBy(r => r.AllocationBase))
        {
            if (!byBase.TryGetValue(g.Key, out var im))
            {
                string? file = g.Select(x => x.MappedFileDos ?? x.MappedFile)
                    .FirstOrDefault(x => x is not null);
                im = new ImageInMemory
                {
                    Base = g.Key,
                    Size = (uint)g.Sum(x => (long)x.Size),
                    Name = file is null ? $"image_{g.Key:X}" : System.IO.Path.GetFileName(file),
                    Path = file ?? "",
                };
                byBase[g.Key] = im;
            }
            im.MapKind = "IMAGE";
        }

        foreach (var r in ctx.Regions)
        {
            if (!r.IsCommitted || r.IsImage || r.Base != r.AllocationBase || r.Size < 0x1000) continue;
            if (byBase.ContainsKey(r.Base)) continue;
            if (r.IsMapped && (r.MappedFile is not null || r.MappedFileDos is not null)) continue;
            if (!LooksLikePe(t, r.Base)) continue;
            byBase[r.Base] = new ImageInMemory
            {
                Base = r.Base,
                Name = $"manualmap_{r.Base:X}",
                MapKind = r.IsPrivate ? "PRIVATE" : "PAGEFILE",
            };
        }

        foreach (var im in byBase.Values)
        {
            var rdr = new RemoteImageReader(t, im.Base, im.Size);
            im.Pe = PeParser.Parse(rdr);
            if (im.Size == 0 && im.Pe.Valid) im.Size = im.Pe.SizeOfImage;
            if (im.MapKind == "?") im.MapKind = ctx.RegionAt(im.Base)?.TypeString ?? "?";
        }

        ctx.Images = byBase.Values.OrderBy(x => x.Base).ToList();

        var sb = new System.Text.StringBuilder();
        sb.AppendLine($"{"БАЗА",-18} {"РАЗМЕР",-10} {"ВИД",-9} {"ЗАГР.",-6} МОДУЛЬ");
        sb.AppendLine(new string('-', 120));
        foreach (var im in ctx.Images)
            sb.AppendLine($"0x{im.Base:X16} 0x{im.Size,-8:X} {im.MapKind,-9} " +
                          $"{(im.Ldr is null ? "НЕТ" : "да"),-6} {im.Name}  {im.Path}");
        ctx.Report.Section("МОДУЛИ", sb.ToString());
    }

    private static bool LooksLikePe(ProcessTarget t, ulong addr)
    {
        Span<byte> b = stackalloc byte[2];
        if (!t.TryRead(addr, b) || b[0] != 'M' || b[1] != 'Z') return false;
        uint lfanew = t.ReadU32(addr + 0x3C);
        if (lfanew is 0 or > 0x1000) return false;
        return t.ReadU32(addr + lfanew) == 0x00004550;
    }
}
