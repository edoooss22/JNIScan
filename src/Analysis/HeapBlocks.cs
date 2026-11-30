using System.Text;

namespace JniScan.Analysis;

internal static class HeapBlocks
{
    private const uint NtHeapSignature = 0xFFEEFFEE;
    private const uint SegmentHeapSignature = 0xDDEEDDEE;
    private const int SegSignature = 0x10;
    private const int SegHeapOwner = 0x28;
    private const int SegFirstEntry = 0x40;
    private const int SegLastValidEntry = 0x48;
    private const int MaxBlocks = 2_000_000;

    private sealed class Heap
    {
        public ulong Base;
        public uint Signature;
        public ulong Key;
        public int Segments;
        public long Busy, Free;
        public string Problem = "";
    }

    public static void Run(ScanContext ctx)
    {
        var heaps = Find(ctx);
        var sb = new StringBuilder();
        foreach (var h in heaps)
        {
            if (h.Signature == NtHeapSignature) WalkHeap(ctx, h);
            else h.Problem = "сегментная куча — блоки не размечаются";
            sb.AppendLine($"  куча 0x{h.Base:X}: " +
                          (h.Problem.Length > 0 ? h.Problem
                              : $"сегментов {h.Segments}, занятых блоков {h.Busy}, свободных {h.Free}"));
        }
        sb.Insert(0, $"куч в обходе: {heaps.Count}, блоков размечено: {ctx.HeapBlockSizes.Count}\n\n");
        ctx.Report.Section("КУЧИ ПРОЦЕССА: РАЗМЕТКА БЛОКОВ", sb.ToString());
    }

    private static List<Heap> Find(ScanContext ctx)
    {
        var res = new List<Heap>();
        var seen = new HashSet<ulong>();
        foreach (ulong h in ctx.Target.GetProcessHeaps())
        {
            if (!seen.Add(h)) continue;
            uint sig = ctx.Target.ReadU32(h + SegSignature);
            if (sig is NtHeapSignature or SegmentHeapSignature)
                res.Add(new Heap { Base = h, Signature = sig });
        }
        foreach (var r in ctx.Regions)
        {
            if (!r.IsCommitted || r.IsGuard || r.IsNoAccess || !r.IsPrivate) continue;
            if (r.Base != r.AllocationBase || seen.Contains(r.Base)) continue;
            uint sig = ctx.Target.ReadU32(r.Base + SegSignature);
            if (sig != NtHeapSignature) continue;
            if (ctx.Target.ReadU64(r.Base + SegHeapOwner) != r.Base) continue;
            seen.Add(r.Base);
            res.Add(new Heap { Base = r.Base, Signature = sig });
        }
        return res;
    }

    private static void WalkHeap(ScanContext ctx, Heap h)
    {
        var segments = new List<ulong> { h.Base };
        foreach (var r in ctx.Regions)
        {
            if (!r.IsCommitted || !r.IsPrivate || r.IsGuard || r.IsNoAccess) continue;
            if (r.Base == h.Base) continue;
            if (ctx.Target.ReadU32(r.Base + SegSignature) != NtHeapSignature) continue;
            if (ctx.Target.ReadU64(r.Base + SegHeapOwner) != h.Base) continue;
            segments.Add(r.Base);
        }

        bool keyFound = false;
        foreach (ulong seg in segments)
        {
            ulong first = ctx.Target.ReadU64(seg + SegFirstEntry);
            ulong last = ctx.Target.ReadU64(seg + SegLastValidEntry);
            if (first is < 0x10000 or > 0x7FFFFFFFFFFF) continue;
            if (last <= first || last - first > 0x40000000) continue;
            if (!keyFound)
            {
                if (!FindKey(ctx, h, first, last)) continue;
                keyFound = true;
            }
            h.Segments++;
            Walk(ctx, h, first, last, h.Key, true, int.MaxValue);
        }
        if (!keyFound) h.Problem = "ключ шифрования заголовков не подобран — обход не выполнялся";
        else if (h.Segments == 0) h.Problem = "сегментов с корректными границами нет";
    }

    private static bool FindKey(ScanContext ctx, Heap h, ulong first, ulong last)
    {
        int bestOk = 0, bestOff = -1;
        ulong bestKey = 0;
        bool bestNatural = false;
        for (int off = 0; off <= 0x120; off += 8)
        {
            ulong key = off == 0 ? 0 : ctx.Target.ReadU64(h.Base + (ulong)off);
            if (off != 0 && key == 0) continue;
            int ok = Walk(ctx, h, first, last, key, false, 64);
            if (ok == 0 || ok < bestOk) continue;
            bool natural = ok < 64 && EndsOnEmptyHeader(ctx, first, last, key, ok);
            if (ok > bestOk || (ok == bestOk && natural && !bestNatural))
            {
                bestOk = ok; bestOff = off; bestKey = key; bestNatural = natural;
            }
        }
        if (bestOff < 0 || (bestOk < 8 && !bestNatural)) return false;
        h.Key = bestKey;
        return true;
    }

    private static bool EndsOnEmptyHeader(ScanContext ctx, ulong first, ulong last, ulong key, int blocks)
    {
        ulong cur = first;
        for (int i = 0; i < blocks && cur + 16 <= last; i++)
        {
            ulong raw = ctx.Target.ReadU64(cur + 8) ^ key;
            int size = (int)((raw & 0xFFFF) * 16);
            if (size < 16) return false;
            cur += (ulong)size;
        }
        if (cur + 16 > last) return true;
        return ctx.Target.ReadU64(cur + 8) == 0;
    }

    private static int Walk(ScanContext ctx, Heap h, ulong first, ulong last, ulong key, bool record,
        int limit)
    {
        ulong cur = first;
        int ok = 0;
        var hdr = new byte[8];
        while (cur + 16 <= last && ok < limit)
        {
            if (!ctx.Target.TryRead(cur + 8, hdr)) break;
            ulong raw = BitConverter.ToUInt64(hdr, 0) ^ key;
            byte b0 = (byte)raw, b1 = (byte)(raw >> 8), b2 = (byte)(raw >> 16), b3 = (byte)(raw >> 24);
            if ((byte)(b0 ^ b1 ^ b2) != b3) break;
            int size = (int)((raw & 0xFFFF) * 16);
            if (size is < 16 or > 0x1000000) break;
            if (cur + (ulong)size > last) break;
            bool busy = (b2 & 1) != 0;
            ok++;
            if (record)
            {
                if (busy) h.Busy++; else h.Free++;
                if (ctx.HeapBlockSizes.Count < MaxBlocks)
                    ctx.HeapBlockSizes.Add((cur, (ulong)size, busy));
            }
            cur += (ulong)size;
        }
        return ok;
    }
}
