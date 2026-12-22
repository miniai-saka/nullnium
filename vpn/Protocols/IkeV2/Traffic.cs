using System.Net;

namespace Nullnium.IkeV2.Protocol;

internal readonly record struct Selector(uint First, uint Last, byte Protocol, ushort FirstPort, ushort LastPort)
{
    public static Selector Any => new(0, uint.MaxValue, 0, 0, ushort.MaxValue);

    public bool UnrestrictedPorts => FirstPort == 0 && LastPort == ushort.MaxValue;
    public bool Contains(uint address) => address >= First && address <= Last;
    public bool Allows(uint address, byte protocol, ushort port, bool available) =>
        Contains(address) && (Protocol == 0 || Protocol == protocol) &&
        (UnrestrictedPorts || (available && port >= FirstPort && port <= LastPort));

    public bool Covers(Selector other) => First <= other.First && Last >= other.Last &&
        (Protocol == 0 || Protocol == other.Protocol) && FirstPort <= other.FirstPort && LastPort >= other.LastPort;

    public static Payload Encode(PayloadType type, Selector[] selectors)
    {
        var data = new byte[4 + 16 * selectors.Length];
        data[0] = checked((byte)selectors.Length);
        var span = data.AsSpan(4);
        foreach (var selector in selectors)
        {
            span[0] = 7;
            span[1] = selector.Protocol;
            Wire.Put(span[2..], (ushort)16);
            Wire.Put(span[4..], selector.FirstPort);
            Wire.Put(span[6..], selector.LastPort);
            Wire.Put(span[8..], selector.First);
            Wire.Put(span[12..], selector.Last);
            span = span[16..];
        }
        return new(type, data);
    }

    public static Selector[] Read(List<Payload> items, PayloadType type)
    {
        var data = Payload.Get(items, type).Span;
        Wire.Require(data.Length >= 4 && data[0] is > 0 and <= 128, "TS ヘッダーが無効です。");
        int count = data[0];
        data = data[4..];
        List<Selector> result = [];
        for (int i = 0; i < count; i++)
        {
            Wire.Require(data.Length >= 4, "TS 要素が短すぎます。");
            int len = Wire.U16(data[2..]);
            Wire.Require(len >= 4 && len <= data.Length, "TS 要素長が無効です。");
            if (data[0] == 7)
            {
                Wire.Require(len == 16, "IPv4 TS の長さが無効です。");
                var ts = new Selector(Wire.U32(data[8..]), Wire.U32(data[12..]), data[1],
                    Wire.U16(data[4..]), Wire.U16(data[6..]));
                Wire.Require(ts.First <= ts.Last && ts.FirstPort <= ts.LastPort &&
                    (ts.Protocol != 0 || ts.UnrestrictedPorts), "TS の範囲が無効です。");
                result.Add(ts);
            }
            data = data[len..];
        }
        Wire.Require(data.IsEmpty && result.Count > 0, "利用可能な IPv4 TS がありません。");
        return [..result];
    }

    public static void VerifyNarrowing(Selector[] actual, Selector[] offered)
    {
        Wire.Require(actual.All(ts => offered.Any(o => o.Covers(ts))), "応答側が提示範囲外の TS を指定しました。");
    }
}

internal sealed record TunnelConfiguration(IPAddress Address, byte Prefix, IPAddress[] Dns)
{
    public static Payload Request() => new(PayloadType.Configuration,
        new byte[] { 1, 0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0 });

    public static TunnelConfiguration Read(List<Payload> response)
    {
        var data = Payload.Get(response, PayloadType.Configuration).Span;
        Wire.Require(data.Length >= 4 && data[0] == 2, "CFG_REPLY が無効です。");
        data = data[4..];
        uint? address = null;
        byte? prefix = null;
        List<IPAddress> dns = [];
        while (!data.IsEmpty)
        {
            Wire.Require(data.Length >= 4, "CP 属性の長さが無効です。");
            int type = Wire.U16(data) & 0x7fff;
            int len = Wire.U16(data[2..]);
            Wire.Require(len <= data.Length - 4, "CP 属性の長さが無効です。");
            if (type is >= 1 and <= 3 && len == 4)
            {
                uint value = Wire.U32(data[4..]);
                switch (type)
                {
                    case 1:
                        Wire.Require(address is null, "CP に IPv4 が複数含まれています。");
                        address = value;
                        break;
                    case 2:
                        Wire.Require(prefix is null, "CP にネットマスクが複数含まれています。");
                        prefix = IpNumbers.PrefixLength(value);
                        break;
                    case 3 when Usable(value) && dns.Count < 8:
                        var ip = IpNumbers.ToAddress(value);
                        if (!dns.Contains(ip))
                            dns.Add(ip);
                        break;
                }
            }
            data = data[(len + 4)..];
        }
        Wire.Require(address is uint ip4 && Usable(ip4), "サーバーから有効な内部 IPv4 アドレスを取得できませんでした。");
        return new(IpNumbers.ToAddress(address!.Value), prefix ?? 32, [..dns]);
    }

    private static bool Usable(uint address) => address >> 24 is > 0 and < 224 and not 127;
}

internal static class RoutePlan
{
    public static List<IpPrefix> Create(VpnProfile profile, TunnelConfiguration config, Selector[] remote, uint endpoint)
    {
        List<IpPrefix> include = profile.DefaultRoute ? [new(0, 0)] : IpPrefix.ParseList(profile.IncludedNetworks);
        List<IpPrefix> skip = IpPrefix.ParseList(profile.ExcludedNetworks);
        skip.AddRange([new(endpoint, 32), new(IpNumbers.ToUInt32(config.Address), 32),
            new(0x7f000000, 8), new(0xe0000000, 3)]);
        var requested = include.Select(p => (p.Network, p.Last));
        var direct = skip.Select(p => (p.Network, p.Last));
        var covered = remote.Select(s => (s.First, s.Last));
        var fullCoverage = remote.Where(s => s.Protocol == 0 && s.UnrestrictedPorts)
            .Select(s => (s.First, s.Last));
        if (profile.DefaultRoute && Subtract(Subtract(requested, direct), fullCoverage).Any())
            throw new IkeException("対向のトラフィックセレクターが IPv4 の既定経路をカバーしていません。");

        var intervals = Subtract(requested, direct);
        var matching = from a in intervals
                       from b in covered
                       let first = Math.Max(a.First, b.First)
                       let last = Math.Min(a.Last, b.Last)
                       where first <= last
                       select (first, last);
        var routes = Merge(matching).SelectMany(r => IpPrefix.Cover(r.First, r.Last)).ToList();
        if (routes.Count == 0 || routes.Count > 512)
            throw new IkeException("利用可能なトンネル経路がありません。経路設定と対向の TS を確認してください。");
        return routes;
    }

    private static List<(uint First, uint Last)> Subtract(IEnumerable<(uint First, uint Last)> source,
        IEnumerable<(uint First, uint Last)> exclusions)
    {
        List<(uint First, uint Last)> result = Merge(source);
        foreach (var excluded in Merge(exclusions))
        {
            List<(uint First, uint Last)> next = [];
            foreach (var range in result)
            {
                if (excluded.Last < range.First || excluded.First > range.Last)
                    next.Add(range);
                else
                {
                    if (range.First < excluded.First)
                        next.Add((range.First, excluded.First - 1));
                    if (excluded.Last < range.Last)
                        next.Add((excluded.Last + 1, range.Last));
                }
            }
            result = next;
        }
        return result;
    }

    private static List<(uint First, uint Last)> Merge(IEnumerable<(uint First, uint Last)> ranges)
    {
        List<(uint First, uint Last)> result = [];
        foreach (var r in ranges.OrderBy(r => r.First))
        {
            if (result.Count != 0 && r.First <= (ulong)result[^1].Last + 1)
                result[^1] = (result[^1].First, Math.Max(result[^1].Last, r.Last));
            else
                result.Add(r);
        }
        return result;
    }
}

internal readonly record struct InnerPacket(uint Source, uint Destination, byte Protocol,
    ushort SourcePort, ushort DestinationPort, bool PortsAvailable)
{
    public static bool TryRead(ReadOnlySpan<byte> bytes, out InnerPacket packet, bool quoted = false)
    {
        packet = default;
        if (bytes.Length < 20 || bytes[0] >> 4 != 4)
            return false;
        int header = (bytes[0] & 15) * 4;
        int declared = Wire.U16(bytes[2..]);
        if (header < 20 || header > bytes.Length || header > declared || (!quoted && declared != bytes.Length))
            return false;
        byte protocol = bytes[9];
        var transport = bytes[header..Math.Min(declared, bytes.Length)];
        bool firstFragment = (Wire.U16(bytes[6..]) & 0x1fff) == 0;
        ushort source = 0, destination = 0;
        bool ports = false;
        if (firstFragment && protocol is 6 or 17 or 132 && transport.Length >= 4)
        {
            source = Wire.U16(transport);
            destination = Wire.U16(transport[2..]);
            ports = true;
        }
        else if (firstFragment && protocol == 1 && transport.Length >= 2)
        {
            source = destination = Wire.U16(transport);
            ports = true;
        }
        packet = new(Wire.U32(bytes[12..]), Wire.U32(bytes[16..]), protocol, source, destination, ports);
        return true;
    }

    public bool AllowedThroughSa(ReadOnlySpan<byte> bytes, Selector[] from, Selector[] to)
    {
        if (Protocol == 1 && (Wire.U16(bytes[6..]) & 0x1fff) == 0)
        {
            var icmp = bytes[(4 * (bytes[0] & 15))..];
            if (icmp.Length >= 2)
            {
                // Redirects can modify the operating system's routes.
                if (icmp[0] is 4 or 5)
                    return false;
                if (icmp[0] is 3 or 11 or 12)
                {
                    // RFC 4301 §6.2. Router-generated errors use the quoted flow to match the SA.
                    return icmp.Length >= 36 && TryRead(icmp[8..], out var trigger, quoted: true) &&
                        trigger.Source == Destination && trigger.Allowed(to, from);
                }
            }
        }
        return Allowed(from, to);
    }

    public bool Allowed(Selector[] from, Selector[] to)
    {
        bool sourceOk = false;
        foreach (var ts in from)
            if (ts.Allows(Source, Protocol, SourcePort, PortsAvailable))
            {
                sourceOk = true;
                break;
            }
        if (!sourceOk)
            return false;
        foreach (var ts in to)
            if (ts.Allows(Destination, Protocol, DestinationPort, PortsAvailable))
                return true;
        return false;
    }
}
