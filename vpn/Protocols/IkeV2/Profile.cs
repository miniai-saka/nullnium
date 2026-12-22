using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Serialization;

namespace Nullnium.IkeV2;

public enum Authentication { Psk, EapMschapV2, Certificate }
public enum IdentityKind : byte { IPv4 = 1, Fqdn = 2, Email = 3, Subject = 9, KeyId = 11 }
public enum CertificateSource { File, CurrentUser, LocalMachine }
public enum Appearance { System, Light, Dark }

public sealed record VpnProfile
{
    public Guid Id { get; init; } = Guid.NewGuid();
    public string Name { get; init; } = "";
    public string Server { get; init; } = "";
    public string EndpointAddress { get; init; } = "";
    public Authentication Authentication { get; init; }
    public IdentityKind LocalIdentityKind { get; init; } = IdentityKind.Fqdn;
    public string LocalIdentity { get; init; } = "";
    public string ServerIdentity { get; init; } = "";
    public string UserName { get; init; } = "";
    public string ProtectedSecret { get; init; } = "";
    public CertificateSource CertificateSource { get; init; }
    public string ClientCertificate { get; init; } = "";
    public string CertificateKeyFile { get; init; } = "";
    public string TrustedCaFile { get; init; } = "";
    public int Mtu { get; init; } = 1360;
    public int DpdSeconds { get; init; } = 30;
    public int ChildRekeySeconds { get; init; } = 3300;
    public int IkeRekeySeconds { get; init; } = 25200;
    public int DhGroup { get; init; } = 14;
    public bool ChildPfs { get; init; }
    public bool AutoReconnect { get; init; }
    public bool AutoConnectAtStartup { get; init; }
    public bool KillSwitch { get; init; }
    public bool DefaultRoute { get; init; }
    public bool TunnelDns { get; init; } = true;
    public bool ProtectDns { get; init; } = true;
    public bool Mobike { get; init; }
    public string IncludedNetworks { get; init; } = "";
    public string ExcludedNetworks { get; init; } = "";

    public void Validate(bool probe = false)
    {
        if (string.IsNullOrWhiteSpace(Name) || !IsHost(Server))
            throw new ArgumentException("プロファイル名と接続先のホスト名または IPv4 アドレスを入力してください。");
        if (!Enum.IsDefined(Authentication) || !Enum.IsDefined(LocalIdentityKind) || !Enum.IsDefined(CertificateSource))
            throw new ArgumentException("認証方式または ID の種類を確認してください。");
        if (EndpointAddress.Length != 0 && !IpNumbers.TryIPv4(EndpointAddress, out _))
            throw new ArgumentException("接続先の固定アドレスは IPv4 で指定してください。");
        if (ServerIdentity.Length != 0 && !IsHost(ServerIdentity))
            throw new ArgumentException("サーバー ID は DNS 名または IPv4 アドレスで指定してください。");
        if (Mtu is < 576 or > 1400 || DpdSeconds is < 5 or > 600 ||
            ChildRekeySeconds is < 60 or > 86400 || IkeRekeySeconds is < 300 or > 604800 ||
            DhGroup is not (14 or 19 or 20))
            throw new ArgumentException("MTU、監視間隔、リキー間隔または DH グループが範囲外です。");
        if (Authentication == Authentication.EapMschapV2 && string.IsNullOrWhiteSpace(UserName))
            throw new ArgumentException("EAP のユーザー名を入力してください。");
        if (Authentication == Authentication.Certificate && string.IsNullOrWhiteSpace(ClientCertificate))
            throw new ArgumentException("クライアント証明書のファイルまたは拇印を入力してください。");
        if (LocalIdentityKind == IdentityKind.Subject && Authentication != Authentication.Certificate)
            throw new ArgumentException("証明書の主体名を ID にするには証明書認証を選んでください。");
        if (LocalIdentityKind != IdentityKind.Subject && string.IsNullOrWhiteSpace(LocalIdentity) &&
            Authentication != Authentication.EapMschapV2)
            throw new ArgumentException("ローカル ID を入力してください。");
        if (LocalIdentityKind == IdentityKind.IPv4 && !IpNumbers.TryIPv4(LocalIdentity, out _))
            throw new ArgumentException("ローカル ID は IPv4 アドレスで指定してください。");
        if (Encoding.UTF8.GetByteCount(LocalIdentity) > 512 || Encoding.UTF8.GetByteCount(UserName) > 256)
            throw new ArgumentException("ID またはユーザー名が長すぎます。");
        var include = IpPrefix.ParseList(IncludedNetworks);
        _ = IpPrefix.ParseList(ExcludedNetworks);
        if (!probe && !DefaultRoute && include.Count == 0)
            throw new ArgumentException("既定経路を使わない場合はトンネルに送る IPv4 ネットワークを入力してください。");
        if (!probe && KillSwitch && (!DefaultRoute ||
            (EndpointAddress.Length == 0 && !IpNumbers.TryIPv4(Server, out _))))
            throw new ArgumentException("キルスイッチには既定経路と接続先の固定 IPv4 アドレスが必要です。");
    }

    private static bool IsHost(string value) =>
        IpNumbers.TryIPv4(value, out _) || Uri.CheckHostName(value) == UriHostNameType.Dns;
}

public sealed record AppSettings
{
    public bool ConfirmedFirstRun { get; init; }
    public bool Tray { get; init; }
    public bool PreventSleep { get; init; }
    public bool DebugLog { get; init; }
    public Appearance Appearance { get; init; }
}

public sealed record ProfileDocument
{
    public AppSettings Settings { get; init; } = new();
    public List<VpnProfile> Profiles { get; init; } = [];
}

[JsonSerializable(typeof(ProfileDocument))]
internal sealed partial class ProfileJsonContext : JsonSerializerContext;

internal static class IpNumbers
{
    public static uint ToUInt32(IPAddress address)
    {
        Span<byte> bytes = stackalloc byte[4];
        if (!address.TryWriteBytes(bytes, out int written) || written != 4)
            throw new ArgumentException("IPv4 アドレスが必要です。");
        return BinaryPrimitives.ReadUInt32BigEndian(bytes);
    }

    public static IPAddress ToAddress(uint address)
    {
        Span<byte> bytes = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, address);
        return new IPAddress(bytes);
    }

    public static bool TryIPv4(string text, out IPAddress address)
    {
        if (IPAddress.TryParse(text, out var value) && value.AddressFamily == AddressFamily.InterNetwork)
        {
            address = value;
            return true;
        }

        address = IPAddress.None;
        return false;
    }

    public static byte PrefixLength(uint mask)
    {
        int bits = System.Numerics.BitOperations.LeadingZeroCount(~mask);
        if (mask != Mask(bits))
            throw new FormatException("連続していない IPv4 ネットマスクです。");
        return (byte)bits;
    }

    public static uint Mask(int bits) => bits == 0 ? 0 : uint.MaxValue << (32 - bits);
}

internal readonly record struct IpPrefix(uint Network, byte Length)
{
    public uint Last => Network | ~IpNumbers.Mask(Length);
    public bool Contains(uint ip) => ip >= Network && ip <= Last;
    public override string ToString() => $"{IpNumbers.ToAddress(Network)}/{Length}";

    public static List<IpPrefix> ParseList(string text)
    {
        var list = new List<IpPrefix>();
        foreach (string word in text.Split([',', ';', ' ', '\r', '\n', '\t'], StringSplitOptions.RemoveEmptyEntries))
        {
            string[] parts = word.Split('/');
            byte length = 32;
            if (parts.Length > 2 || !IpNumbers.TryIPv4(parts[0], out var ip) ||
                (parts.Length == 2 && (!byte.TryParse(parts[1], out length) || length > 32)))
                throw new FormatException($"IPv4 ネットワークの表記を確認してください ({word})。");
            list.Add(new(IpNumbers.ToUInt32(ip) & IpNumbers.Mask(length), length));
            if (list.Count > 128)
                throw new ArgumentException("各ネットワーク一覧の上限は 128 件です。");
        }
        return list;
    }

    public static IEnumerable<IpPrefix> Cover(uint first, uint last)
    {
        ulong next = first;
        while (next <= last)
        {
            int bits = Math.Min(System.Numerics.BitOperations.TrailingZeroCount((uint)next),
                System.Numerics.BitOperations.Log2(last - next + 1));
            yield return new((uint)next, (byte)(32 - bits));
            next += 1UL << bits;
        }
    }
}
