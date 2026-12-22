using System.Net;
using System.Net.Sockets;
using System.Text.Json.Serialization;

namespace Nullnium.L2tp;

public enum TunnelKind { L2tpPsk, L2tpRsa, Pptp }
public enum IkeMode { Main, Aggressive }
public enum Cipher { Auto, Aes128, Aes256, TripleDes }
public enum Integrity { Auto, Sha1, Sha256, Md5 }
public enum DhGroup { Auto = 0, Modp1024 = 2, Modp2048 = 14 }
public enum PppAuth { MschapV2, Chap, Pap }
public enum ThemeChoice { System, Light, Dark }

public sealed record Profile
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = "";
    public string Server { get; set; } = "";
    public TunnelKind Tunnel { get; set; }
    public string UserName { get; set; } = "";
    public PppAuth PppAuth { get; set; }
    public IkeMode IkeMode { get; set; }
    public string IkeIdentity { get; set; } = "";
    public Cipher IkeCipher { get; set; }
    public Integrity IkeIntegrity { get; set; }
    public DhGroup DhGroup { get; set; }
    public Cipher EspCipher { get; set; }
    public Integrity EspIntegrity { get; set; }
    public string CertificateFile { get; set; } = "";
    public string CertificateThumbprint { get; set; } = "";
    public string ServerCertificatePin { get; set; } = "";
    public int Mtu { get; set; } = 1360;
    public int ChildRekeySeconds { get; set; } = 3300;
    public int IkeRekeySeconds { get; set; } = 25200;
    public int DpdSeconds { get; set; } = 30;
    public int EchoSeconds { get; set; } = 30;
    public bool AutomaticReconnect { get; set; }
    public bool KillSwitch { get; set; }
    public bool DefaultRoute { get; set; }
    public bool UseVpnDns { get; set; } = true;
    public string Routes { get; set; } = "";
    public string Exclusions { get; set; } = "";

    public void Validate()
    {
        if (string.IsNullOrWhiteSpace(Name) || Name.Length > 160)
            throw new ArgumentException("プロファイル名を入力してください（160 文字以内）。");
        if (Uri.CheckHostName(Server) is not (UriHostNameType.Dns or UriHostNameType.IPv4))
            throw new ArgumentException("サーバーの DNS 名か IPv4 アドレスを入力してください。");
        if (string.IsNullOrWhiteSpace(UserName) || System.Text.Encoding.UTF8.GetByteCount(UserName) > 255)
            throw new ArgumentException("PPP のユーザー名を入力してください（UTF-8 で 255 バイト以内）。");
        if (Mtu is < 576 or > 1500 || DpdSeconds is < 0 or > 3600 || EchoSeconds is < 0 or > 3600)
            throw new ArgumentException("MTU、DPD、LCP Echo の値が範囲外です。");
        if (!Enum.IsDefined(Tunnel) || !Enum.IsDefined(IkeMode) || !Enum.IsDefined(PppAuth) ||
            !Enum.IsDefined(IkeCipher) || !Enum.IsDefined(EspCipher) || !Enum.IsDefined(IkeIntegrity) ||
            !Enum.IsDefined(EspIntegrity) || !Enum.IsDefined(DhGroup))
            throw new ArgumentException("プロトコル設定に無効な値があります。");
        if (Tunnel == TunnelKind.Pptp && PppAuth != PppAuth.MschapV2)
            throw new ArgumentException("PPTP の MPPE では MS-CHAPv2 が必要です。");
        if (Tunnel == TunnelKind.L2tpRsa && (CertificateFile.Length == 0) == (CertificateThumbprint.Length == 0))
            throw new ArgumentException("RSA 証明書は PFX ファイルか個人証明書ストアの拇印の一方を指定してください。");
        if (Tunnel == TunnelKind.L2tpRsa && ServerCertificatePin.Length != 0 &&
            (ServerCertificatePin.Length != 64 || ServerCertificatePin.Any(c => !Uri.IsHexDigit(c))))
            throw new ArgumentException("相手証明書の SHA-256 拇印は 64 桁の 16 進数で入力してください。");
        if (KillSwitch && !DefaultRoute)
            throw new ArgumentException("キルスイッチを有効にするには、VPN をデフォルトルートに設定してください。");
        if (Ipv4Prefix.ParseList(Exclusions).Any(prefix => prefix.Length == 0))
            throw new ArgumentException("除外先には 0.0.0.0/0 を指定できません。");
        if (Ipv4Prefix.ParseList(Routes).Any(prefix => prefix.Length == 0))
            throw new ArgumentException("全通信の経路は、デフォルトルートの設定を使用してください。");
    }
}

public readonly record struct Ipv4Prefix(uint Address, byte Length)
{
    public uint Mask => Length == 0 ? 0 : uint.MaxValue << (32 - Length);
    public IPAddress Network => FromUInt32(Address);
    public bool Contains(IPAddress ip) => ip.AddressFamily == AddressFamily.InterNetwork && (ToUInt32(ip) & Mask) == Address;

    public static uint ToUInt32(IPAddress address) =>
        System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(address.GetAddressBytes());

    public static IPAddress FromUInt32(uint address)
    {
        Span<byte> wire = stackalloc byte[4];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(wire, address);
        return new IPAddress(wire);
    }

    public static Ipv4Prefix[] ParseList(string text)
    {
        var parts = text.Split([',', ';', ' ', '\r', '\n', '\t'], StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length > 128) throw new ArgumentException("経路は 128 件まで入力できます。");
        return parts.Select(Parse).Distinct().ToArray();
    }

    public static Ipv4Prefix Parse(string text)
    {
        var parts = text.Split('/');
        byte length = 32;
        if (parts.Length > 2 || !IPAddress.TryParse(parts[0], out IPAddress? address) ||
            address.AddressFamily != AddressFamily.InterNetwork ||
            (parts.Length == 2 && (!byte.TryParse(parts[1], out length) || length > 32)))
            throw new ArgumentException($"IPv4 の CIDR 表記を確認してください。{text}");
        var prefix = new Ipv4Prefix(ToUInt32(address), length);
        return prefix with { Address = prefix.Address & prefix.Mask };
    }
}

public sealed record SecretFields(string Password = "", string Psk = "", string CertificatePassword = "");
public sealed record SavedProfile(Profile Profile, string ProtectedSecrets);
public sealed record AppOptions(bool FirstRun = true, bool Tray = false, bool PreventSleep = false,
    bool LaunchAtSignIn = false, Guid? StartupProfile = null, bool Debug = false, ThemeChoice Theme = ThemeChoice.System);
public sealed record AppData(AppOptions Options, List<SavedProfile> Profiles);

public sealed record ConnectionRequest(Profile Profile, SecretFields Secrets, bool Debug = false);
public sealed record EngineEvent(string Kind, string Message, string? Address = null, string? Dns = null,
    long Uploaded = 0, long Downloaded = 0);

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(AppData))]
[JsonSerializable(typeof(SecretFields))]
[JsonSerializable(typeof(ConnectionRequest))]
[JsonSerializable(typeof(EngineEvent))]
public partial class VpnJson : JsonSerializerContext;
