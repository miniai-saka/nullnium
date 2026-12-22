using System.Net;
using System.Net.Sockets;
using System.Text.Json.Serialization;

namespace Nullnium;

internal sealed record ConnectionSettings
{
    public string Id { get; init; } = "";
    public string Name { get; init; } = "";
    public string Protocol { get; init; } = "ikev2";
    public string Server { get; init; } = "";
    public string EndpointAddress { get; init; } = "";
    public string Identity { get; init; } = "";
    public int IdentityKind { get; init; } = 2;
    public string ServerIdentity { get; init; } = "";
    public string UserName { get; init; } = "";
    public string Password { get; init; } = "";
    public string Psk { get; init; } = "";
    public string Cipher { get; init; } = "aes128";
    public string Integrity { get; init; } = "sha1";
    public int DhGroup { get; init; } = 14;
    public int Mtu { get; init; } = 1360;
    public int DpdSeconds { get; init; } = 30;
    public int ChildRekeySeconds { get; init; } = 3300;
    public int IkeRekeySeconds { get; init; } = 25200;
    public bool AutoReconnect { get; init; } = true;
    public bool KillSwitch { get; init; } = true;
    public bool AlwaysOn { get; init; }
    public bool Startup { get; init; }
    public bool DefaultRoute { get; init; } = true;
    public string IncludedNetworks { get; init; } = "";

    public void Validate()
    {
        if (Id.Length is < 1 or > 64 || Name.Length is < 1 or > 160 ||
            Protocol is not ("ikev2" or "l2tp") ||
            Uri.CheckHostName(Server) is not (UriHostNameType.Dns or UriHostNameType.IPv4) ||
            (EndpointAddress.Length != 0 && (!IPAddress.TryParse(EndpointAddress, out var ip) || ip.AddressFamily != AddressFamily.InterNetwork)))
            throw new ArgumentException("接続先またはプロファイルが無効です。");
        if (Mtu is < 576 or > 1400 || DpdSeconds is < 5 or > 600 ||
            ChildRekeySeconds is < 60 or > 86400 || IkeRekeySeconds is < 300 or > 604800 ||
            DhGroup is not (2 or 14 or 19 or 20) || IdentityKind is not (1 or 2 or 3 or 11) ||
            Psk.Length is < 1 or > 1024 || Password.Length > 1024 ||
            Cipher is not ("aes128" or "aes256") || Integrity is not ("sha1" or "sha256"))
            throw new ArgumentException("暗号方式、認証情報、MTU または時間設定が無効です。");
        if (Protocol == "l2tp" && (UserName.Length == 0 || DhGroup is not (2 or 14)))
            throw new ArgumentException("L2TP のユーザー名と DH グループを確認してください。");
        if (Protocol == "ikev2" && (Identity.Length == 0 || DhGroup == 2))
            throw new ArgumentException("IKEv2 の IPSec ID と DH グループを確認してください。");
        _ = IkeV2.IpPrefix.ParseList(IncludedNetworks);
        if (!DefaultRoute && IncludedNetworks.Length == 0)
            throw new ArgumentException("VPN 内の既定ルートを無効にする場合は許可するネットワークが必要です。");
    }
}

internal sealed record Command(string Action, ConnectionSettings? Profile = null, bool Block = true);
internal sealed record Status(string State, string ProfileId = "", int Port = 0, string Error = "");

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(Command))]
[JsonSerializable(typeof(Status))]
[JsonSerializable(typeof(ConnectionSettings))]
internal partial class ControlJson : JsonSerializerContext;
