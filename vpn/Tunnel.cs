using System.Buffers;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using L2 = Nullnium.L2tp;
using V2 = Nullnium.IkeV2;
using IP = Nullnium.IkeV2.Protocol;

namespace Nullnium;

internal interface ITunnel : IAsyncDisposable
{
    IPAddress Address { get; }
    IPAddress[] Dns { get; }
    int Mtu { get; }
    void Send(ReadOnlySpan<byte> packet);
    Task ReceiveAsync(IP.IPacketSink sink, CancellationToken cancel);
    Task MaintainAsync(CancellationToken cancel);
}

internal static class Tunnels
{
    internal static async Task<ITunnel> ConnectAsync(ConnectionSettings settings, CancellationToken cancel)
    {
        settings.Validate();
        IPAddress peer;
        if (!IPAddress.TryParse(settings.EndpointAddress.Length == 0 ? settings.Server : settings.EndpointAddress, out peer!))
        {
            // Only the VPN endpoint bootstrap uses the host resolver.
            var addresses = await System.Net.Dns.GetHostAddressesAsync(settings.Server, AddressFamily.InterNetwork, cancel);
            peer = addresses.FirstOrDefault() ?? throw new IOException("VPN 接続先を解決できません。");
        }
        return settings.Protocol == "ikev2"
            ? await IkeTunnel.OpenAsync(settings, peer, cancel)
            : await L2tpTunnel.OpenAsync(settings, peer, cancel);
    }
}

internal sealed class IkeTunnel(IP.IkeConnection session, int mtu) : ITunnel
{
    private readonly byte[] _workspace = ArrayPool<byte>.Shared.Rent(65536);
    private readonly byte[] _encrypted = ArrayPool<byte>.Shared.Rent(65536);
    private readonly Lock _send = new();
    public IPAddress Address => session.Configuration.Address;
    public IPAddress[] Dns => session.Configuration.Dns;
    public int Mtu => mtu;

    internal static async Task<ITunnel> OpenAsync(ConnectionSettings s, IPAddress endpoint, CancellationToken cancel)
    {
        var p = new V2.VpnProfile
        {
            Name = s.Name, Server = s.Server, Authentication = V2.Authentication.Psk,
            LocalIdentity = s.Identity, LocalIdentityKind = (V2.IdentityKind)s.IdentityKind,
            ServerIdentity = s.ServerIdentity, DhGroup = s.DhGroup, Mtu = s.Mtu,
            DpdSeconds = s.DpdSeconds, ChildRekeySeconds = s.ChildRekeySeconds,
            IkeRekeySeconds = s.IkeRekeySeconds, DefaultRoute = s.DefaultRoute,
            IncludedNetworks = s.IncludedNetworks
        };
        var session = new IP.IkeConnection(p, endpoint, new V2.VpnLog());
        byte[] secret = Encoding.UTF8.GetBytes(s.Psk);
        try
        {
            await session.AuthenticateAsync(secret, cancel);
            if (session.Configuration.Dns.Length == 0) throw new IOException("VPN DNS が配布されませんでした。");
            return new IkeTunnel(session, s.Mtu);
        }
        catch { session.Dispose(); throw; }
        finally { CryptographicOperations.ZeroMemory(secret); }
    }

    public void Send(ReadOnlySpan<byte> packet)
    {
        lock (_send)
        {
            int size = session.Data.Encode(packet, _workspace, _encrypted);
            if (size != 0) session.Transport.SendEsp(_encrypted.AsSpan(0, size));
        }
    }
    public Task ReceiveAsync(IP.IPacketSink sink, CancellationToken cancel) => session.Transport.StartReceiver(session.Data, sink, cancel);
    public Task MaintainAsync(CancellationToken cancel) => session.MaintainAsync(cancel);
    public ValueTask DisposeAsync()
    {
        session.SendDisconnect();
        session.Dispose();
        CryptographicOperations.ZeroMemory(_workspace);
        ArrayPool<byte>.Shared.Return(_workspace);
        ArrayPool<byte>.Shared.Return(_encrypted);
        return ValueTask.CompletedTask;
    }
}

internal sealed class L2tpTunnel(L2.IPppTunnel tunnel, L2.PppSession ppp, L2.Ipv4Link link) : ITunnel
{
    public IPAddress Address => link.Address;
    public IPAddress[] Dns => link.Dns;
    public int Mtu => link.Mtu;
    internal static async Task<ITunnel> OpenAsync(ConnectionSettings s, IPAddress peer, CancellationToken cancel)
    {
        var p = new L2.Profile
        {
            Name = s.Name, Server = s.Server, UserName = s.UserName,
            Tunnel = L2.TunnelKind.L2tpPsk, PppAuth = L2.PppAuth.MschapV2,
            Mtu = s.Mtu, DpdSeconds = s.DpdSeconds, EchoSeconds = s.DpdSeconds,
            DhGroup = (L2.DhGroup)s.DhGroup, IkeIdentity = s.Identity,
            IkeCipher = s.Cipher == "aes256" ? L2.Cipher.Aes256 : L2.Cipher.Aes128,
            EspCipher = s.Cipher == "aes256" ? L2.Cipher.Aes256 : L2.Cipher.Aes128,
            IkeIntegrity = s.Integrity == "sha256" ? L2.Integrity.Sha256 : L2.Integrity.Sha1,
            EspIntegrity = s.Integrity == "sha256" ? L2.Integrity.Sha256 : L2.Integrity.Sha1,
            ChildRekeySeconds = s.ChildRekeySeconds, IkeRekeySeconds = s.IkeRekeySeconds
        };
        var request = new L2.ConnectionRequest(p, new L2.SecretFields(s.Password, s.Psk));
        var tunnel = await L2.L2tpTunnel.ConnectAsync(request, L2.IkeChannel.LocalAddress(peer), peer, _ => { }, cancel);
        try
        {
            var ppp = new L2.PppSession(tunnel, request, _ => { });
            try
            {
                var link = await ppp.NegotiateAsync(cancel);
                if (link.Dns.Length == 0) throw new IOException("VPN DNS が配布されませんでした。");
                return new L2tpTunnel(tunnel, ppp, link);
            }
            catch { ppp.Dispose(); throw; }
        }
        catch { await tunnel.DisposeAsync(); throw; }
    }
    public void Send(ReadOnlySpan<byte> packet) => ppp.SendIpv4(packet);
    public async Task ReceiveAsync(IP.IPacketSink sink, CancellationToken cancel)
    {
        while (!cancel.IsCancellationRequested)
        {
            var packet = await ppp.ReceiveIpv4Async(cancel);
            sink.WritePacket(packet.Span);
        }
    }
    public async Task MaintainAsync(CancellationToken cancel)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(1));
        while (await timer.WaitForNextTickAsync(cancel)) ppp.Tick(Environment.TickCount64);
    }
    public async ValueTask DisposeAsync() { ppp.Dispose(); await tunnel.DisposeAsync(); }
}
