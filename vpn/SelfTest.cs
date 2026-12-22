using System.Net;
using System.Net.Sockets;

namespace Nullnium;

internal static class SelfTest
{
    public static async Task<int> RunAsync()
    {
        var profile = System.Text.Json.JsonSerializer.Deserialize("{}", ControlJson.Default.ConnectionSettings)!;
        if (profile.EndpointAddress != "" || profile.Password != "" || profile.Mtu != 1360)
            throw new Exception("JSON defaults were not preserved");
        using var cancel = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await using var server = new SocksServer();
        Task accept = server.RunAsync(cancel.Token);
        using var blocked = new TcpClient();
        await blocked.ConnectAsync(IPAddress.Loopback, server.Port, cancel.Token);
        if (await blocked.GetStream().ReadAsync(new byte[1], cancel.Token) != 0) throw new Exception("fail-closed check failed");
        server.SetMode("direct");
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, server.Port, cancel.Token);
        var stream = client.GetStream();
        await stream.WriteAsync(new byte[] { 5, 1, 0 }, cancel.Token);
        byte[] reply = new byte[10];
        await stream.ReadExactlyAsync(reply.AsMemory(0, 2), cancel.Token);
        if (reply[1] != 0) throw new Exception("SOCKS greeting failed");
        await stream.WriteAsync(new byte[] { 5, 3, 0, 1 }, cancel.Token);
        await stream.ReadExactlyAsync(reply, cancel.Token);
        if (reply[1] != 7) throw new Exception("UDP was accepted");
        await cancel.CancelAsync();
        await accept;
        Console.WriteLine("SOCKS fail-closed and UDP rejection passed");
        return 0;
    }
}
