using System.Buffers;
using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Nullnium;

internal sealed class SocksServer : IAsyncDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly SemaphoreSlim _slots = new(256);
    private readonly Lock _gate = new();
    private CancellationTokenSource _generation = new();
    private string _mode = "blocked";
    private int _bridgePort;
    public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

    public SocksServer() => _listener.Start(128);

    public void SetMode(string mode, int bridgePort = 0)
    {
        CancellationTokenSource previous;
        lock (_gate)
        {
            previous = _generation;
            _generation = new();
            _mode = mode;
            _bridgePort = bridgePort;
        }
        previous.Cancel();
        previous.Dispose();
    }

    public async Task RunAsync(CancellationToken cancel)
    {
        try
        {
            while (!cancel.IsCancellationRequested)
            {
                var client = await _listener.AcceptTcpClientAsync(cancel);
                if (!_slots.Wait(0)) { client.Dispose(); continue; }
                string mode;
                int port;
                CancellationToken generation;
                lock (_gate) { mode = _mode; port = _bridgePort; generation = _generation.Token; }
                _ = ServeAsync(client, mode, port, generation, cancel);
            }
        }
        catch (OperationCanceledException) when (cancel.IsCancellationRequested) { }
        catch (SocketException) when (cancel.IsCancellationRequested) { }
    }

    private async Task ServeAsync(TcpClient client, string mode, int bridgePort, CancellationToken generation, CancellationToken lifetime)
    {
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(generation, lifetime);
        using var peer = client;
        using var close = linked.Token.Register(peer.Dispose);
        try
        {
            if (mode == "blocked") return;
            using var remote = new TcpClient(AddressFamily.InterNetwork) { NoDelay = true };
            using var closeRemote = linked.Token.Register(remote.Dispose);
            if (mode == "vpn")
            {
                await remote.ConnectAsync(IPAddress.Loopback, bridgePort, linked.Token);
            }
            else
            {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(linked.Token);
                timeout.CancelAfter(TimeSpan.FromSeconds(30));
                var input = peer.GetStream();
                byte[] header = new byte[4];
                await input.ReadExactlyAsync(header.AsMemory(0, 2), timeout.Token);
                if (header[0] != 5 || header[1] == 0) return;
                byte[] methods = new byte[header[1]];
                await input.ReadExactlyAsync(methods, timeout.Token);
                if (!methods.Contains((byte)0)) { await input.WriteAsync(new byte[] { 5, 255 }, timeout.Token); return; }
                await input.WriteAsync(new byte[] { 5, 0 }, timeout.Token);
                await input.ReadExactlyAsync(header, timeout.Token);
                if (header[0] != 5 || header[2] != 0) return;
                if (header[1] != 1) { await ReplyAsync(input, 7, timeout.Token); return; }
                string host;
                if (header[3] == 1)
                {
                    await input.ReadExactlyAsync(header, timeout.Token);
                    host = new IPAddress(header).ToString();
                }
                else if (header[3] == 3)
                {
                    await input.ReadExactlyAsync(header.AsMemory(0, 1), timeout.Token);
                    if (header[0] == 0) return;
                    byte[] name = new byte[header[0]];
                    await input.ReadExactlyAsync(name, timeout.Token);
                    host = Encoding.ASCII.GetString(name);
                    if (Uri.CheckHostName(host) is not (UriHostNameType.Dns or UriHostNameType.IPv4)) return;
                }
                else { await ReplyAsync(input, 8, timeout.Token); return; }
                await input.ReadExactlyAsync(header.AsMemory(0, 2), timeout.Token);
                int port = BinaryPrimitives.ReadUInt16BigEndian(header);
                if (port == 0) return;
                try { await remote.ConnectAsync(host, port, timeout.Token); }
                catch (SocketException) { await ReplyAsync(input, 4, timeout.Token); return; }
                await ReplyAsync(input, 0, timeout.Token);
            }
            await RelayAsync(peer.GetStream(), remote.GetStream(), linked.Token);
        }
        catch (Exception error) when (error is IOException or SocketException or OperationCanceledException or ObjectDisposedException) { }
        finally { _slots.Release(); }
    }

    private static ValueTask ReplyAsync(Stream stream, byte error, CancellationToken cancel) =>
        stream.WriteAsync(new byte[] { 5, error, 0, 1, 0, 0, 0, 0, 0, 0 }, cancel);

    private static async Task RelayAsync(Stream a, Stream b, CancellationToken cancel)
    {
        using var both = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        var forward = a.CopyToAsync(b, 64 * 1024, both.Token);
        var backward = b.CopyToAsync(a, 64 * 1024, both.Token);
        try { await await Task.WhenAny(forward, backward); }
        finally
        {
            await both.CancelAsync();
            try { await Task.WhenAll(forward, backward); } catch (OperationCanceledException) { }
        }
    }

    public ValueTask DisposeAsync()
    {
        _listener.Stop();
        SetMode("blocked");
        _generation.Dispose();
        return ValueTask.CompletedTask;
    }
}
