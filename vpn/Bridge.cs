using System.Buffers;
using System.Buffers.Binary;
using System.Diagnostics;
using System.Text.Json;
using System.Threading.Channels;

namespace Nullnium;

internal sealed class Bridge : IkeV2.Protocol.IPacketSink, IAsyncDisposable
{
    private readonly Process _process;
    private readonly Channel<(byte[] Buffer, int Size)> _input = Channel.CreateBounded<(byte[], int)>(
        new BoundedChannelOptions(256) { SingleReader = true, SingleWriter = true, FullMode = BoundedChannelFullMode.Wait });
    private Bridge(Process process) => _process = process;
    public int Port { get; private set; }

    public static async Task<Bridge> StartAsync(ITunnel tunnel, ConnectionSettings settings, CancellationToken cancel)
    {
        string name = OperatingSystem.IsWindows() ? "nullnium-netstack.exe" : "nullnium-netstack";
        var start = new ProcessStartInfo(Path.Combine(AppContext.BaseDirectory, name))
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true,
            RedirectStandardOutput = true, RedirectStandardError = true
        };
        foreach (string arg in new[] { "-ip", tunnel.Address.ToString(), "-dns", string.Join(",", tunnel.Dns.Select(ip => ip.ToString())),
            "-mtu", tunnel.Mtu.ToString(System.Globalization.CultureInfo.InvariantCulture),
            "-full-route", settings.DefaultRoute ? "true" : "false", "-routes", settings.IncludedNetworks }) start.ArgumentList.Add(arg);
        if (Environment.GetEnvironmentVariable("NULLNIUM_LOCAL_DIAGNOSTICS") == "1" &&
            Environment.GetEnvironmentVariable("NULLNIUM_LOCAL_ICMP_TARGET") is { Length: > 0 } target)
        { start.ArgumentList.Add("-probe-target"); start.ArgumentList.Add(target); }
        var process = Process.Start(start) ?? throw new IOException("TCP/IP スタックを起動できません。");
        var bridge = new Bridge(process);
        _ = ReadDiagnosticsAsync(process, cancel);
        try
        {
            byte[] ready = new byte[1024];
            int length = await ReadFrameAsync(process.StandardOutput.BaseStream, ready, new byte[4], cancel);
            using var document = JsonDocument.Parse(ready.AsMemory(0, length));
            bridge.Port = document.RootElement.GetProperty("port").GetInt32();
            if (bridge.Port is < 1 or > 65535) throw new IOException("SOCKS ポートが無効です。");
            return bridge;
        }
        catch { await bridge.DisposeAsync(); throw; }
    }

    public bool WritePacket(ReadOnlySpan<byte> packet)
    {
        byte[] rented = ArrayPool<byte>.Shared.Rent(packet.Length);
        packet.CopyTo(rented);
        if (_input.Writer.TryWrite((rented, packet.Length))) return true;
        ArrayPool<byte>.Shared.Return(rented);
        return false;
    }

    public async Task PumpAsync(ITunnel tunnel, CancellationToken cancel)
    {
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        var inbound = ToStackAsync(lifetime.Token);
        var outbound = FromStackAsync(tunnel, lifetime.Token);
        try { await await Task.WhenAny(inbound, outbound); }
        finally
        {
            await lifetime.CancelAsync();
            try { await Task.WhenAll(inbound, outbound); } catch (OperationCanceledException) { }
        }
    }
    private async Task ToStackAsync(CancellationToken cancel)
    {
        byte[] header = new byte[4];
        var pipe = _process.StandardInput.BaseStream;
        await foreach (var packet in _input.Reader.ReadAllAsync(cancel))
        {
            try
            {
                BinaryPrimitives.WriteInt32BigEndian(header, packet.Size);
                await pipe.WriteAsync(header, cancel);
                await pipe.WriteAsync(packet.Buffer.AsMemory(0, packet.Size), cancel);
            }
            finally { ArrayPool<byte>.Shared.Return(packet.Buffer); }
        }
    }
    private async Task FromStackAsync(ITunnel tunnel, CancellationToken cancel)
    {
        byte[] packet = ArrayPool<byte>.Shared.Rent(65536);
        byte[] header = new byte[4];
        try
        {
            while (!cancel.IsCancellationRequested)
            {
                int size = await ReadFrameAsync(_process.StandardOutput.BaseStream, packet, header, cancel);
                if (size < 20 || packet[0] >> 4 != 4) throw new IOException("内部パケット形式が無効です。");
                tunnel.Send(packet.AsSpan(0, size));
            }
        }
        finally { ArrayPool<byte>.Shared.Return(packet); }
    }
    private static async Task<int> ReadFrameAsync(Stream stream, byte[] buffer, byte[] header, CancellationToken cancel)
    {
        await stream.ReadExactlyAsync(header, cancel);
        int size = BinaryPrimitives.ReadInt32BigEndian(header);
        if (size < 1 || size > buffer.Length) throw new IOException("フレーム長が無効です。");
        await stream.ReadExactlyAsync(buffer.AsMemory(0, size), cancel);
        return size;
    }
    private static async Task ReadDiagnosticsAsync(Process process, CancellationToken cancel)
    {
        try
        {
            while (await process.StandardError.ReadLineAsync(cancel) is { } line)
                if (Environment.GetEnvironmentVariable("NULLNIUM_LOCAL_DIAGNOSTICS") == "1") Console.Error.WriteLine(line);
        }
        catch (OperationCanceledException) { }
    }
    public async ValueTask DisposeAsync()
    {
        _input.Writer.TryComplete();
        if (!_process.HasExited) _process.Kill(entireProcessTree: true);
        await _process.WaitForExitAsync();
        while (_input.Reader.TryRead(out var packet)) ArrayPool<byte>.Shared.Return(packet.Buffer);
        _process.Dispose();
    }
}
