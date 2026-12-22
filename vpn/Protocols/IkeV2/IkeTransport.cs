using System.Buffers;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Threading.Channels;

namespace Nullnium.IkeV2.Protocol;

internal interface IPacketSink
{
    bool WritePacket(ReadOnlySpan<byte> packet);
}

internal sealed class IkeTransport : IDisposable
{
    private sealed record Path(Socket Socket, bool Marker);
    private static readonly byte[] NatKeepalive = [0xff];
    private static readonly byte[] UdpResetOff = [0, 0, 0, 0];
    private const int UdpConnReset = unchecked((int)0x9800000c);
    private readonly Channel<byte[]> _control = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(64)
    {
        SingleReader = true, SingleWriter = true, FullMode = BoundedChannelFullMode.DropWrite
    });
    private Path _path;
    private long _lastTx;
    private long _lastRx;
    private long _sent, _received, _sendDropped, _receiveDropped;
    private bool _pumping;

    public IkeTransport(IPAddress server, int initPort = 500, int natPort = 4500)
    {
        Server = server;
        NatPort = natPort;
        _path = new(Open(initPort), false);
        _lastTx = _lastRx = Environment.TickCount64;
    }

    public IPAddress Server { get; }
    public int NatPort { get; }
    public IPEndPoint Local => (IPEndPoint)Volatile.Read(ref _path).Socket.LocalEndPoint!;
    public IPEndPoint Remote => (IPEndPoint)Volatile.Read(ref _path).Socket.RemoteEndPoint!;
    public long IdleSendMs => Environment.TickCount64 - Interlocked.Read(ref _lastTx);
    public long IdleReceiveMs => Environment.TickCount64 - Interlocked.Read(ref _lastRx);

    public (long Out, long In, long OutDrop, long InDrop) Counters =>
        (Interlocked.Read(ref _sent), Interlocked.Read(ref _received),
            Interlocked.Read(ref _sendDropped), Interlocked.Read(ref _receiveDropped));

    private Socket Open(int port)
    {
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            socket.ReceiveBufferSize = 2 << 20;
            socket.SendBufferSize = 512 << 10;
            socket.SendTimeout = 1500;
            TransportPlatform.DisableUdpReset(socket, UdpConnReset, UdpResetOff);
            socket.Connect(new IPEndPoint(Server, port));
            return socket;
        }
        catch { socket.Dispose(); throw; }
    }

    public void Float() => Replace(new(Open(NatPort), true));

    public bool RebindIfAddressChanged()
    {
        var next = new Path(Open(NatPort), true);
        if (Local.Address.Equals(((IPEndPoint)next.Socket.LocalEndPoint!).Address))
        {
            next.Socket.Dispose();
            return false;
        }
        Replace(next);
        return true;
    }

    private void Replace(Path path) => Interlocked.Exchange(ref _path, path).Socket.Dispose();
    public void MarkAuthenticated() => Interlocked.Exchange(ref _lastRx, Environment.TickCount64);

    public byte[][] Frame(byte[][] messages)
    {
        if (!Volatile.Read(ref _path).Marker)
            return messages;
        var datagrams = new byte[messages.Length][];
        for (int i = 0; i < messages.Length; i++)
        {
            datagrams[i] = new byte[4 + messages[i].Length];
            messages[i].CopyTo(datagrams[i].AsSpan(4));
        }
        return datagrams;
    }

    public void SendIke(byte[][] datagrams)
    {
        var path = Volatile.Read(ref _path);
        foreach (byte[] datagram in datagrams)
            path.Socket.Send(datagram);
        Interlocked.Exchange(ref _lastTx, Environment.TickCount64);
    }

    public void SendKeepalive() => SendIke([NatKeepalive]);

    public void SendEsp(ReadOnlySpan<byte> bytes)
    {
        var path = Volatile.Read(ref _path);
        try
        {
            path.Socket.Send(bytes);
            Interlocked.Exchange(ref _lastTx, Environment.TickCount64);
            Interlocked.Increment(ref _sent);
        }
        catch (ObjectDisposedException) when (path != Volatile.Read(ref _path))
        {
            Interlocked.Increment(ref _sendDropped);
        }
        catch (SocketException)
        {
            Interlocked.Increment(ref _sendDropped);
        }
    }

    public void DropOutbound() => Interlocked.Increment(ref _sendDropped);

    private static int ControlOffset(ReadOnlySpan<byte> buffer, bool marker)
    {
        if (!marker)
            return buffer.Length >= IkeHeader.Size ? 0 : -1;
        return buffer.Length >= IkeHeader.Size + 4 && Wire.U32(buffer) == 0 ? 4 : -1;
    }

    public async ValueTask<byte[]> ReadIkeAsync(CancellationToken cancel)
    {
        if (_pumping)
            return await _control.Reader.ReadAsync(cancel).ConfigureAwait(false);

        byte[] buffer = ArrayPool<byte>.Shared.Rent(65536);
        try
        {
            var path = Volatile.Read(ref _path);
            while (true)
            {
                int size = await path.Socket.ReceiveAsync(buffer.AsMemory(), SocketFlags.None, cancel).ConfigureAwait(false);
                int offset = ControlOffset(buffer.AsSpan(0, size), path.Marker);
                if (offset >= 0)
                    return buffer.AsSpan(offset, size - offset).ToArray();
            }
        }
        finally { ArrayPool<byte>.Shared.Return(buffer); }
    }

    public Task StartReceiver(EspState states, IPacketSink sink, CancellationToken cancel)
    {
        _pumping = true;
        return ReceiveAsync(states, sink, cancel);
    }

    private async Task ReceiveAsync(EspState states, IPacketSink sink, CancellationToken cancel)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(65536);
        byte[] plain = ArrayPool<byte>.Shared.Rent(65536);
        try
        {
            while (!cancel.IsCancellationRequested)
            {
                var path = Volatile.Read(ref _path);
                int size;
                try
                {
                    size = await path.Socket.ReceiveAsync(buffer.AsMemory(), SocketFlags.None, cancel).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is SocketException or ObjectDisposedException && !cancel.IsCancellationRequested)
                {
                    if (path == Volatile.Read(ref _path))
                        await Task.Delay(250, cancel).ConfigureAwait(false);
                    continue;
                }
                var packet = buffer.AsSpan(0, size);
                if (size < 8)
                    continue;
                if (Wire.U32(packet) != 0)
                {
                    int length = states.Decode(packet, plain);
                    if (length != 0)
                        MarkAuthenticated();
                    if (length != 0 && sink.WritePacket(plain.AsSpan(0, length)))
                        Interlocked.Increment(ref _received);
                    else
                        Interlocked.Increment(ref _receiveDropped);
                }
                else if (size >= IkeHeader.Size + 4)
                {
                    _control.Writer.TryWrite(packet[4..].ToArray());
                }
            }
        }
        catch (OperationCanceledException) when (cancel.IsCancellationRequested) { }
        catch (Exception ex)
        {
            _control.Writer.TryComplete(ex);
            throw;
        }
        finally
        {
            _control.Writer.TryComplete();
            ArrayPool<byte>.Shared.Return(buffer);
            CryptographicOperations.ZeroMemory(plain);
            ArrayPool<byte>.Shared.Return(plain);
        }
    }

    public void Dispose() => Volatile.Read(ref _path).Socket.Dispose();
}
