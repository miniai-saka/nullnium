using System.Buffers;
using System.Net;
using System.Net.Sockets;

namespace Nullnium.L2tp;

internal sealed class IkeChannel(IPAddress local, IPAddress peer, Action<string> log) : IDisposable
{
    private Socket? _socket;
    private readonly byte[] _input = ArrayPool<byte>.Shared.Rent(65536);
    private int _destinationPort = 500;
    public bool Nat => _destinationPort == 4500;
    public int LocalPort => ((IPEndPoint)_socket!.LocalEndPoint!).Port;
    public long LastSend { get; private set; } = Environment.TickCount64;

    public static IPAddress LocalAddress(IPAddress peer)
    {
        using var probe = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        probe.Connect(peer, 500);
        return ((IPEndPoint)probe.LocalEndPoint!).Address;
    }

    public void Open(bool nat = false)
    {
        _socket?.Dispose();
        _socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp)
        {
            ExclusiveAddressUse = true, ReceiveBufferSize = 512 * 1024, SendBufferSize = 256 * 1024
        };
        _destinationPort = nat ? 4500 : 500;
        try { _socket.Bind(new IPEndPoint(local, _destinationPort)); }
        catch (SocketException ex) when (ex.SocketErrorCode is SocketError.AccessDenied or SocketError.AddressAlreadyInUse)
        {
            _socket.Bind(new IPEndPoint(local, 0));
            log($"UDP {_destinationPort} のローカルポートを利用できないため、送信元に UDP {LocalPort} を使用します。");
        }
        _socket.Connect(peer, _destinationPort);
    }

    public void SendIke(ReadOnlySpan<byte> packet)
    {
        if (!Nat) { Send(packet); return; }
        byte[] marked = ArrayPool<byte>.Shared.Rent(packet.Length + 4);
        try
        {
            marked.AsSpan(0, 4).Clear();
            packet.CopyTo(marked.AsSpan(4));
            Send(marked.AsSpan(0, packet.Length + 4));
        }
        finally { ArrayPool<byte>.Shared.Return(marked); }
    }

    public void Send(ReadOnlySpan<byte> packet)
    {
        if (_socket!.Send(packet) != packet.Length) throw new IOException("UDP データグラムを送信できませんでした。");
        LastSend = Environment.TickCount64;
    }

    public async ValueTask<ReadOnlyMemory<byte>> ReadAsync(CancellationToken ct)
    {
        int size = await _socket!.ReceiveAsync(_input.AsMemory(0, 65536), SocketFlags.None, ct).ConfigureAwait(false);
        return _input.AsMemory(0, size);
    }

    public async Task<byte[]> ExchangeAsync(byte[] request, IkeExchange exchange, uint messageId,
        ReadOnlyMemory<byte> cookies, bool first, bool encrypt, CancellationToken ct)
    {
        for (int attempt = 0; attempt < 4; attempt++)
        {
            SendIke(request);
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
            deadline.CancelAfter(TimeSpan.FromSeconds(2 << attempt));
            try
            {
                while (true)
                {
                    var bytes = await ReadAsync(deadline.Token).ConfigureAwait(false);
                    if (Nat)
                    {
                        if (bytes.Length < 4 || Wire.U32(bytes.Span) != 0) continue;
                        bytes = bytes[4..];
                    }
                    if (!IkeHeader.TryRead(bytes.Span, out var header) || header.MessageId != messageId ||
                        !bytes.Span[..8].SequenceEqual(cookies.Span[..8]) ||
                        (!first && !bytes.Span.Slice(8, 8).SequenceEqual(cookies.Span[8..]))) continue;
                    if (header.Exchange == IkeExchange.Informational && !encrypt && header.Flags == 0)
                    {
                        var notify = IkeWire.Decode(bytes.Span[IkeHeader.Size..], header.First, out _)
                            .FirstOrDefault(x => x.Type == IkePayload.Notify).Data;
                        if (notify is { Length: >= 8 }) throw new InvalidDataException($"IKE ピアの通知番号 {Wire.U16(notify, 6)}。");
                    }
                    if (header.Exchange != exchange || header.Flags != (encrypt ? 1 : 0)) continue;
                    if (first && Wire.U32(bytes.Span, 8) == 0 && Wire.U32(bytes.Span, 12) == 0) continue;
                    return bytes.ToArray();
                }
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested) { }
        }
        throw new TimeoutException($"IKE {exchange} の UDP {_destinationPort} 応答がありません。");
    }

    public void Dispose()
    {
        _socket?.Dispose();
        ArrayPool<byte>.Shared.Return(_input);
    }
}
