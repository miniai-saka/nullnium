using System.Buffers;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Nullnium.L2tp;

internal interface IPppTunnel : IAsyncDisposable
{
    ValueTask<ReadOnlyMemory<byte>> ReceiveAsync(CancellationToken ct);
    void Send(ushort protocol, ReadOnlySpan<byte> payload);
    void Tick(long now);
}

internal sealed class L2tpTunnel : IPppTunnel
{
    private readonly IpsecSession _ipsec;
    private readonly object _gate = new();
    private readonly byte[] _outgoing = ArrayPool<byte>.Shared.Rent(2048);
    private readonly ushort _tunnel = Wire.RandomId(), _session = Wire.RandomId();
    private readonly List<Pending> _pending = [];
    private ushort _peerTunnel, _peerSession, _ns, _nr, _dataSequence, _peerPort = 1701;
    private bool _dataSequencing, _established;
    private long _lastControl = Environment.TickCount64;

    private sealed record Pending(ushort Sequence, ushort Session, byte[] Body)
    {
        public long RetryAt { get; set; } = Environment.TickCount64 + 1000;
        public int Retries { get; set; }
    }

    private L2tpTunnel(IpsecSession ipsec) => _ipsec = ipsec;

    public static async Task<L2tpTunnel> ConnectAsync(ConnectionRequest request, IPAddress local, IPAddress peer,
        Action<string> log, CancellationToken ct)
    {
        var ipsec = await IpsecSession.ConnectAsync(request, local, peer, log, ct);
        var tunnel = new L2tpTunnel(ipsec);
        try
        {
            tunnel.SendControl(1, 0, Avp(2, [1, 0]), Avp(3, Wire.Bytes(3u)), Avp(4, Wire.Bytes(3u), false),
                Avp(7, "nullnium"u8), Avp(8, "nullnium"u8, false), Avp(9, Wire.Bytes(tunnel._tunnel)), Avp(10, Wire.Bytes((ushort)4)));
            await tunnel.WaitForAsync(2, ct);
            tunnel.SendControl(3, 0);
            await tunnel.WaitForAsync(0, ct); // Work with peers advertising a receive window of one.
            tunnel.SendControl(10, 0, Avp(14, Wire.Bytes(tunnel._session)), Avp(15, Wire.Bytes(1u)));
            await tunnel.WaitForAsync(11, ct);
            tunnel.SendControl(12, tunnel._peerSession, Avp(24, Wire.Bytes(100_000_000u)), Avp(19, Wire.Bytes(1u)));
            tunnel._established = true;
            log("L2TPv2 のトンネルとセッションを確立しました。");
            return tunnel;
        }
        catch { await tunnel.DisposeAsync(); throw; }
    }

    private static byte[] Avp(ushort type, ReadOnlySpan<byte> value, bool mandatory = true)
    {
        byte[] avp = new byte[6 + value.Length];
        Wire.Put(avp, 0, (ushort)(avp.Length | (mandatory ? 0x8000 : 0)));
        Wire.Put(avp, 4, type);
        value.CopyTo(avp.AsSpan(6));
        return avp;
    }

    private static ushort Message(ReadOnlySpan<byte> bytes, out ushort assignedTunnel, out ushort assignedSession,
        out bool dataSequencing, out ushort result)
    {
        ushort message = 0;
        assignedTunnel = assignedSession = result = 0;
        dataSequencing = false;
        bool first = true;
        while (!bytes.IsEmpty)
        {
            if (bytes.Length < 6) throw Malformed();
            ushort flags = Wire.U16(bytes);
            int length = flags & 0x03ff;
            bool mandatory = (flags & 0x8000) != 0;
            if (length < 6 || length > bytes.Length) throw Malformed();
            int vendor = Wire.U16(bytes, 2), type = Wire.U16(bytes, 4);
            ReadOnlySpan<byte> value = bytes[6..length];
            bytes = bytes[length..];
            if (first && (type != 0 || vendor != 0 || !mandatory)) throw Malformed();
            first = false;
            if (vendor != 0 || (flags & 0x7c00) != 0 || type > 39)
            {
                if (mandatory) throw new NotSupportedException("対応外の L2TP 必須 AVP を受信しました。");
                continue;
            }
            switch (type)
            {
                case 0 when value.Length == 2 && message == 0: message = Wire.U16(value); break;
                case 0: throw Malformed();
                case 1 when value.Length >= 2: result = Wire.U16(value); break;
                case 2 when value.Length != 2 || value[0] != 1: throw Malformed();
                case 9 when value.Length == 2: assignedTunnel = Wire.U16(value); break;
                case 11: throw new NotSupportedException("ピアが L2TP トンネルチャレンジを要求しました。");
                case 14 when value.Length == 2: assignedSession = Wire.U16(value); break;
                case 39 when value.IsEmpty: dataSequencing = true; break;
            }
        }
        if (!first && message == 0) throw Malformed();
        return message;
    }

    private static InvalidDataException Malformed() => new("L2TP 制御メッセージの形式が不正です。");

    private void SendControl(ushort message, ushort session, params byte[][] attributes)
    {
        lock (_gate)
        {
            var pending = new Pending(_ns++, session, Wire.Join([Avp(0, Wire.Bytes(message)), .. attributes]));
            _pending.Add(pending);
            WriteControl(pending.Sequence, pending.Session, pending.Body);
        }
    }

    private void WriteControl(ushort ns, ushort session, ReadOnlySpan<byte> body)
    {
        Span<byte> wire = _outgoing;
        Wire.Put(wire, 8, (ushort)0xc802);
        Wire.Put(wire, 10, (ushort)(12 + body.Length));
        Wire.Put(wire, 12, _peerTunnel);
        Wire.Put(wire, 14, session);
        Wire.Put(wire, 16, ns);
        Wire.Put(wire, 18, _nr);
        body.CopyTo(wire[20..]);
        SendUdp(wire, 20 + body.Length);
        _lastControl = Environment.TickCount64;
    }

    private void SendUdp(Span<byte> bytes, int length)
    {
        Wire.Put(bytes, 0, (ushort)1701);
        Wire.Put(bytes, 2, _peerPort);
        Wire.Put(bytes, 4, (ushort)length);
        Wire.Put(bytes, 6, (ushort)0); // A zero UDP checksum is permitted for IPv4 transport through NAT.
        _ipsec.SendUdp(bytes, length);
    }

    public void Send(ushort protocol, ReadOnlySpan<byte> payload)
    {
        if (payload.Length > 1500) return;
        lock (_gate)
        {
            Span<byte> bytes = _outgoing;
            Wire.Put(bytes, 8, (ushort)(_dataSequencing ? 0x0802 : 0x0002));
            Wire.Put(bytes, 10, _peerTunnel);
            Wire.Put(bytes, 12, _peerSession);
            int offset = 14;
            if (_dataSequencing)
            {
                Wire.Put(bytes, offset, _dataSequence++);
                Wire.Put(bytes, offset + 2, (ushort)0);
                offset += 4;
            }
            Wire.Put(bytes, offset, protocol);
            payload.CopyTo(bytes[(offset + 2)..]);
            SendUdp(bytes, offset + 2 + payload.Length);
        }
    }

    private async Task WaitForAsync(int expected, CancellationToken ct)
    {
        while (true)
        {
            if (expected == 0 && _pending.Count == 0) return;
            using var retry = CancellationTokenSource.CreateLinkedTokenSource(ct);
            retry.CancelAfter(500);
            try
            {
                var packet = await _ipsec.ReadUdpAsync(retry.Token).ConfigureAwait(false);
                _ = Decode(packet, out int message);
                if (expected != 0 && message == expected) return;
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested) { }
            Tick(Environment.TickCount64);
        }
    }

    public async ValueTask<ReadOnlyMemory<byte>> ReceiveAsync(CancellationToken ct)
    {
        while (true)
        {
            var packet = await _ipsec.ReadUdpAsync(ct).ConfigureAwait(false);
            var data = Decode(packet, out _);
            if (!data.IsEmpty) return data;
        }
    }

    private ReadOnlyMemory<byte> Decode(ReadOnlyMemory<byte> memory, out int message)
    {
        message = -1;
        var bytes = memory.Span;
        if (bytes.Length < 14 || Wire.U16(bytes, 2) != 1701 || Wire.U16(bytes, 4) != bytes.Length) return default;
        ushort sourcePort = Wire.U16(bytes), flags = Wire.U16(bytes, 8);
        if (sourcePort == 0 || (_peerTunnel != 0 && sourcePort != _peerPort) || (flags & 15) != 2) return default;
        if ((flags & 0x8000) != 0)
        {
            if (flags != 0xc802 || bytes.Length < 20 || Wire.U16(bytes, 10) != bytes.Length - 8 ||
                Wire.U16(bytes, 12) != _tunnel) return default;
            ushort session = Wire.U16(bytes, 14);
            if (session != 0 && session != _session) return default;
            lock (_gate)
            {
                ushort ns = Wire.U16(bytes, 16), nr = Wire.U16(bytes, 18);
                if (_pending.Count > 0)
                {
                    int acknowledged = unchecked((ushort)(nr - _pending[0].Sequence));
                    if (acknowledged <= _pending.Count) _pending.RemoveRange(0, acknowledged);
                }
                if (bytes.Length == 20) return default;
                if (ns != _nr)
                {
                    if (_peerTunnel != 0) WriteControl(_ns, 0, []);
                    return default;
                }
                message = Message(bytes[20..], out ushort tunnel, out ushort incomingSession, out bool sequencing, out ushort result);
                if (message == 2)
                {
                    if (tunnel == 0 || _peerTunnel != 0 || session != 0) throw Malformed();
                    _peerTunnel = tunnel;
                    _peerPort = sourcePort;
                }
                if (message == 11)
                {
                    if (incomingSession == 0 || session != _session) throw Malformed();
                    _peerSession = incomingSession;
                    _dataSequencing = sequencing;
                }
                _nr++;
                if (_peerTunnel != 0) WriteControl(_ns, 0, []);
                if (message is 4 or 14) throw new IOException($"L2TP ピアが切断しました (Result {result})。");
            }
            return default;
        }
        if (!_established || (flags & ~0x4b0f) != 0) return default;
        int position = 10;
        if ((flags & 0x4000) != 0)
        {
            if (Wire.U16(bytes, 10) != bytes.Length - 8) return default;
            position += 2;
        }
        if (bytes.Length < position + 4 || Wire.U16(bytes, position) != _tunnel || Wire.U16(bytes, position + 2) != _session) return default;
        position += (flags & 0x0800) != 0 ? 8 : 4;
        if ((flags & 0x0200) != 0)
        {
            if (bytes.Length < position + 2) return default;
            position += 2 + Wire.U16(bytes, position);
        }
        return bytes.Length > position ? memory[position..] : default;
    }

    public void Tick(long now)
    {
        _ipsec.Tick(now);
        lock (_gate)
        {
            foreach (var pending in _pending)
            {
                if (now < pending.RetryAt) continue;
                if (pending.Retries == 4) throw new TimeoutException("L2TP 制御メッセージの応答がありません。");
                WriteControl(pending.Sequence, pending.Session, pending.Body);
                pending.RetryAt = now + (1000 << ++pending.Retries);
            }
            if (_established && _pending.Count == 0 && now - _lastControl > 60_000) SendControl(6, 0);
        }
    }

    public async ValueTask DisposeAsync()
    {
        try
        {
            if (_peerSession != 0) SendControl(14, _peerSession, Avp(1, [0, 1]), Avp(14, Wire.Bytes(_session)));
            if (_peerTunnel != 0) SendControl(4, 0, Avp(1, [0, 1]), Avp(9, Wire.Bytes(_tunnel)));
        }
        catch (Exception ex) when (ex is IOException or SocketException or System.Security.Cryptography.CryptographicException) { }
        ArrayPool<byte>.Shared.Return(_outgoing, true);
        await _ipsec.DisposeAsync();
    }
}

internal sealed class PptpTunnel : IPppTunnel
{
    private const uint MagicCookie = 0x1a2b3c4d;
    private readonly Socket _gre;
    private readonly NetworkStream _control;
    private readonly byte[] _peer;
    private readonly ushort _localCall, _remoteCall;
    private readonly byte[] _input = ArrayPool<byte>.Shared.Rent(65536), _output = ArrayPool<byte>.Shared.Rent(2048);
    private readonly object _greLock = new(), _controlLock = new();
    private readonly CancellationTokenSource _stop = new();
    private readonly Task _reader;
    private uint _sent, _received, _acked, _echoId;
    private bool _haveReceived;
    private long _echoSent, _lastEcho = Environment.TickCount64;
    private Exception? _peerFailure;

    private PptpTunnel(Socket gre, NetworkStream control, IPAddress peer, ushort localCall, ushort remoteCall)
    {
        _gre = gre; _control = control; _peer = peer.GetAddressBytes(); _localCall = localCall; _remoteCall = remoteCall;
        _reader = ReadControlAsync();
    }

    public static async Task<PptpTunnel> ConnectAsync(IPAddress local, IPAddress peer, Action<string> log, CancellationToken ct)
    {
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        NetworkStream? stream = null;
        Socket? gre = null;
        try
        {
            socket.Bind(new IPEndPoint(local, 0));
            await socket.ConnectAsync(new IPEndPoint(peer, 1723), ct).ConfigureAwait(false);
            stream = new NetworkStream(socket, true);
            byte[] start = new byte[144];
            Wire.Put(start, 0, (ushort)0x0100);
            Wire.Put(start, 4, 3u);
            Wire.Put(start, 8, 3u);
            Wire.Put(start, 14, (ushort)1);
            "nullnium"u8.CopyTo(start.AsSpan(16));
            "nullnium"u8.CopyTo(start.AsSpan(80));
            await stream.WriteAsync(Control(1, start), ct);
            var sccrp = await ReadMessageAsync(stream, ct);
            if (sccrp.Type != 2 || sccrp.Body.Length != 144 || Wire.U16(sccrp.Body) != 0x0100 || sccrp.Body[2] != 1)
                throw new InvalidDataException("PPTP Start-Control-Connection-Reply を受理できませんでした。");

            ushort localCall = Wire.RandomId();
            byte[] call = new byte[156];
            Wire.Put(call, 0, localCall);
            Wire.Put(call, 2, (ushort)1);
            Wire.Put(call, 4, 300u);
            Wire.Put(call, 8, 100_000_000u);
            Wire.Put(call, 12, 3u);
            Wire.Put(call, 16, 3u);
            Wire.Put(call, 20, (ushort)64);
            gre = IpsecSession.OpenRaw(local, peer, 47);
            await stream.WriteAsync(Control(7, call), ct);
            var ocrp = await ReadMessageAsync(stream, ct);
            if (ocrp.Type != 8 || ocrp.Body.Length != 20 || Wire.U16(ocrp.Body, 2) != localCall || ocrp.Body[4] != 1)
                throw new InvalidDataException("PPTP Outgoing-Call-Reply を受理できませんでした。");
            var tunnel = new PptpTunnel(gre, stream, peer, localCall, Wire.U16(ocrp.Body));
            log("PPTP TCP 制御接続と Enhanced GRE の呼を確立しました。");
            return tunnel;
        }
        catch { gre?.Dispose(); stream?.Dispose(); socket.Dispose(); throw; }
    }

    private static byte[] Control(ushort type, ReadOnlySpan<byte> body)
    {
        byte[] packet = new byte[12 + body.Length];
        Wire.Put(packet, 0, (ushort)packet.Length);
        Wire.Put(packet, 2, (ushort)1);
        Wire.Put(packet, 4, MagicCookie);
        Wire.Put(packet, 8, type);
        body.CopyTo(packet.AsSpan(12));
        return packet;
    }

    private static async Task<(ushort Type, byte[] Body)> ReadMessageAsync(NetworkStream stream, CancellationToken ct)
    {
        byte[] header = new byte[12];
        await stream.ReadExactlyAsync(header, ct).ConfigureAwait(false);
        int size = Wire.U16(header);
        if (size is < 12 or > 512 || Wire.U16(header, 2) != 1 || Wire.U32(header, 4) != MagicCookie)
            throw new InvalidDataException("PPTP 制御メッセージのヘッダーが不正です。");
        byte[] body = new byte[size - 12];
        await stream.ReadExactlyAsync(body, ct).ConfigureAwait(false);
        return (Wire.U16(header, 8), body);
    }

    private void SendControl(ushort type, ReadOnlySpan<byte> data)
    {
        lock (_controlLock) _control.Write(Control(type, data));
    }

    private async Task ReadControlAsync()
    {
        try
        {
            while (true)
            {
                var (type, body) = await ReadMessageAsync(_control, _stop.Token).ConfigureAwait(false);
                switch (type)
                {
                    case 3:
                        SendControl(4, [1, 0, 0, 0]);
                        throw new IOException("PPTP ピアから停止通知を受信しました。");
                    case 12 or 13: throw new IOException("PPTP ピアから呼の切断通知を受信しました。");
                    case 5 when body.Length == 4: SendControl(6, Wire.Join(body, [1, 0, 0, 0])); break;
                    case 6 when body.Length == 8 && body[4] == 1:
                        lock (_controlLock) if (Wire.U32(body) == _echoId) _echoSent = 0;
                        break;
                }
            }
        }
        catch (OperationCanceledException) when (_stop.IsCancellationRequested) { }
        catch (Exception ex) { Volatile.Write(ref _peerFailure, ex); }
    }

    public async ValueTask<ReadOnlyMemory<byte>> ReceiveAsync(CancellationToken ct)
    {
        while (true)
        {
            int size = await _gre.ReceiveAsync(_input.AsMemory(0, 65536), SocketFlags.None, ct).ConfigureAwait(false);
            int offset = IpsecSession.RawOffset(_input.AsSpan(0, size), 47, _peer);
            if (offset == 0) continue;
            var packet = _input.AsMemory(offset, Wire.U16(_input, 2) - offset);
            var body = DecodeGre(packet);
            if (!body.IsEmpty) return body;
        }
    }

    private ReadOnlyMemory<byte> DecodeGre(ReadOnlyMemory<byte> memory)
    {
        var packet = memory.Span;
        if (packet.Length < 8 || Wire.U16(packet, 2) != 0x880b || Wire.U16(packet, 6) != _localCall) return default;
        ushort flags = Wire.U16(packet);
        if ((flags & ~0x1080) != 0x2001) return default;
        bool sequence = (flags & 0x1000) != 0, ack = (flags & 0x0080) != 0;
        int offset = 8 + (sequence ? 4 : 0) + (ack ? 4 : 0);
        int length = Wire.U16(packet, 4);
        if (packet.Length != offset + length || !sequence || length == 0) return default;
        lock (_greLock)
        {
            uint number = Wire.U32(packet, 8);
            if (_haveReceived && unchecked((int)(number - _received)) <= 0)
            {
                SendAck();
                return default;
            }
            _received = number;
            if (!_haveReceived || unchecked(_received - _acked) >= 8) SendAck();
            _haveReceived = true;
        }
        return memory.Slice(offset, length);
    }

    private void SendAck()
    {
        Span<byte> bytes = stackalloc byte[12];
        Wire.Put(bytes, 0, (ushort)0x2081);
        Wire.Put(bytes, 2, (ushort)0x880b);
        Wire.Put(bytes, 4, (ushort)0);
        Wire.Put(bytes, 6, _remoteCall);
        Wire.Put(bytes, 8, _received);
        _gre.Send(bytes);
        _acked = _received;
    }

    public void Send(ushort protocol, ReadOnlySpan<byte> payload)
    {
        if (payload.Length > 1504) return;
        lock (_greLock)
        {
            var bytes = _output.AsSpan();
            Wire.Put(bytes, 0, (ushort)(_haveReceived ? 0x3081 : 0x3001));
            Wire.Put(bytes, 2, (ushort)0x880b);
            Wire.Put(bytes, 4, (ushort)(payload.Length + 4));
            Wire.Put(bytes, 6, _remoteCall);
            Wire.Put(bytes, 8, _sent++);
            int index = 12;
            if (_haveReceived) { Wire.Put(bytes, 12, _received); index += 4; _acked = _received; }
            Wire.Put(bytes, index, (ushort)0xff03);
            Wire.Put(bytes, index + 2, protocol);
            payload.CopyTo(bytes[(index + 4)..]);
            _gre.Send(bytes[..(index + 4 + payload.Length)]);
        }
    }

    public void Tick(long now)
    {
        if (Volatile.Read(ref _peerFailure) is { } failure) throw failure;
        lock (_greLock) if (_haveReceived && _received != _acked) SendAck();
        lock (_controlLock)
        {
            if (_echoSent != 0 && now - _echoSent >= 15_000) throw new TimeoutException("PPTP Echo の応答がありません。");
            if (now - _lastEcho >= 60_000)
            {
                SendControl(5, Wire.Bytes(++_echoId));
                _lastEcho = _echoSent = now;
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        try
        {
            SendControl(12, Wire.Join(Wire.Bytes(_remoteCall), [0, 0]));
            SendControl(3, [1, 0, 0, 0]);
        }
        catch (Exception ex) when (ex is SocketException or IOException or ObjectDisposedException) { }
        await _stop.CancelAsync();
        _control.Dispose();
        _gre.Dispose();
        await _reader;
        _stop.Dispose();
        ArrayPool<byte>.Shared.Return(_input, true);
        ArrayPool<byte>.Shared.Return(_output, true);
    }
}
