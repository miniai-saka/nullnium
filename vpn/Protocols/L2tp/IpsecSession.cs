using System.Buffers;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace Nullnium.L2tp;

internal sealed class RekeyRequiredException : IOException
{
    public RekeyRequiredException() : base("IKE の有効期間に達したため、トンネルを張り直します。") { }
}

internal sealed class IpsecSession : IAsyncDisposable
{
    private readonly IkeChannel _channel;
    private readonly IkePhaseOne _ike;
    private readonly IPAddress _local, _peer;
    private readonly CryptoSuite[] _proposals;
    private readonly Action<string> _log;
    private readonly int _dpdInterval;
    private readonly bool _debug;
    private readonly object _gate = new();
    private readonly byte[] _decrypted = ArrayPool<byte>.Shared.Rent(65536);
    private readonly byte[] _espWire = ArrayPool<byte>.Shared.Rent(2048);
    private readonly CancellationTokenSource _stop = new();
    private Socket? _raw;
    private byte[]? _rawInput, _rawPeer;
    private Task? _ikeReader;
    private EspSa? _tx, _rx, _previousRx;
    private readonly int _childRekeySeconds;
    private long _expires, _rekeyAt, _previousUntil, _ikeExpires, _lastRx;
    private QuickExchange? _quick;
    private CompletedQuick? _completed;
    private uint _dpdSeq = Wire.RandomSpi();
    private bool _waitingDpd;
    private int _dpdRetries;
    private long _dpdDue;
    private readonly Queue<uint> _infoIds = new();
    private Exception? _controlFailure;

    private sealed class QuickExchange(uint id, uint spi, byte[] nonce, byte[] iv, byte[] request)
    {
        public uint Id { get; } = id;
        public uint Spi { get; } = spi;
        public byte[] Nonce { get; } = nonce;
        public byte[] Iv { get; set; } = iv;
        public byte[] Packet { get; } = request;
        public IkeTransform? PeerOffer { get; init; }
        public byte[]? PeerNonce { get; init; }
        public long RetryAt { get; set; } = Environment.TickCount64 + 2000;
        public int Attempts { get; set; }
    }

    private sealed record CompletedQuick(uint Id, byte[] Reply, byte[] Ack, long Expires);

    private IpsecSession(IkeChannel channel, IkePhaseOne ike, ConnectionRequest request, IPAddress local, IPAddress peer, Action<string> log)
    {
        _channel = channel; _ike = ike; _local = local; _peer = peer; _log = log;
        _proposals = CryptoSuite.Proposals(request.Profile.EspCipher, request.Profile.EspIntegrity);
        _dpdInterval = request.Profile.DpdSeconds * 1000;
        _debug = request.Debug;
        _childRekeySeconds = request.Profile.ChildRekeySeconds;
        _lastRx = Environment.TickCount64;
        _ikeExpires = _lastRx + Math.Max(1000, Math.Min(ike.Lifetime, request.Profile.IkeRekeySeconds) * 1000L - 5000);
    }

    public static async Task<IpsecSession> ConnectAsync(ConnectionRequest request, IPAddress local, IPAddress peer,
        Action<string> log, CancellationToken ct)
    {
        var channel = new IkeChannel(local, peer, log);
        IpsecSession? session = null;
        try
        {
            channel.Open();
            var ike = await IkePhaseOne.ConnectAsync(request, channel, local, peer, log, ct);
            session = new IpsecSession(channel, ike, request, local, peer, log);
            var quick = session.BuildQuickRequest();
            byte[] reply = await channel.ExchangeAsync(quick.Packet, IkeExchange.Quick, quick.Id, ike.Cookies, false, true, ct);
            session.AcceptQuickReply(quick, reply);
            if (!ike.Nat)
            {
                session._raw = OpenRaw(local, peer, 50);
                session._rawInput = ArrayPool<byte>.Shared.Rent(65536);
                session._rawPeer = peer.GetAddressBytes();
                session._ikeReader = session.ReadIkeAsync();
            }
            return session;
        }
        catch
        {
            if (session != null) await session.DisposeAsync();
            else channel.Dispose();
            throw;
        }
    }

    public static Socket OpenRaw(IPAddress local, IPAddress peer, int protocol)
    {
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Raw, (ProtocolType)protocol)
        { ReceiveBufferSize = 512 * 1024, SendBufferSize = 256 * 1024 };
        try
        {
            socket.Bind(new IPEndPoint(local, 0));
            socket.Connect(peer, 0);
            return socket;
        }
        catch { socket.Dispose(); throw; }
    }

    public static int RawOffset(ReadOnlySpan<byte> packet, byte protocol, ReadOnlySpan<byte> peer)
    {
        int header = Wire.Ipv4Header(packet);
        return header > 0 && packet[9] == protocol && packet.Slice(12, 4).SequenceEqual(peer) ? header : 0;
    }

    private QuickExchange BuildQuickRequest()
    {
        uint id = Wire.RandomSpi(), spi = Wire.RandomSpi();
        byte[] nonce = RandomNumberGenerator.GetBytes(32);
        List<Payload> parts = [new(IkePayload.Sa, IkeSaWire.PhaseTwo(_proposals, spi, _ike.Nat)), new(IkePayload.Nonce, nonce)];
        parts.AddRange(Selectors(_local, _peer));
        byte[] iv = _ike.InitialIv(id);
        byte[] request = QuickPacket(id, ref iv, parts);
        return new QuickExchange(id, spi, nonce, iv, request);
    }

    private List<Payload> Selectors(IPAddress first, IPAddress second)
    {
        List<Payload> parts = [new(IkePayload.Identity, IkeWire.Identity(first, 17, 1701)),
            new(IkePayload.Identity, IkeWire.Identity(second, 17, 1701))];
        if (_ike.Nat) parts.AddRange([new(IkePayload.NatOriginalAddress, IkeWire.NatAddress(first)),
            new(IkePayload.NatOriginalAddress, IkeWire.NatAddress(second))]);
        return parts;
    }

    private byte[] QuickPacket(uint id, ref byte[] iv, List<Payload> body, byte[]? previousNonce = null)
    {
        byte[] encoded = IkeWire.Encode([.. body]);
        byte[] hash = previousNonce == null ? _ike.Authenticate(Wire.Bytes(id), encoded) : _ike.Authenticate(Wire.Bytes(id), previousNonce, encoded);
        return _ike.Encrypt(IkeExchange.Quick, id, ref iv, [new(IkePayload.Hash, hash), .. body]);
    }

    private (List<Payload> Parts, byte[] NextIv) VerifyQuick(uint id, ReadOnlySpan<byte> packet, byte[] iv, byte[]? nonce = null)
    {
        var clear = _ike.Decrypt(packet, iv);
        var hash = clear.Payloads.Require(IkePayload.Hash);
        if (clear.Payloads[0].Type != IkePayload.Hash) throw IkeWire.Invalid();
        byte[] remaining = clear.Body[(4 + hash.Length)..];
        var expected = nonce == null ? _ike.Authenticate(Wire.Bytes(id), remaining) : _ike.Authenticate(Wire.Bytes(id), nonce, remaining);
        if (!CryptographicOperations.FixedTimeEquals(expected, hash)) throw new CryptographicException("IKE Quick Mode の HASH が一致しません。");
        return (clear.Payloads, clear.NextIv);
    }

    private void AcceptQuickReply(QuickExchange quick, ReadOnlySpan<byte> packet)
    {
        var clear = VerifyQuick(quick.Id, packet, quick.Iv, quick.Nonce);
        if (_debug) _log($"認証済み IKE Quick 応答 {string.Join(", ", clear.Parts.Select(p => $"{p.Type}({p.Data.Length})"))}。");
        var proposal = IkeSaWire.ReadPhaseTwo(clear.Parts.Require(IkePayload.Sa), _proposals, _ike.Nat, true);
        ValidateSelectors(clear.Parts, _local, _peer);
        byte[] nonce = IkePhaseOne.ReadNonce(clear.Parts);
        byte[] ackHash = _ike.Authenticate([0], Wire.Bytes(quick.Id), quick.Nonce, nonce);
        byte[] iv = clear.NextIv;
        byte[] ack = _ike.Encrypt(IkeExchange.Quick, quick.Id, ref iv, new Payload(IkePayload.Hash, ackHash));
        _channel.SendIke(ack);
        Install(quick.Spi, proposal, quick.Nonce, nonce);
        _completed = new CompletedQuick(quick.Id, packet.ToArray(), ack, Environment.TickCount64 + 30_000);
    }

    private void ValidateSelectors(List<Payload> parts, IPAddress first, IPAddress second)
    {
        var ids = parts.Where(x => x.Type == IkePayload.Identity).Select(x => x.Data).ToArray();
        if (ids.Length == 0) return;
        if (ids.Length != 2 || !ValidId(ids[0], first) || !ValidId(ids[1], second))
            throw new InvalidDataException("IKE Quick Mode の L2TP トラフィックセレクターが一致しません。");
    }

    private bool ValidId(ReadOnlySpan<byte> id, IPAddress address) => id.Length >= 8 && id[1] is 0 or 17 &&
        Wire.U16(id, 2) is 0 or 1701 && (id[0] == 1 && id.Length == 8 ||
        id[0] == 4 && id.Length == 12 && Wire.U32(id, 8) == uint.MaxValue) &&
        (_ike.Nat || id.Slice(4, 4).SequenceEqual(address.GetAddressBytes()));

    private void Install(uint spi, IkeTransform chosen, byte[] nonceI, byte[] nonceR)
    {
        byte[] input = _ike.EspKeys(spi, nonceI, nonceR, chosen.Suite);
        byte[] output = _ike.EspKeys(chosen.Spi, nonceI, nonceR, chosen.Suite);
        try
        {
            var rx = new EspSa(spi, chosen.Suite, input);
            EspSa tx;
            try { tx = new EspSa(chosen.Spi, chosen.Suite, output); }
            catch { rx.Dispose(); throw; }
            _previousRx?.Dispose();
            _previousRx = _rx;
            long now = Environment.TickCount64;
            _previousUntil = Math.Min(_expires, now + 15_000);
            _rx = rx;
            _tx?.Dispose();
            _tx = tx;
            _expires = now + chosen.Lifetime * 1000L;
            _rekeyAt = now + Math.Min(chosen.Lifetime * 800L, _childRekeySeconds * 1000L);
            _lastRx = now;
            _log($"ESP Transport: {chosen.Suite.Cipher}/{chosen.Suite.Integrity}, 有効期間 {chosen.Lifetime} 秒。");
        }
        finally { CryptographicOperations.ZeroMemory(input); CryptographicOperations.ZeroMemory(output); }
    }

    public void SendUdp(Span<byte> udp, int size)
    {
        lock (_gate)
        {
            if (Environment.TickCount64 >= _expires) throw new RekeyRequiredException();
            int length = _tx!.Seal(udp, size, _espWire);
            if (_raw != null) _raw.Send(_espWire.AsSpan(0, length));
            else _channel.Send(_espWire.AsSpan(0, length));
        }
    }

    public async ValueTask<ReadOnlyMemory<byte>> ReadUdpAsync(CancellationToken ct)
    {
        while (true)
        {
            ReadOnlyMemory<byte> packet;
            if (_rawInput is { } raw)
            {
                int size = await _raw!.ReceiveAsync(raw.AsMemory(0, 65536), SocketFlags.None, ct).ConfigureAwait(false);
                int offset = RawOffset(raw.AsSpan(0, size), 50, _rawPeer);
                if (offset == 0) continue;
                packet = raw.AsMemory(offset, Wire.U16(raw, 2) - offset);
            }
            else packet = await _channel.ReadAsync(ct).ConfigureAwait(false);
            if (packet.Length < 4) continue;
            lock (_gate)
            {
                uint spi = Wire.U32(packet.Span);
                if (_ike.Nat && spi == 0) { ReadControl(packet.Span[4..]); continue; }
                long now = Environment.TickCount64;
                EspSa? sa = now >= _expires ? null : spi == _rx?.Spi ? _rx : now < _previousUntil ? _previousRx : null;
                int count = sa?.Open(packet.Span, _decrypted) ?? 0;
                if (count == 0) continue;
                _lastRx = now;
                _waitingDpd = false;
                return _decrypted.AsMemory(0, count);
            }
        }
    }

    private async Task ReadIkeAsync()
    {
        try
        {
            while (!_stop.IsCancellationRequested)
            {
                var packet = await _channel.ReadAsync(_stop.Token).ConfigureAwait(false);
                lock (_gate) ReadControl(packet.Span);
            }
        }
        catch (OperationCanceledException) when (_stop.IsCancellationRequested) { }
        catch (Exception ex) { lock (_gate) _controlFailure = ex; }
    }

    private void ReadControl(ReadOnlySpan<byte> packet)
    {
        if (!IkeHeader.TryRead(packet, out var hdr) || hdr.Flags != 1 || hdr.MessageId == 0 || !packet[..16].SequenceEqual(_ike.Cookies)) return;
        try
        {
            switch (hdr.Exchange)
            {
                case IkeExchange.Quick: QuickReceived(hdr.MessageId, packet); break;
                case IkeExchange.Informational: InfoReceived(hdr.MessageId, packet); break;
            }
        }
        catch (Exception ex) when (ex is InvalidDataException or CryptographicException)
        { if (_debug) _log("IKE: 形式または認証を検証できない制御メッセージを破棄しました。"); }
    }

    private void QuickReceived(uint id, ReadOnlySpan<byte> packet)
    {
        if (_completed is { } done && done.Id == id && packet.SequenceEqual(done.Reply))
        {
            _channel.SendIke(done.Ack);
            return;
        }
        if (_quick is { } pending)
        {
            if (id != pending.Id) return;
            if (pending.PeerOffer is { } remote)
            {
                var decoded = _ike.Decrypt(packet, pending.Iv).Payloads;
                byte[] hash = _ike.Authenticate([0], Wire.Bytes(id), pending.PeerNonce!, pending.Nonce);
                if (decoded.Count != 1 || !CryptographicOperations.FixedTimeEquals(hash, decoded.Require(IkePayload.Hash))) throw IkeWire.Invalid();
                Install(pending.Spi, remote, pending.PeerNonce!, pending.Nonce);
            }
            else AcceptQuickReply(pending, packet);
            _quick = null;
            return;
        }

        var request = VerifyQuick(id, packet, _ike.InitialIv(id));
        var choice = IkeSaWire.ReadPhaseTwo(request.Parts.Require(IkePayload.Sa), _proposals, _ike.Nat, false);
        ValidateSelectors(request.Parts, _peer, _local);
        byte[] peerNonce = IkePhaseOne.ReadNonce(request.Parts);
        byte[] myNonce = RandomNumberGenerator.GetBytes(32);
        uint spi = Wire.RandomSpi();
        List<Payload> reply = [new(IkePayload.Sa, IkeSaWire.PhaseTwoReply(choice, spi, _ike.Nat)), new(IkePayload.Nonce, myNonce)];
        if (request.Parts.Any(x => x.Type == IkePayload.Identity))
        {
            reply.AddRange(request.Parts.Where(x => x.Type == IkePayload.Identity));
            if (_ike.Nat) reply.AddRange([new(IkePayload.NatOriginalAddress, IkeWire.NatAddress(_peer)),
                new(IkePayload.NatOriginalAddress, IkeWire.NatAddress(_local))]);
        }
        byte[] iv = request.NextIv;
        byte[] response = QuickPacket(id, ref iv, reply, peerNonce);
        _channel.SendIke(response);
        _quick = new QuickExchange(id, spi, myNonce, iv, response) { PeerOffer = choice, PeerNonce = peerNonce };
    }

    private void InfoReceived(uint id, ReadOnlySpan<byte> packet)
    {
        var clear = _ike.Decrypt(packet, _ike.InitialIv(id));
        var hash = clear.Payloads.Require(IkePayload.Hash);
        if (clear.Payloads[0].Type != IkePayload.Hash || !CryptographicOperations.FixedTimeEquals(hash,
                _ike.Authenticate(Wire.Bytes(id), clear.Body[(4 + hash.Length)..]))) throw IkeWire.Invalid();
        bool duplicate = _infoIds.Contains(id);
        if (!duplicate)
        {
            if (_infoIds.Count >= 64) _infoIds.Dequeue();
            _infoIds.Enqueue(id);
        }
        foreach (var part in clear.Payloads)
        {
            var data = part.Data.AsSpan();
            if (part.Type == IkePayload.Notify && data.Length == 28 && Wire.U32(data) == 1 && data[4] == 1 &&
                data[5] == 16 && data.Slice(8, 16).SequenceEqual(_ike.Cookies))
            {
                ushort type = Wire.U16(data, 6);
                uint sequence = Wire.U32(data, 24);
                if (type == 36136) SendDpd(36137, sequence);
                if (type == 36137 && sequence == _dpdSeq) _waitingDpd = false;
                if (!duplicate && type is 36136 or 36137) _lastRx = Environment.TickCount64;
            }
            if (!duplicate && part.Type == IkePayload.Delete && data.Length >= 8 && Wire.U32(data) == 1)
            {
                int width = data[5], count = Wire.U16(data, 6);
                if (data.Length != 8 + count * width) continue;
                for (int i = 0; i < count; i++)
                {
                    var spi = data.Slice(8 + i * width, width);
                    if (data[4] == 1 && width == 16 && spi.SequenceEqual(_ike.Cookies)) _controlFailure = new RekeyRequiredException();
                    if (data[4] == 3 && width == 4 && (Wire.U32(spi) == _tx?.Spi || Wire.U32(spi) == _rx?.Spi))
                        _controlFailure = new RekeyRequiredException();
                }
            }
        }
    }

    private void SendInfo(Payload payload)
    {
        uint id = Wire.RandomSpi();
        byte[] iv = _ike.InitialIv(id);
        byte[] hash = _ike.Authenticate(Wire.Bytes(id), IkeWire.Encode(payload));
        _channel.SendIke(_ike.Encrypt(IkeExchange.Informational, id, ref iv, new Payload(IkePayload.Hash, hash), payload));
    }

    private void SendDpd(ushort type, uint sequence) => SendInfo(new(IkePayload.Notify,
        Wire.Join(Wire.Bytes(1u), [1, 16], Wire.Bytes(type), _ike.Cookies, Wire.Bytes(sequence))));

    public void Tick(long now)
    {
        lock (_gate)
        {
            if (_controlFailure is { } failure) throw failure;
            if (now >= _expires || now >= _ikeExpires) throw new RekeyRequiredException();
            if (now >= _previousUntil) { _previousRx?.Dispose(); _previousRx = null; }
            if (_completed is { } completed && now >= completed.Expires) _completed = null;
            if (_quick is { } quick && now >= quick.RetryAt)
            {
                if (quick.Attempts == 3) throw new RekeyRequiredException();
                _channel.SendIke(quick.Packet);
                quick.RetryAt = now + (2000 << ++quick.Attempts);
            }
            if (_quick == null && (now >= _rekeyAt || _tx!.Sent >= 0xf0000000))
            {
                _quick = BuildQuickRequest();
                _channel.SendIke(_quick.Packet);
            }
            if (_ike.Nat && now - _channel.LastSend >= 20_000) _channel.Send([0xff]);
            if (!_ike.Dpd || _dpdInterval == 0) return;
            if (!_waitingDpd && now - _lastRx >= _dpdInterval)
            {
                _waitingDpd = true;
                _dpdRetries = 0;
                _dpdDue = now;
                _dpdSeq++;
            }
            if (_waitingDpd && now >= _dpdDue)
            {
                if (_dpdRetries++ == 3) throw new TimeoutException("IKE DPD の応答がありません。");
                SendDpd(36136, _dpdSeq);
                _dpdDue = now + 5000;
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync();
        if (_ikeReader != null) await _ikeReader.ConfigureAwait(false);
        if (_rx != null)
        {
            try
            {
                SendInfo(new Payload(IkePayload.Delete, Wire.Join(Wire.Bytes(1u), [3, 4, 0, 1], Wire.Bytes(_rx.Spi))));
                SendInfo(new Payload(IkePayload.Delete, Wire.Join(Wire.Bytes(1u), [1, 16, 0, 1], _ike.Cookies)));
            }
            catch (Exception ex) when (ex is SocketException or IOException or CryptographicException) { }
        }
        _raw?.Dispose();
        _channel.Dispose();
        _stop.Dispose();
        _tx?.Dispose(); _rx?.Dispose(); _previousRx?.Dispose();
        _ike.Dispose();
        ArrayPool<byte>.Shared.Return(_decrypted, true);
        ArrayPool<byte>.Shared.Return(_espWire);
        if (_rawInput != null) ArrayPool<byte>.Shared.Return(_rawInput);
    }
}
