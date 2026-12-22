using System.Net;
using System.Security.Cryptography;
using System.Text;

namespace Nullnium.L2tp;

internal sealed record Ipv4Link(IPAddress Address, IPAddress? Peer, IPAddress[] Dns, int Mtu);

internal sealed class PppSession : IDisposable
{
    private const ushort Lcp = 0xc021, Pap = 0xc023, Chap = 0xc223, Ipcp = 0x8021, Ccp = 0x80fd, Mpp = 0x00fd, Ip = 0x0021;
    private static readonly byte[] MppeOption = [18, 6, 1, 0, 0, 0x40];
    private readonly IPppTunnel _tunnel;
    private readonly ConnectionRequest _request;
    private readonly Action<string> _log;
    private readonly object _gate = new();
    private readonly uint _magic = Wire.RandomSpi();
    private readonly bool _mppe;
    private readonly byte[] _user;
    private readonly Exchange _lcp = new(Lcp), _ipcp = new(Ipcp), _ccp = new(Ccp);
    private byte _id, _papId, _chapId, _echoId;
    private int _papRetries, _peerMru = 1500, _echoRetries;
    private uint _peerMagic, _localAddress, _remoteAddress, _dns1, _dns2;
    private long _papRetry, _lastEcho, _echoDue;
    private bool _authenticated, _up, _waitingEcho, _echoRejected;
    private byte[]? _cachedChallenge, _cachedResponse, _authenticator, _masterKey;
    private Mppe128? _encrypt, _decrypt;
    private byte[]? _sendBuffer, _receiveBuffer;
    public Ipv4Link? Link { get; private set; }

    private sealed class Exchange(ushort protocol)
    {
        public ushort Protocol { get; } = protocol;
        public bool Started, LocalAck, RemoteAck;
        public byte Id, RemoteId;
        public byte[] Options = [], RemoteOptions = [];
        public long RetryAt;
        public int Retries, Changes;
        public bool Ready => LocalAck && RemoteAck;
    }

    public PppSession(IPppTunnel tunnel, ConnectionRequest request, Action<string> log)
    {
        _tunnel = tunnel; _request = request; _log = log;
        _mppe = request.Profile.Tunnel == TunnelKind.Pptp;
        _user = Encoding.UTF8.GetBytes(request.Profile.UserName);
    }

    public async Task<Ipv4Link> NegotiateAsync(CancellationToken ct)
    {
        byte[] options = Wire.Join([1, 4], Wire.Bytes((ushort)_request.Profile.Mtu), [5, 6], Wire.Bytes(_magic));
        Begin(_lcp, options);
        using var negotiation = CancellationTokenSource.CreateLinkedTokenSource(ct);
        negotiation.CancelAfter(TimeSpan.FromSeconds(45));
        try
        {
            while (!_up)
            {
                using var next = CancellationTokenSource.CreateLinkedTokenSource(negotiation.Token);
                next.CancelAfter(500);
                try { _ = Decode(await _tunnel.ReceiveAsync(next.Token).ConfigureAwait(false)); }
                catch (OperationCanceledException) when (!negotiation.IsCancellationRequested) { }
                Tick(Environment.TickCount64);
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        { throw new TimeoutException("PPP の LCP、認証、CCP または IPCP が時間内に完了しませんでした。"); }
        return Link!;
    }

    private void Begin(Exchange exchange, byte[] options)
    {
        exchange.Started = true;
        Change(exchange, options);
    }

    private void Change(Exchange exchange, byte[] options)
    {
        if (exchange.Changes++ >= 12) throw new IOException("PPP の設定交渉を完了できませんでした。");
        exchange.Options = options;
        exchange.Id = ++_id;
        exchange.LocalAck = false;
        exchange.Retries = 0;
        SendRequest(exchange, Environment.TickCount64);
    }

    private void SendRequest(Exchange exchange, long now)
    {
        if (exchange.Retries++ >= 8) throw new TimeoutException($"PPP 0x{exchange.Protocol:X4} の Configure-Ack がありません。");
        SendControl(exchange.Protocol, 1, exchange.Id, exchange.Options);
        exchange.RetryAt = now + 2500;
    }

    private void SendControl(ushort protocol, byte code, byte id, ReadOnlySpan<byte> body)
    {
        if (body.Length > 1496) throw new InvalidDataException("PPP 制御ペイロードが長すぎます。");
        Span<byte> packet = stackalloc byte[body.Length + 4];
        packet[0] = code;
        packet[1] = id;
        Wire.Put(packet, 2, (ushort)packet.Length);
        body.CopyTo(packet[4..]);
        try { _tunnel.Send(protocol, packet); }
        finally { if (protocol == Pap) CryptographicOperations.ZeroMemory(packet); }
    }

    private static int PayloadOffset(ReadOnlySpan<byte> packet, out ushort protocol)
    {
        protocol = 0;
        int offset = packet is [0xff, 0x03, ..] ? 2 : 0;
        if (packet.Length <= offset) return 0;
        if ((packet[offset] & 1) != 0) { protocol = packet[offset]; return offset + 1; }
        if (packet.Length < offset + 2 || (packet[offset + 1] & 1) == 0) return 0;
        protocol = Wire.U16(packet, offset);
        return offset + 2;
    }

    private ReadOnlyMemory<byte> Decode(ReadOnlyMemory<byte> memory)
    {
        var packet = memory.Span;
        int offset = PayloadOffset(packet, out ushort protocol);
        if (offset == 0) return default;
        if (protocol == Ip) return _up && !_mppe ? memory[offset..] : default;
        if (protocol == Mpp && _up && _decrypt != null)
        {
            int written = _decrypt.Open(packet[offset..], _receiveBuffer);
            int inner = PayloadOffset(_receiveBuffer.AsSpan(0, written), out ushort innerProtocol);
            return inner != 0 && innerProtocol == Ip ? _receiveBuffer.AsMemory(inner, written - inner) : default;
        }
        lock (_gate)
        {
            var payload = packet[offset..];
            if (protocol is not (Lcp or Pap or Chap or Ipcp or Ccp))
            {
                if (_lcp.Ready && protocol != Mpp) RejectProtocol(protocol, payload);
                return default;
            }
            if (payload.Length < 4 || Wire.U16(payload, 2) < 4 || Wire.U16(payload, 2) > payload.Length) return default;
            byte code = payload[0], id = payload[1];
            payload = payload[..Wire.U16(payload, 2)];
            ReadOnlySpan<byte> body = payload[4..];
            if (protocol == Lcp) HandleLcp(code, id, body, payload);
            else if (_lcp.Ready && protocol == Pap && _request.Profile.PppAuth == PppAuth.Pap) HandlePap(code, id, body);
            else if (_lcp.Ready && protocol == Chap && _request.Profile.PppAuth != PppAuth.Pap) HandleChap(code, id, body);
            else if (_authenticated && protocol == Ipcp && _ipcp.Started) Configure(_ipcp, code, id, body, payload);
            else if (_authenticated && protocol == Ccp && _ccp.Started) Configure(_ccp, code, id, body, payload);
            else if (protocol == Ccp && !_mppe && _lcp.Ready) RejectProtocol(Ccp, payload);
            Progress();
        }
        return default;
    }

    private void HandleLcp(byte code, byte id, ReadOnlySpan<byte> body, ReadOnlySpan<byte> packet)
    {
        switch (code)
        {
            case 9 when _lcp.Ready && body.Length >= 4:
                byte[] echo = body.ToArray();
                Wire.Put(echo, 0, _magic);
                SendControl(Lcp, 10, id, echo);
                return;
            case 10 when id == _echoId && body.Length >= 4 && (_peerMagic == 0 || Wire.U32(body) == _peerMagic):
                _waitingEcho = false;
                return;
            case 11: return; // Discard-Request
            case 7 when body is [9, ..]: _waitingEcho = false; _echoRejected = true; return;
            case 8 when body.Length >= 2:
                if (Wire.U16(body) == Ipcp || _mppe && Wire.U16(body) == Ccp || Wire.U16(body) == Wire.U16(AuthOption(), 2))
                    throw new IOException("PPP ピアが必須プロトコルを拒否しました。");
                return;
            default: Configure(_lcp, code, id, body, packet); return;
        }
    }

    private void Configure(Exchange exchange, byte code, byte id, ReadOnlySpan<byte> body, ReadOnlySpan<byte> packet)
    {
        switch (code)
        {
            case 1:
                if (exchange.RemoteAck && id == exchange.RemoteId && body.SequenceEqual(exchange.RemoteOptions))
                { SendControl(exchange.Protocol, 2, id, body); return; }
                if (_up || exchange == _lcp && _authenticated)
                    throw new IOException("PPP ピアが動作中のリンクに新しい Configure-Request を送信しました。");
                exchange.RemoteAck = false;
                AnswerRequest(exchange, id, body);
                return;
            case 2 when id == exchange.Id && body.SequenceEqual(exchange.Options): exchange.LocalAck = true; return;
            case 3 or 4 when id == exchange.Id && !exchange.LocalAck: UpdateOptions(exchange, code, body); return;
            case 5:
                SendControl(exchange.Protocol, 6, id, body);
                throw new IOException("PPP ピアがリンクまたは IPv4 設定を終了しました。");
            case 2 or 3 or 4 or 6 or 7: return;
            case 14 or 15 when exchange.Protocol == Ccp: return; // MPPE stateless keys resynchronize by coherency count.
            default:
                SendControl(exchange.Protocol, 7, ++_id, packet[..Math.Min(packet.Length, _peerMru - 4)]);
                return;
        }
    }

    private byte[] AuthOption() => _request.Profile.PppAuth switch
    {
        PppAuth.Pap => [3, 4, 0xc0, 0x23], PppAuth.Chap => [3, 5, 0xc2, 0x23, 5], _ => [3, 5, 0xc2, 0x23, 0x81]
    };

    private void AnswerRequest(Exchange exchange, byte id, ReadOnlySpan<byte> request)
    {
        using var reject = new MemoryStream();
        using var nak = new MemoryStream();
        var options = request;
        uint magic = 0, remote = 0;
        ushort mru = 1500;
        bool haveOption = false;
        Span<bool> seen = stackalloc bool[256];
        seen.Clear();
        while (NextOption(ref options, out var option))
        {
            if (seen[option[0]]) throw new InvalidDataException("PPP Configure-Request のオプションが重複しています。");
            seen[option[0]] = true;
            if (exchange == _lcp)
            {
                switch (option[0])
                {
                    case 1 when option.Length == 4:
                        mru = Wire.U16(option, 2);
                        if (mru < 576) nak.Write([1, 4, 2, 64]);
                        break;
                    case 2 when option.Length == 6: break; // ACCM applies only to an asynchronous link.
                    case 3:
                        haveOption = true;
                        if (!option.SequenceEqual(AuthOption())) nak.Write(AuthOption());
                        break;
                    case 5 when option.Length == 6:
                        magic = Wire.U32(option, 2);
                        if (magic == _magic) nak.Write(Wire.Join([5, 6], Wire.Bytes(Wire.RandomSpi())));
                        break;
                    case 7 or 8 when option.Length == 2: break; // Accept compressed receive forms, send the full protocol field.
                    default: reject.Write(option); break;
                }
            }
            else if (exchange == _ipcp)
            {
                if (option is [3, 6, ..]) remote = Wire.U32(option, 2);
                else reject.Write(option);
            }
            else if (exchange == _ccp && option[0] == 18 && option.Length == 6)
            {
                haveOption = true;
                if (!option.SequenceEqual(MppeOption)) nak.Write(MppeOption);
            }
            else reject.Write(option);
        }
        if (!options.IsEmpty) throw new InvalidDataException("PPP の設定オプションの長さが不正です。");
        if (!haveOption && exchange == _lcp) nak.Write(AuthOption());
        if (!haveOption && exchange == _ccp) nak.Write(MppeOption);
        if (reject.Length != 0) { SendControl(exchange.Protocol, 4, id, reject.ToArray()); return; }
        if (nak.Length != 0) { SendControl(exchange.Protocol, 3, id, nak.ToArray()); return; }
        if (exchange == _lcp) { _peerMru = mru; _peerMagic = magic; }
        if (exchange == _ipcp) _remoteAddress = remote;
        exchange.RemoteAck = true;
        exchange.RemoteId = id;
        exchange.RemoteOptions = request.ToArray();
        SendControl(exchange.Protocol, 2, id, request);
    }

    private void UpdateOptions(Exchange exchange, byte code, ReadOnlySpan<byte> body)
    {
        ReadOnlySpan<byte> changed = body;
        using var result = new MemoryStream();
        Dictionary<byte, byte[]> replacements = [];
        while (NextOption(ref changed, out var option))
        {
            if (!replacements.TryAdd(option[0], option.ToArray())) return;
        }
        if (!changed.IsEmpty || body.IsEmpty) return;
        if (exchange == _ccp)
            throw new IOException("PPTP ピアが 128 ビット・ステートレス MPPE を受け付けませんでした。");
        ReadOnlySpan<byte> current = exchange.Options;
        while (NextOption(ref current, out var option))
        {
            if (!replacements.TryGetValue(option[0], out byte[]? proposed)) { result.Write(option); continue; }
            if (code == 4)
            {
                if (!option.SequenceEqual(proposed)) return;
                if (exchange == _ipcp && option[0] == 3) throw new IOException("PPP ピアが IPCP の IPv4 アドレス要求を拒否しました。");
                continue;
            }
            if (proposed.Length != option.Length) return;
            if (exchange == _ipcp) result.Write(proposed);
            else if (option[0] == 1 && Wire.U16(proposed, 2) is >= 576 and <= 1500) result.Write(proposed);
            else if (option[0] == 5) result.Write(Wire.Join([5, 6], Wire.Bytes(_magic)));
        }
        Change(exchange, result.ToArray());
    }

    private static bool NextOption(ref ReadOnlySpan<byte> data, out ReadOnlySpan<byte> option)
    {
        option = [];
        if (data.Length < 2 || data[1] < 2 || data[1] > data.Length) return false;
        int size = data[1];
        option = data[..size];
        data = data[size..];
        return true;
    }

    private void RejectProtocol(ushort protocol, ReadOnlySpan<byte> body) =>
        SendControl(Lcp, 8, ++_id, Wire.Join(Wire.Bytes(protocol), body[..Math.Min(body.Length, _peerMru - 6)].ToArray()));

    private void SendPap(long now)
    {
        if (_papRetries++ >= 6) throw new TimeoutException("PPP PAP の認証応答がありません。");
        byte[] password = Encoding.UTF8.GetBytes(_request.Secrets.Password);
        byte[]? body = null;
        try
        {
            if (password.Length > 255) throw new ArgumentException("PAP のパスワードは UTF-8 で 255 バイト以内です。");
            body = Wire.Join([(byte)_user.Length], _user, [(byte)password.Length], password);
            SendControl(Pap, 1, _papId, body);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(password);
            if (body != null) CryptographicOperations.ZeroMemory(body);
        }
        _papRetry = now + 2500;
    }

    private void HandlePap(byte code, byte id, ReadOnlySpan<byte> body)
    {
        if (id != _papId || _papRetries == 0 || body.IsEmpty || body.Length != 1 + body[0]) return;
        if (code == 2) _authenticated = true;
        if (code == 3) throw new UnauthorizedAccessException("PPP PAP のユーザー認証に失敗しました。");
    }

    private void HandleChap(byte code, byte id, ReadOnlySpan<byte> body)
    {
        if (code == 1 && body.Length > 1 && body[0] > 0 && body.Length > body[0])
        {
            ReadOnlySpan<byte> challenge = body.Slice(1, body[0]);
            if (_cachedChallenge != null && _chapId == id && challenge.SequenceEqual(_cachedChallenge))
            { SendControl(Chap, 2, id, _cachedResponse!); return; }
            if (_authenticated) throw new IOException("PPP ピアが動作中のリンクに再認証を要求しました。");
            _chapId = id;
            _cachedChallenge = challenge.ToArray();
            if (_request.Profile.PppAuth == PppAuth.MschapV2) SendMsChap(challenge, id);
            else
            {
                byte[] secret = Encoding.UTF8.GetBytes(_request.Secrets.Password);
                using var md5 = IncrementalHash.CreateHash(HashAlgorithmName.MD5);
                try
                {
                    md5.AppendData([id]); md5.AppendData(secret); md5.AppendData(challenge);
                    _cachedResponse = Wire.Join([16], md5.GetHashAndReset(), _user);
                }
                finally { CryptographicOperations.ZeroMemory(secret); }
                SendControl(Chap, 2, id, _cachedResponse);
            }
        }
        if (id != _chapId || _cachedResponse == null) return;
        if (code == 4) throw new UnauthorizedAccessException("PPP CHAP のユーザー認証に失敗しました。");
        if (code != 3 || _authenticated) return;
        if (_request.Profile.PppAuth == PppAuth.MschapV2)
        {
            if (body.Length < 42 || !body.StartsWith("S="u8)) throw new CryptographicException("MS-CHAPv2 のサーバー認証応答がありません。");
            byte[] received;
            try { received = Convert.FromHexString(Encoding.ASCII.GetString(body.Slice(2, 40))); }
            catch (FormatException) { throw new CryptographicException("MS-CHAPv2 のサーバー認証応答の形式が不正です。"); }
            if (!CryptographicOperations.FixedTimeEquals(received, _authenticator))
                throw new CryptographicException("MS-CHAPv2 のサーバー認証応答が一致しません。");
        }
        _authenticated = true;
    }

    private void SendMsChap(ReadOnlySpan<byte> challenge, byte id)
    {
        if (challenge.Length != 16) throw new InvalidDataException("MS-CHAPv2 のチャレンジ長が異常です。");
        byte[] peer = RandomNumberGenerator.GetBytes(16);
        byte[] input = MsChapV2.ChallengeHash(peer, challenge, _request.Profile.UserName);
        byte[] hash = MsChapV2.PasswordHash(_request.Secrets.Password);
        byte[] doubleHash = MsChapV2.Md4(hash);
        try
        {
            byte[] nt = MsChapV2.NtResponse(input, hash);
            _authenticator = MsChapV2.Authenticator(doubleHash, nt, input);
            if (_mppe)
            {
                if (_masterKey != null) CryptographicOperations.ZeroMemory(_masterKey);
                _masterKey = MsChapV2.MasterKey(doubleHash, nt);
            }
            _cachedResponse = Wire.Join([49], peer, new byte[8], nt, [0], _user);
            SendControl(Chap, 2, id, _cachedResponse);
        }
        finally { CryptographicOperations.ZeroMemory(hash); CryptographicOperations.ZeroMemory(doubleHash); }
    }

    private void Progress()
    {
        if (_lcp.Ready && _request.Profile.PppAuth == PppAuth.Pap && _papRetries == 0)
        { _papId = ++_id; SendPap(Environment.TickCount64); }
        if (_authenticated && !_ipcp.Started)
        {
            _log($"PPP {_request.Profile.PppAuth} の認証が完了しました。LCP ピア MRU {_peerMru}。");
            if (_mppe) Begin(_ccp, MppeOption);
            bool dns = _request.Profile.UseVpnDns;
            Begin(_ipcp, dns ? [3, 6, 0, 0, 0, 0, 129, 6, 0, 0, 0, 0, 131, 6, 0, 0, 0, 0] : [3, 6, 0, 0, 0, 0]);
        }
        if (_up || !_ipcp.Ready || _mppe && !_ccp.Ready) return;
        ReadOnlySpan<byte> options = _ipcp.Options;
        while (NextOption(ref options, out var option))
        {
            uint value = Wire.U32(option, 2);
            if (option[0] == 3) _localAddress = value;
            if (option[0] == 129) _dns1 = value;
            if (option[0] == 131) _dns2 = value;
        }
        var address = Ipv4Prefix.FromUInt32(_localAddress);
        if (!Wire.IsUnicast(address)) throw new InvalidDataException("IPCP で使用可能な IPv4 アドレスが得られませんでした。");
        int mtu = Math.Min(_peerMru, _request.Profile.Mtu);
        if (_mppe)
        {
            _encrypt = new Mppe128(_masterKey, true);
            _decrypt = new Mppe128(_masterKey, false);
            CryptographicOperations.ZeroMemory(_masterKey);
            _masterKey = null;
            mtu = Math.Min(mtu, _peerMru - 4);
            if (mtu < 576) throw new InvalidDataException("MPPE を含む PPP MRU が小さすぎます。");
            _sendBuffer = new byte[1504];
            _receiveBuffer = new byte[1510];
            _log("CCP で 128 ビット・ステートレス MPPE を確立しました。");
        }
        var dnsServers = new[] { _dns1, _dns2 }.Distinct().Select(Ipv4Prefix.FromUInt32).Where(Wire.IsUnicast).ToArray();
        Link = new Ipv4Link(address, _remoteAddress == 0 ? null : Ipv4Prefix.FromUInt32(_remoteAddress), dnsServers, mtu);
        _up = true;
        _lastEcho = Environment.TickCount64;
    }

    public void SendIpv4(ReadOnlySpan<byte> packet)
    {
        if (!_up || packet.Length > Link!.Mtu) return;
        if (_encrypt == null) _tunnel.Send(Ip, packet);
        else
        {
            int length = _encrypt.Seal(packet, _sendBuffer);
            _tunnel.Send(Mpp, _sendBuffer.AsSpan(0, length));
        }
    }

    public async ValueTask<ReadOnlyMemory<byte>> ReceiveIpv4Async(CancellationToken ct)
    {
        while (true)
        {
            var ip = Decode(await _tunnel.ReceiveAsync(ct).ConfigureAwait(false));
            if (!ip.IsEmpty) return ip;
        }
    }

    public void Tick(long now)
    {
        _tunnel.Tick(now);
        lock (_gate)
        {
            if (!_up)
            {
                Retry(_lcp, now); Retry(_ipcp, now); Retry(_ccp, now);
                if (_papRetries > 0 && !_authenticated && now >= _papRetry) SendPap(now);
                return;
            }
            int interval = _request.Profile.EchoSeconds * 1000;
            if (interval == 0 || _echoRejected) return;
            if (!_waitingEcho && now - _lastEcho >= interval)
            { _waitingEcho = true; _echoRetries = 0; _echoDue = now; }
            if (!_waitingEcho || now < _echoDue) return;
            if (_echoRetries++ == 3) throw new TimeoutException("PPP LCP Echo の応答がありません。");
            _echoId = ++_id;
            SendControl(Lcp, 9, _echoId, Wire.Bytes(_magic));
            _echoDue = now + 5000;
            _lastEcho = now;
        }
    }

    private void Retry(Exchange exchange, long now)
    { if (exchange.Started && !exchange.LocalAck && now >= exchange.RetryAt) SendRequest(exchange, now); }

    public void Dispose()
    {
        _encrypt?.Dispose(); _decrypt?.Dispose();
        if (_masterKey != null) CryptographicOperations.ZeroMemory(_masterKey);
        if (_cachedResponse != null) CryptographicOperations.ZeroMemory(_cachedResponse);
        if (_sendBuffer != null) CryptographicOperations.ZeroMemory(_sendBuffer);
        if (_receiveBuffer != null) CryptographicOperations.ZeroMemory(_receiveBuffer);
    }
}
