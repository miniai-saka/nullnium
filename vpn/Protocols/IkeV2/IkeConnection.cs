using System.Net;
using System.Security.Cryptography;

namespace Nullnium.IkeV2.Protocol;

internal sealed partial class IkeConnection : IDisposable
{
    private static readonly int[] RetransmitMs = [1000, 2000, 4000, 8000, 16000];
    private static readonly byte[] SigHashes = [0, 2, 0, 3, 0, 4];
    private readonly VpnProfile _profile;
    private readonly VpnLog _log;
    private readonly IkeTransport _link;
    private Association? _primary;
    private Association? _retired;
    private bool _fragment;
    private bool _mobike;
    private bool _authenticated;
    private bool _closed;
    private long _childDue;
    private long _ikeDue;
    private long _retiredUntil;
    private Exchange? _outstanding;
    private uint _mobilitySignal;

    public IkeConnection(VpnProfile profile, IPAddress endpoint, VpnLog log, int initPort = 500, int natPort = 4500)
    {
        _profile = profile;
        _log = log;
        _link = new(endpoint, initPort, natPort);
    }

    public TunnelConfiguration Configuration { get; private set; } = null!;
    public EspState Data { get; private set; } = null!;
    public IkeTransport Transport => _link;

    private ChildSa.IPAddressAndMtu InnerLink =>
        new(IpNumbers.ToUInt32(Configuration.Address), (ushort)_profile.Mtu);

    public async Task AuthenticateAsync(byte[] secret, CancellationToken cancel)
    {
        if (_profile.Authentication != Authentication.Certificate && secret.Length == 0)
            throw new IkeException("認証用の PSK またはパスワードを入力してください。");
        using var client = _profile.Authentication == Authentication.Certificate
            ? new ClientCertificate(_profile, secret) : null;
        var phase = await PerformInitAsync(cancel).ConfigureAwait(false);
        var ike = _primary!;
        ushort[] hashes = phase.Hashes;

        string idText = _profile.LocalIdentity.Length == 0 ? _profile.UserName : _profile.LocalIdentity;
        IdentityKind idKind = _profile.LocalIdentity.Length == 0 && _profile.Authentication == Authentication.EapMschapV2
            ? IdentityKind.KeyId : _profile.LocalIdentityKind;
        var idi = IkeAuthentication.Identity(PayloadType.Idi, idKind, idText, client?.Leaf);
        byte[] initiatorProof = IkeAuthentication.SignedOctets(ike.Keys.Suite.Prf, phase.Request, phase.Nr, ike.Keys.SkPi,
            idi.Data.Span);
        var request = new List<Payload> { idi };
        if (client != null)
            request.AddRange(client.Payloads());
        if (_profile.Authentication != Authentication.Psk)
            request.Add(new(PayloadType.CertReq, new byte[] { 4 }));
        if (_profile.ServerIdentity.Length != 0)
        {
            request.Add(IkeAuthentication.Identity(PayloadType.Idr,
                IpNumbers.TryIPv4(_profile.ServerIdentity, out _) ? IdentityKind.IPv4 : IdentityKind.Fqdn,
                _profile.ServerIdentity));
        }
        if (_profile.Authentication == Authentication.Psk)
            request.Add(IkeAuthentication.SharedProof(ike.Keys.Suite.Prf, secret, initiatorProof));
        else if (client != null)
            request.Add(IkeAuthentication.Sign(client.Leaf, initiatorProof, hashes));

        uint espSpi = Wire.RandomSpi32();
        var offer = Proposal.Offer(false, espSpi, 0);
        Selector[] offeredLocal = [Selector.Any];
        var use = IpPrefix.ParseList(_profile.IncludedNetworks);
        Selector[] offeredRemote = _profile.DefaultRoute || use.Count == 0 ? [Selector.Any] :
            use.Select(net => Selector.Any with { First = net.Network, Last = net.Last }).ToArray();
        request.Add(TunnelConfiguration.Request());
        request.Add(Proposal.Encode(offer));
        request.Add(Selector.Encode(PayloadType.Tsi, offeredLocal));
        request.Add(Selector.Encode(PayloadType.Tsr, offeredRemote));
        if (_profile.Mobike)
            request.Add(Payload.Notification(NotifyType.Mobike));

        var response = await ProtectedAsync(ike, Exchange.Auth, request, cancel).ConfigureAwait(false);
        var notifications = Notification.Read(response);
        Notification.ThrowErrors(notifications, Exchange.Auth);

        var idr = Payload.Get(response, PayloadType.Idr);
        Wire.Require(idr.Length > 4, "IKE_AUTH の対向 ID が無効です。");
        byte[] responderProof = IkeAuthentication.SignedOctets(ike.Keys.Suite.Prf, phase.Response, phase.Ni,
            ike.Keys.SkPr, idr.Span);
        if (_profile.Authentication == Authentication.Psk)
        {
            IkeAuthentication.RequireIdentity(idr.Span, _profile.ServerIdentity);
            IkeAuthentication.VerifyShared(ike.Keys.Suite.Prf, secret, responderProof, Payload.Get(response, PayloadType.Auth).Span);
        }
        else
        {
            IkeAuthentication.VerifyServer(_profile, response, idr.Span, responderProof, hashes);
        }

        bool peerMobike = notifications.Any(n => n.Type == NotifyType.Mobike);
        if (_profile.Authentication == Authentication.EapMschapV2)
        {
            using var eap = new MschapV2(_profile.UserName, secret);
            for (int round = 0; ; round++)
            {
                Wire.Require(round < 12, "EAP の往復回数が上限を超えました。");
                var message = Payload.Get(response, PayloadType.Eap);
                if (!message.IsEmpty && message.Span[0] == 3)
                {
                    var auth = IkeAuthentication.SharedProof(ike.Keys.Suite.Prf, eap.Finish(message.Span), initiatorProof);
                    response = await ProtectedAsync(ike, Exchange.Auth, [auth], cancel).ConfigureAwait(false);
                    notifications = Notification.Read(response);
                    Notification.ThrowErrors(notifications, Exchange.Auth);
                    IkeAuthentication.VerifyShared(ike.Keys.Suite.Prf, eap.Finish(message.Span), responderProof,
                        Payload.Get(response, PayloadType.Auth).Span);
                    peerMobike |= notifications.Any(n => n.Type == NotifyType.Mobike);
                    break;
                }
                var answer = eap.Process(message.Span);
                response = await ProtectedAsync(ike, Exchange.Auth, [answer], cancel).ConfigureAwait(false);
                Notification.ThrowErrors(Notification.Read(response), Exchange.Auth);
            }
        }

        _authenticated = true;
        Configuration = TunnelConfiguration.Read(response);
        var (selected, suite) = Proposal.Accept(Proposal.Read(Payload.Get(response, PayloadType.Sa).Span), offer);
        var local = Selector.Read(response, PayloadType.Tsi);
        var remote = Selector.Read(response, PayloadType.Tsr);
        Selector.VerifyNarrowing(local, offeredLocal);
        Selector.VerifyNarrowing(remote, offeredRemote);
        Wire.Require(local.Any(ts => ts.Contains(InnerLink.Address)), "割り当てられた内部 IPv4 は TSi の範囲外です。");
        Data = new(new(suite, ike.Keys, espSpi, (uint)selected.Spi, InnerLink,
            local, remote, true, phase.Ni, phase.Nr, []));
        _mobike = _profile.Mobike && peerMobike;
        _log.Write($"IKE_AUTH 成功。ESP {suite}、内部 IPv4 {Configuration.Address}/{Configuration.Prefix}。");
        _log.Debug($"TSi {FormatSelectors(local)} / TSr {FormatSelectors(remote)}");
        _log.Debug($"構成 DNS {string.Join(", ", (IEnumerable<IPAddress>)Configuration.Dns)} / MOBIKE {(_mobike ? "有効" : "無効")}。");
        ResetChildTimer();
        ResetIkeTimer();
    }

    private static string FormatSelectors(Selector[] selectors) => string.Join(", ",
        selectors.Select(ts => $"{IpNumbers.ToAddress(ts.First)}–{IpNumbers.ToAddress(ts.Last)} [{ts.Protocol}/{ts.FirstPort}–{ts.LastPort}]"));

    private async Task<(byte[] Request, byte[] Response, byte[] Ni, byte[] Nr, ushort[] Hashes)>
        PerformInitAsync(CancellationToken cancel)
    {
        ulong spiI = Wire.RandomSpi64();
        byte[] ni = RandomNumberGenerator.GetBytes(32);
        ushort group = (ushort)_profile.DhGroup;
        byte[] cookie = [];
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        timeout.CancelAfter(TimeSpan.FromSeconds(90));
        var offered = Proposal.Offer(true, 0, group);
        int retries = 0;
        while (retries++ < 6)
        {
            using var key = KeyAgreement.Create(group);
            for (int c = 0; c < 4; c++)
            {
                List<Payload> items = [];
                if (cookie.Length != 0)
                    items.Add(Payload.Notification(NotifyType.Cookie, cookie));
                items.Add(Proposal.Encode(offered));
                items.Add(Payload.KeyExchange(group, key.Public));
                items.Add(new(PayloadType.Nonce, ni));
                // Deliberately report a different address to negotiate RFC 3948 even on a public local address.
                var forced = new IPEndPoint(IPAddress.Any, _link.Local.Port);
                items.Add(Payload.Notification(NotifyType.NatSource, Notification.NatHash(spiI, 0, forced)));
                items.Add(Payload.Notification(NotifyType.NatDestination, Notification.NatHash(spiI, 0, _link.Remote)));
                items.Add(Payload.Notification(NotifyType.Fragmentation));
                if (_profile.Authentication != Authentication.Psk)
                    items.Add(Payload.Notification(NotifyType.SignatureHashAlgorithms, SigHashes));

                var header = new IkeHeader(spiI, 0, PayloadType.None, Exchange.Init, true, false, 0);
                byte[] sent = header.Encode([..items]);
                _log.Debug($"IKE_SA_INIT を UDP/{_link.Remote.Port} に送信します (DH{group})。");
                var (packet, received, response) = await ClearAsync(spiI, sent, timeout.Token).ConfigureAwait(false);
                var notifications = Notification.Read(response);
                var returnedCookie = notifications.FirstOrDefault(n => n.Type == NotifyType.Cookie);
                if (!returnedCookie.Data.IsEmpty && response.All(p => p.Type is PayloadType.Notify or PayloadType.Vendor))
                {
                    Wire.Require(returnedCookie.Data.Length <= 64 && returnedCookie.Protocol == 0 && returnedCookie.Spi.IsEmpty,
                        "COOKIE 通知が無効です。");
                    if (c == 3)
                        throw new IkeException("IKE_SA_INIT の COOKIE 再試行回数が上限に達しました。");
                    cookie = returnedCookie.Data.ToArray();
                    continue;
                }

                var invalid = notifications.FirstOrDefault(n => n.Type == NotifyType.InvalidKe);
                if (invalid.Type == NotifyType.InvalidKe)
                {
                    ushort requested = invalid.Data.Length == 2 ? Wire.U16(invalid.Data.Span) : (ushort)0;
                    Wire.Require(requested is 14 or 19 or 20 && requested != group, "対向が未対応の DH グループを要求しました。");
                    group = requested;
                    cookie = [];
                    break;
                }
                Notification.ThrowErrors(notifications, Exchange.Init);
                Wire.Require(received.SpiR != 0, "対向 IKE SPI が無効です。");
                var (_, suite) = Proposal.Accept(Proposal.Read(Payload.Get(response, PayloadType.Sa).Span), offered);
                Wire.Require(suite.Dh == group, "IKE_SA_INIT の DH が一致しません。");
                byte[] nr = Payload.ReadNonce(response, Math.Max(16, IkeCrypto.PrfSize(suite.Prf) / 2));
                var natSrc = notifications.Where(n => n.Type == NotifyType.NatSource && n.Data.Length == 20 &&
                    n.Spi.IsEmpty && n.Protocol == 0).ToArray();
                var natDst = notifications.FirstOrDefault(n => n.Type == NotifyType.NatDestination && n.Data.Length == 20 &&
                    n.Spi.IsEmpty && n.Protocol == 0);
                if (natSrc.Length == 0 || natDst.Type != NotifyType.NatDestination)
                    throw new IkeException("対向が NAT-T を提示しませんでした。UDP で ESP を輸送できません。");
                byte[] expectedRemote = Notification.NatHash(spiI, received.SpiR, _link.Remote);
                bool natDetected = !natSrc.Any(n => n.Data.Span.SequenceEqual(expectedRemote)) ||
                    !natDst.Data.Span.SequenceEqual(Notification.NatHash(spiI, received.SpiR, _link.Local));
                byte[] shared = key.Calculate(Payload.ReadKe(response, group));
                try { _primary = new(spiI, received.SpiR, true, IkeKeys.Derive(suite, true, spiI, received.SpiR, ni, nr, shared), 1); }
                finally { CryptographicOperations.ZeroMemory(shared); }
                _fragment = notifications.Any(n => n.Type == NotifyType.Fragmentation);
                ushort[] hashes = [];
                if (_profile.Authentication != Authentication.Psk)
                {
                    var h = notifications.FirstOrDefault(n => n.Type == NotifyType.SignatureHashAlgorithms);
                    Wire.Require(h.Data.Length <= 128 && (h.Data.Length & 1) == 0, "署名ハッシュの Notify が無効です。");
                    hashes = new ushort[h.Data.Length / 2];
                    for (int i = 0; i < hashes.Length; i++)
                        hashes[i] = Wire.U16(h.Data.Span[(i * 2)..]);
                }
                _link.Float();
                _log.Write($"IKE_SA_INIT 成功。{suite}、UDP/{_link.Remote.Port}、NAT 検出 {(natDetected ? "あり" : "なし")}。");
                return (sent, packet, ni, nr, hashes);
            }
        }
        throw new IkeException("IKE_SA_INIT の COOKIE または DH 再試行回数が上限に達しました。");
    }

    private async Task<(byte[] Bytes, IkeHeader Header, List<Payload> Response)> ClearAsync(ulong spiI,
        byte[] request, CancellationToken cancel)
    {
        foreach (int ms in RetransmitMs)
        {
            _link.SendIke([request]);
            using var interval = CancellationTokenSource.CreateLinkedTokenSource(cancel);
            interval.CancelAfter(ms);
            try
            {
                while (true)
                {
                    byte[] packet = await _link.ReadIkeAsync(interval.Token).ConfigureAwait(false);
                    try
                    {
                        var header = IkeHeader.Read(packet);
                        if (header.SpiI == spiI && !header.Initiator && header.Response && header.MessageId == 0 &&
                            header.Exchange == Exchange.Init)
                            return (packet, header, Payload.Read(header.First, packet.AsMemory(IkeHeader.Size)));
                    }
                    catch (WireException) { }
                }
            }
            catch (OperationCanceledException) when (!cancel.IsCancellationRequested) { }
        }
        throw new IkeException("IKE_SA_INIT 応答がありません (UDP/500)。", retryable: true);
    }

    private async Task<List<Payload>> ProtectedAsync(Association association, Exchange exchange,
        IReadOnlyList<Payload> request, CancellationToken cancel, bool shortTimeout = false)
    {
        if (association.Outgoing == uint.MaxValue)
            throw new IkeException("IKE メッセージ ID の上限に達しました。", retryable: true);
        uint id = association.Outgoing;
        byte[][] datagrams = _link.Frame(association.Keys.Seal(association.Header(exchange, false, id), request, _fragment));
        var fragments = new FragmentCollector();
        Exchange? saved = _outstanding;
        _outstanding = exchange;
        try
        {
            foreach (int ms in shortTimeout ? new[] { 1200 } : RetransmitMs)
            {
                _link.SendIke(datagrams);
                using var interval = CancellationTokenSource.CreateLinkedTokenSource(cancel);
                interval.CancelAfter(ms);
                try
                {
                    while (true)
                    {
                        byte[] packet = await _link.ReadIkeAsync(interval.Token).ConfigureAwait(false);
                        if (!TryHeader(packet, out var received))
                            continue;
                        if (!received.Response)
                        {
                            if (_authenticated)
                                OnPeerRequest(packet, received);
                            if (_closed)
                                throw new IkeException("対向が IKE SA を切断しました。", retryable: true);
                            continue;
                        }
                        if (!association.Matches(received) || received.MessageId != id || received.Exchange != exchange)
                            continue;
                        var part = association.Keys.Open(packet, received, _fragment);
                        if (part == null)
                            continue;
                        var collected = fragments.Accept(received, part.Value);
                        if (collected == null)
                            continue;
                        association.Outgoing++;
                        _link.MarkAuthenticated();
                        return collected;
                    }
                }
                catch (OperationCanceledException) when (!cancel.IsCancellationRequested) { }
            }
            throw new IkeException($"{exchange} 応答がタイムアウトしました (UDP/{_link.Remote.Port})。", retryable: true);
        }
        finally { _outstanding = saved; }
    }

    private static bool TryHeader(byte[] packet, out IkeHeader header)
    {
        try { header = IkeHeader.Read(packet); return true; }
        catch (WireException) { header = default; return false; }
    }

    private sealed class Association(ulong spii, ulong spir, bool initiator, IkeKeys keys, uint outgoing) : IDisposable
    {
        public IkeKeys Keys { get; } = keys;
        public ulong SpiI => spii;
        public ulong SpiR => spir;
        public bool IsInitiator => initiator;
        public uint Outgoing { get; set; } = outgoing;
        public uint Incoming { get; set; }
        public Exchange LastExchange { get; set; }
        public byte[][]? LastResponse { get; set; }
        public FragmentCollector Fragments { get; } = new();
        public IkeHeader Header(Exchange exchange, bool response, uint id) =>
            new(spii, spir, PayloadType.None, exchange, initiator, response, id);
        public bool Matches(IkeHeader header) => header.SpiI == spii && header.SpiR == spir && header.Initiator != initiator;
        public void Dispose() => Keys.Dispose();
    }

    public void Dispose()
    {
        _link.Dispose();
        _primary?.Dispose();
        _retired?.Dispose();
        Data?.Dispose();
    }
}
