using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Threading.Channels;

namespace Nullnium.IkeV2.Protocol;

internal sealed partial class IkeConnection
{
    private static long Due(int seconds)
    {
        int spare = RandomNumberGenerator.GetInt32(Math.Max(seconds / 16, 1));
        return Environment.TickCount64 + (seconds - spare) * 1000L;
    }

    private void ResetChildTimer() => _childDue = Due(_profile.ChildRekeySeconds);
    private void ResetIkeTimer() => _ikeDue = Due(_profile.IkeRekeySeconds);

    public async Task MaintainAsync(CancellationToken cancel)
    {
        if (_mobike)
            NetworkChange.NetworkAddressChanged += AddressChanged;
        try
        {
            while (true)
            {
                cancel.ThrowIfCancellationRequested();
                Data.Prune();
                long now = Environment.TickCount64;
                if (_retired != null && now >= _retiredUntil)
                {
                    _retired.Dispose();
                    _retired = null;
                }
                if (_mobike && Interlocked.Exchange(ref _mobilitySignal, 0) != 0 &&
                    _link.RebindIfAddressChanged())
                {
                    await UpdateMobikeAsync(cancel).ConfigureAwait(false);
                    continue;
                }
                if (now >= _ikeDue || _primary!.Outgoing >= 0xfff00000)
                {
                    await RekeyIkeAsync(cancel).ConfigureAwait(false);
                    continue;
                }
                if (now >= _childDue || Data.Active.SequenceNearLimit)
                {
                    await RekeyChildAsync(cancel).ConfigureAwait(false);
                    continue;
                }

                long dpdRemaining = _profile.DpdSeconds * 1000L - _link.IdleReceiveMs;
                if (dpdRemaining <= 0)
                {
                    var response = await ProtectedAsync(_primary!, Exchange.Info, [], cancel).ConfigureAwait(false);
                    Notification.ThrowErrors(Notification.Read(response), Exchange.Info);
                    _log.Debug("INFORMATIONAL / DPD 応答を受信しました。");
                    continue;
                }
                long keepRemaining = 20000 - _link.IdleSendMs;
                if (keepRemaining <= 0)
                {
                    _link.SendKeepalive();
                    continue;
                }

                using var tick = CancellationTokenSource.CreateLinkedTokenSource(cancel);
                long timer = Math.Min(_ikeDue - now, _childDue - now);
                int milliseconds = (int)Math.Max(1, Math.Min(timer,
                    Math.Min(keepRemaining, Math.Min(dpdRemaining, _mobike ? 3000 : 20000))));
                tick.CancelAfter(milliseconds);
                try
                {
                    byte[] packet = await _link.ReadIkeAsync(tick.Token).ConfigureAwait(false);
                    if (TryHeader(packet, out var header) && !header.Response)
                        OnPeerRequest(packet, header);
                    if (_closed)
                        throw new IkeException("対向が VPN の SA を切断しました。", retryable: true);
                }
                catch (OperationCanceledException) when (!cancel.IsCancellationRequested) { }
                catch (ChannelClosedException ex) when (!cancel.IsCancellationRequested)
                {
                    throw new IkeException($"パケット受信を続けられません ({ex.InnerException?.Message ?? ex.Message})。", true);
                }
            }
        }
        finally
        {
            if (_mobike)
                NetworkChange.NetworkAddressChanged -= AddressChanged;
        }
    }

    private void AddressChanged(object? sender, EventArgs e) => Interlocked.Exchange(ref _mobilitySignal, 1);

    private async Task UpdateMobikeAsync(CancellationToken cancel)
    {
        var association = _primary!;
        byte[] cookie = RandomNumberGenerator.GetBytes(16);
        List<Payload> payloads =
        [
            Payload.Notification(NotifyType.UpdateSaAddresses),
            Payload.Notification(NotifyType.NatSource, Notification.NatHash(association.SpiI, association.SpiR,
                new IPEndPoint(IPAddress.Any, _link.Local.Port))),
            Payload.Notification(NotifyType.NatDestination, Notification.NatHash(association.SpiI, association.SpiR, _link.Remote)),
            Payload.Notification(NotifyType.Cookie2, cookie)
        ];
        var update = await ProtectedAsync(association, Exchange.Info, payloads, cancel).ConfigureAwait(false);
        var notices = Notification.Read(update);
        Notification.ThrowErrors(notices, Exchange.Info);
        if (!notices.Any(n => n.Type == NotifyType.Cookie2 && n.Data.Span.SequenceEqual(cookie)))
            throw new IkeException("MOBIKE の到達確認を完了できませんでした。", true);
        _log.Write($"MOBIKE で IPv4 経路を更新しました ({_link.Local.Address})。");
    }

    private void OnPeerRequest(byte[] packet, IkeHeader header)
    {
        var association = _primary!.Matches(header) ? _primary : _retired?.Matches(header) == true ? _retired : null;
        if (association == null || header.MessageId > association.Incoming ||
            header.Exchange is not (Exchange.Info or Exchange.Child))
            return;
        bool duplicate = header.MessageId < association.Incoming;
        if (duplicate && (header.MessageId != association.Incoming - 1 || association.LastExchange != header.Exchange))
            return;
        byte[][]? response = null;
        try
        {
            var fragment = association.Keys.Open(packet, header, _fragment);
            if (fragment == null)
                return;
            if (duplicate)
            {
                if (fragment.Value.Part <= 1 && association.LastResponse != null)
                    _link.SendIke(association.LastResponse);
                return;
            }

            var request = association.Fragments.Accept(header, fragment.Value);
            if (request == null)
                return;
            _link.MarkAuthenticated();
            if (header.Exchange == Exchange.Info)
            {
                response = MakeResponse(association, header, HandleInformation(association, request));
            }
            else if (association != _primary || _outstanding == Exchange.Child)
            {
                response = MakeResponse(association, header, [Payload.Notification(NotifyType.TemporaryFailure)]);
            }
            else
            {
                response = HandlePeerRekey(association, header, request);
            }
        }
        catch (WireException ex) when (!duplicate)
        {
            response = MakeResponse(association, header, ex.Critical is byte critical
                ? [Payload.Notification(NotifyType.UnsupportedCriticalPayload, [critical])]
                : [Payload.Notification(NotifyType.InvalidSyntax)]);
        }
        catch (IkeException) when (!duplicate)
        {
            response = MakeResponse(association, header, [Payload.Notification(NotifyType.NoProposal)]);
        }

        if (response != null)
        {
            association.Incoming++;
            association.LastExchange = header.Exchange;
            association.LastResponse = response;
            _link.SendIke(response);
        }
    }

    private byte[][] MakeResponse(Association sa, IkeHeader h, IReadOnlyList<Payload> response) =>
        _link.Frame(sa.Keys.Seal(sa.Header(h.Exchange, true, h.MessageId), response, _fragment));

    private List<Payload> HandleInformation(Association association, List<Payload> request)
    {
        List<Payload> response = [];
        foreach (var item in request)
        {
            if (item.Type != PayloadType.Delete)
                continue;
            var span = item.Data.Span;
            Wire.Require(span.Length >= 4, "Delete ペイロードが短すぎます。");
            int count = Wire.U16(span[2..]);
            Wire.Require(span.Length == 4 + span[1] * count && count <= 64, "Delete SPI が無効です。");
            if (span[0] == 1)
            {
                Wire.Require(span[1] == 0 && count == 0, "IKE Delete SPI が無効です。");
                if (association == _primary)
                    _closed = true;
                else
                    _retiredUntil = Environment.TickCount64 + 45000;
                return [];
            }
            if (span[0] != 3 || span[1] != 4)
                continue;
            List<uint> deleted = [];
            for (int i = 0; i < count; i++)
            {
                uint spi = Wire.U32(span[(4 + 4 * i)..]);
                uint inbound;
                if (spi == Data.Active.Outbound)
                {
                    inbound = Data.Active.Inbound;
                    _closed = true;
                }
                else
                {
                    inbound = Data.DeletePeerSpi(spi);
                }
                if (inbound != 0)
                    deleted.Add(inbound);
            }
            if (deleted.Count != 0)
                response.Add(Payload.Delete(3, [..deleted]));
        }
        return response;
    }

    private byte[][] HandlePeerRekey(Association association, IkeHeader header, List<Payload> request)
    {
        var proposals = Proposal.Read(Payload.Get(request, PayloadType.Sa).Span);
        var nonce = Payload.ReadNonce(request, Math.Max(16, IkeCrypto.PrfSize(association.Keys.Suite.Prf) / 2));
        byte[] replyNonce = RandomNumberGenerator.GetBytes(32);
        var ke = Payload.Optional(request, PayloadType.Ke);
        ushort? group = ke is { Length: >= 4 } ? Wire.U16(ke.Value.Span) : null;
        if (proposals.All(p => p.Protocol == 1 && p.Spi != 0))
        {
            Wire.Require(group is 14 or 19 or 20, "IKE リキーの DH が無効です。");
            using var dh = KeyAgreement.Create(group!.Value);
            ulong spi = Wire.RandomSpi64();
            var (selected, suite) = Proposal.Choose(proposals, Proposal.Offer(true, spi, group.Value), group);
            ulong theirSpi = proposals.First(p => p.Number == selected.Number).Spi;
            byte[] shared = dh.Calculate(Payload.ReadKe(request, suite.Dh));
            IkeKeys keys;
            try { keys = IkeKeys.Derive(suite, false, theirSpi, spi, nonce, replyNonce, shared, association.Keys); }
            finally { CryptographicOperations.ZeroMemory(shared); }
            var response = MakeResponse(association, header,
                [Proposal.Encode(selected), new(PayloadType.Nonce, replyNonce), Payload.KeyExchange(suite.Dh, dh.Public)]);
            PromoteIke(new(theirSpi, spi, false, keys, 0));
            return response;
        }

        var rekey = Notification.Read(request).FirstOrDefault(n => n.Type == NotifyType.RekeySa);
        if (rekey.Type != NotifyType.RekeySa)
            return MakeResponse(association, header, [Payload.Notification(NotifyType.NoAdditionalSas)]);
        if (rekey.Protocol != 3 || rekey.Spi.Length != 4 || Wire.U32(rekey.Spi.Span) != Data.Active.Outbound)
            return MakeResponse(association, header,
                [Payload.Notification(NotifyType.ChildSaNotFound, protocol: 3,
                    spi: rekey.Spi.Length == 4 ? Wire.U32(rekey.Spi.Span) : 0)]);

        bool pfs = group != null;
        if (pfs && group is not (14 or 19 or 20) || !pfs && _profile.ChildPfs)
        {
            var requested = new byte[2];
            Wire.Put(requested, (ushort)_profile.DhGroup);
            return MakeResponse(association, header, [Payload.Notification(NotifyType.InvalidKe, requested)]);
        }

        var peer = Selector.Read(request, PayloadType.Tsi);
        var local = Selector.Read(request, PayloadType.Tsr);
        var current = Data.Active;
        if (!SameSelectors(peer, current.Remote) || !SameSelectors(local, current.Local))
            return MakeResponse(association, header, [Payload.Notification(NotifyType.TsUnacceptable)]);

        uint newLocalSpi = Wire.RandomSpi32();
        var offer = Proposal.Offer(false, newLocalSpi, (ushort)_profile.DhGroup, pfs);
        var (chosen, chosenSuite) = Proposal.Choose(proposals, offer, group);
        uint remoteSpi = (uint)proposals.First(p => p.Number == chosen.Number).Spi;
        using var pfsKey = pfs ? KeyAgreement.Create(group!.Value) : null;
        byte[] pfsBytes = pfsKey == null ? [] : pfsKey.Calculate(Payload.ReadKe(request, group!.Value));
        try
        {
            List<Payload> responseItems = [Proposal.Encode(chosen), new(PayloadType.Nonce, replyNonce)];
            if (pfsKey != null)
                responseItems.Add(Payload.KeyExchange(group!.Value, pfsKey.Public));
            responseItems.Add(Selector.Encode(PayloadType.Tsi, peer));
            responseItems.Add(Selector.Encode(PayloadType.Tsr, local));
            var response = MakeResponse(association, header, responseItems);
            var next = new ChildSa(chosenSuite, association.Keys, newLocalSpi, remoteSpi,
                InnerLink, local, peer, false, nonce, replyNonce, pfsBytes);
            Data.Install(next, waitForPeer: true);
            ResetChildTimer();
            _log.Write($"対向の Child SA リキーが完了しました。{chosenSuite}。");
            return response;
        }
        finally { CryptographicOperations.ZeroMemory(pfsBytes); }
    }

    private async Task RekeyChildAsync(CancellationToken cancel)
    {
        var sa = _primary!;
        var old = Data.Active;
        ushort group = (ushort)_profile.DhGroup;
        bool pfs = _profile.ChildPfs;
        uint spi = Wire.RandomSpi32();
        var nonce = RandomNumberGenerator.GetBytes(32);
        for (int attempt = 0; attempt < 3; attempt++)
        {
            using var dh = pfs ? KeyAgreement.Create(group) : null;
            var offer = Proposal.Offer(false, spi, group, pfs);
            List<Payload> request =
            [
                Payload.Notification(NotifyType.RekeySa, protocol: 3, spi: old.Inbound),
                Proposal.Encode(offer), new(PayloadType.Nonce, nonce)
            ];
            if (dh != null)
                request.Add(Payload.KeyExchange(group, dh.Public));
            request.Add(Selector.Encode(PayloadType.Tsi, old.Local));
            request.Add(Selector.Encode(PayloadType.Tsr, old.Remote));

            var response = await ProtectedAsync(sa, Exchange.Child, request, cancel).ConfigureAwait(false);
            var n = Notification.Read(response);
            if (Temporary(n, ref _childDue))
                return;
            if (PreserveSa(n, ref _childDue, "Child SA") && !Data.Active.SequenceNearLimit)
                return;
            if (RetryGroup(n, ref group))
            {
                pfs = true;
                continue;
            }
            Notification.ThrowErrors(n, Exchange.Child);
            var (chosen, suite) = Proposal.Accept(Proposal.Read(Payload.Get(response, PayloadType.Sa).Span), offer);
            byte[] theirNonce = Payload.ReadNonce(response, Math.Max(16, IkeCrypto.PrfSize(sa.Keys.Suite.Prf) / 2));
            var local = Selector.Read(response, PayloadType.Tsi);
            var remote = Selector.Read(response, PayloadType.Tsr);
            Wire.Require(SameSelectors(old.Local, local) && SameSelectors(old.Remote, remote),
                "リキーで既存の TS が変更されました。");
            byte[] secret = dh == null ? [] : dh.Calculate(Payload.ReadKe(response, suite.Dh));
            try
            {
                Data.Install(new(suite, sa.Keys, spi, (uint)chosen.Spi, InnerLink,
                    local, remote, true, nonce, theirNonce, secret), waitForPeer: false);
            }
            finally { CryptographicOperations.ZeroMemory(secret); }
            ResetChildTimer();
            _log.Write($"Child SA リキーが完了しました。{suite}。");
            var ack = await ProtectedAsync(sa, Exchange.Info, [Payload.Delete(3, old.Inbound)], cancel).ConfigureAwait(false);
            foreach (var delete in ack.Where(p => p.Type == PayloadType.Delete))
                if (delete.Data.Length == 8 && delete.Data.Span[0] == 3 && delete.Data.Span[1] == 4 &&
                    Wire.U16(delete.Data.Span[2..]) == 1 && Wire.U32(delete.Data.Span[4..]) == old.Outbound)
                    _ = Data.DeletePeerSpi(old.Outbound);
            return;
        }
        throw new IkeException("Child SA リキーの DH グループが決まりませんでした。");
    }

    private async Task RekeyIkeAsync(CancellationToken cancel)
    {
        var old = _primary!;
        ulong spiI = Wire.RandomSpi64();
        ushort group = old.Keys.Suite.Dh;
        byte[] nonce = RandomNumberGenerator.GetBytes(32);
        for (int attempt = 0; attempt < 3; attempt++)
        {
            using var dh = KeyAgreement.Create(group);
            var offer = Proposal.Offer(true, spiI, group);
            var response = await ProtectedAsync(old, Exchange.Child,
                [Proposal.Encode(offer), new(PayloadType.Nonce, nonce), Payload.KeyExchange(group, dh.Public)],
                cancel).ConfigureAwait(false);
            var notifications = Notification.Read(response);
            if (Temporary(notifications, ref _ikeDue))
                return;
            if (PreserveSa(notifications, ref _ikeDue, "IKE SA") && old.Outgoing < 0xfff00000)
                return;
            if (RetryGroup(notifications, ref group))
                continue;
            Notification.ThrowErrors(notifications, Exchange.Child);
            var (selected, suite) = Proposal.Accept(Proposal.Read(Payload.Get(response, PayloadType.Sa).Span), offer);
            byte[] peerNonce = Payload.ReadNonce(response, Math.Max(16, IkeCrypto.PrfSize(old.Keys.Suite.Prf) / 2));
            byte[] shared = dh.Calculate(Payload.ReadKe(response, suite.Dh));
            try { PromoteIke(new(spiI, selected.Spi, true, IkeKeys.Derive(suite, true, spiI, selected.Spi, nonce, peerNonce, shared, old.Keys), 0)); }
            finally { CryptographicOperations.ZeroMemory(shared); }
            try { _ = await ProtectedAsync(old, Exchange.Info, [Payload.Delete(1)], cancel, shortTimeout: true).ConfigureAwait(false); }
            catch (IkeException ex) when (ex.Retryable && !_closed) { _log.Debug(ex.Message); }
            return;
        }
        throw new IkeException("IKE SA リキーの DH グループが決まりませんでした。");
    }

    private static bool SameSelectors(Selector[] first, Selector[] second) =>
        first.All(second.Contains) && second.All(first.Contains);

    private static bool Temporary(List<Notification> n, ref long due)
    {
        if (!n.Any(item => item.Type == NotifyType.TemporaryFailure))
            return false;
        due = Environment.TickCount64 + RandomNumberGenerator.GetInt32(3000, 12000);
        return true;
    }

    private bool PreserveSa(List<Notification> notices, ref long due, string name)
    {
        if (!notices.Any(n => n.Type == NotifyType.NoAdditionalSas))
            return false;
        due = Environment.TickCount64 + 60000;
        _log.Write($"対向が {name} のリキーを拒否したため、現在の SA を使用し続けます。");
        return true;
    }

    private static bool RetryGroup(List<Notification> n, ref ushort group)
    {
        var invalid = n.FirstOrDefault(item => item.Type == NotifyType.InvalidKe);
        if (invalid.Data.Length != 2)
            return false;
        ushort requested = Wire.U16(invalid.Data.Span);
        if (requested is not (14 or 19 or 20))
            return false;
        group = requested;
        return true;
    }

    private void PromoteIke(Association replacement)
    {
        _retired?.Dispose();
        _retired = _primary;
        _retiredUntil = Environment.TickCount64 + 45000;
        _primary = replacement;
        ResetIkeTimer();
        _log.Write($"IKE SA リキーが完了しました。{replacement.Keys.Suite}。");
    }

    public void SendDisconnect()
    {
        if (!_authenticated || _closed || _primary == null)
            return;
        try
        {
            _link.SendIke(_link.Frame(_primary.Keys.Seal(
                _primary.Header(Exchange.Info, false, _primary.Outgoing), [Payload.Delete(1)], _fragment)));
        }
        catch (Exception ex) when (ex is SocketException or InvalidOperationException)
        {
            _log.Debug($"切断通知の送信に失敗しました ({ex.Message})。");
        }
    }
}
