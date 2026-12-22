using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Nullnium.L2tp;

internal sealed class IkePhaseOne : IDisposable
{
    private static readonly byte[] NatVendor = Convert.FromHexString("4A131C81070358455C5728F20E95452F");
    private static readonly byte[] DpdVendor = Convert.FromHexString("AFCAD71368A1F1C96B8696FC77570100");
    private readonly Cng.BlockKey _cipher;
    private readonly byte[] _authKey, _deriveKey;
    private byte[] _phaseIv;
    public byte[] Cookies { get; }
    public CryptoSuite Suite { get; }
    public int Lifetime { get; }
    public bool Dpd { get; }
    public bool Nat { get; }

    private IkePhaseOne(byte[] cookies, IkeTransform selection, byte[] keI, byte[] keR, byte[] shared,
        byte[] skeyid, bool dpd, bool nat)
    {
        Cookies = cookies; Suite = selection.Suite; Lifetime = selection.Lifetime; Dpd = dpd; Nat = nat;
        _deriveKey = Suite.Prf(skeyid, Wire.Join(shared, cookies, [0]));
        _authKey = Suite.Prf(skeyid, Wire.Join(_deriveKey, shared, cookies, [1]));
        byte[] skeyidE = Suite.Prf(skeyid, Wire.Join(_authKey, shared, cookies, [2]));
        byte[] encryptionKey = skeyidE;
        try
        {
            if (Suite.KeySize > skeyidE.Length) encryptionKey = Expand(Suite, skeyidE, [0], Suite.KeySize, false);
            _cipher = new Cng.BlockKey(Suite.CngCipher, encryptionKey.AsSpan(0, Suite.KeySize));
            _phaseIv = Suite.Hash(Wire.Join(keI, keR))[.._cipher.BlockSize];
        }
        finally
        {
            CryptographicOperations.ZeroMemory(skeyidE);
            CryptographicOperations.ZeroMemory(encryptionKey);
        }
    }

    public static async Task<IkePhaseOne> ConnectAsync(ConnectionRequest request, IkeChannel channel, IPAddress local,
        IPAddress peer, Action<string> log, CancellationToken ct)
    {
        var p = request.Profile;
        bool rsa = p.Tunnel == TunnelKind.L2tpRsa, aggressive = p.IkeMode == IkeMode.Aggressive;
        var exchange = aggressive ? IkeExchange.Aggressive : IkeExchange.Main;
        using X509Certificate2? certificate = rsa ? LoadCertificate(p, request.Secrets.CertificatePassword) : null;
        CryptoSuite[] suites = CryptoSuite.Proposals(p.IkeCipher, p.IkeIntegrity);
        DhGroup[] groups = p.DhGroup == DhGroup.Auto
            ? aggressive ? [DhGroup.Modp1024] : [DhGroup.Modp2048, DhGroup.Modp1024] : [p.DhGroup];
        byte[] cookies = new byte[16];
        RandomNumberGenerator.Fill(cookies.AsSpan(0, 8));
        byte[] proposal = IkeSaWire.PhaseOne(suites, groups, rsa);
        byte[] nonce = RandomNumberGenerator.GetBytes(32);
        byte[] id = LocalIdentity(p, local, certificate);
        List<Payload> first = [new(IkePayload.Sa, proposal)];
        Modp? dh = aggressive ? new Modp(groups[0]) : null;
        if (dh != null) first.AddRange([new(IkePayload.KeyExchange, dh.Public), new(IkePayload.Nonce, nonce), new(IkePayload.Identity, id)]);
        first.AddRange([new(IkePayload.Vendor, NatVendor), new(IkePayload.Vendor, DpdVendor)]);
        byte[] reply = await channel.ExchangeAsync(Clear(cookies, exchange, [.. first]), exchange, 0, cookies, true, false, ct);
        reply.AsSpan(8, 8).CopyTo(cookies.AsSpan(8));
        var payloads = ReadClear(reply);
        if (request.Debug) log($"IKE Phase 1 SA 応答 {string.Join(", ", payloads.Select(p => $"{p.Type}({p.Data.Length})"))}。");
        var choice = IkeSaWire.ReadPhaseOne(payloads.Require(IkePayload.Sa), suites, groups, rsa);
        log($"IKE Phase 1: {p.IkeMode}, {choice.Suite.Cipher}/{choice.Suite.Integrity}, DH{(int)choice.Group}。");
        bool natSupported = HasVendor(payloads, NatVendor), dpd = HasVendor(payloads, DpdVendor);
        dh ??= new Modp(choice.Group);
        // The first NAT-D digest is the destination; remaining digests describe local source addresses.
        var hashes = NatHashes(choice.Suite, cookies, peer, local, channel.LocalPort);
        if (!aggressive)
        {
            List<Payload> key = [new(IkePayload.KeyExchange, dh.Public), new(IkePayload.Nonce, nonce)];
            if (rsa) key.Add(new Payload(IkePayload.CertificateRequest, [4]));
            if (natSupported) key.AddRange(hashes);
            reply = await channel.ExchangeAsync(Clear(cookies, exchange, [.. key]), exchange, 0, cookies, false, false, ct);
            payloads = ReadClear(reply);
        }
        bool nat = natSupported && DetectNat(payloads, hashes);
        if (nat) { channel.Open(true); log("NAT-T: UDP 4500 と ESP-in-UDP を使用します。"); }
        else log("NAT-T: ESP を IPv4 プロトコル 50 で使用します。");

        byte[] peerPublic = payloads.Require(IkePayload.KeyExchange);
        byte[] peerNonce = ReadNonce(payloads);
        byte[] shared = dh.Derive(peerPublic);
        byte[] psk = Encoding.UTF8.GetBytes(request.Secrets.Psk);
        byte[] skeyid = rsa ? choice.Suite.Prf(Wire.Join(nonce, peerNonce), shared) : choice.Suite.Prf(psk, Wire.Join(nonce, peerNonce));
        CryptographicOperations.ZeroMemory(psk);
        IkePhaseOne? state = null;
        try
        {
            state = new IkePhaseOne(cookies, choice, dh.Public, peerPublic, shared, skeyid, dpd, nat);
            var localAuth = choice.Suite.Prf(skeyid, Wire.Join(dh.Public, peerPublic, cookies, proposal, id));
            List<Payload> auth = [];
            if (!aggressive) auth.Add(new(IkePayload.Identity, id));
            if (certificate != null)
            {
                using RSA? key = certificate.GetRSAPrivateKey();
                if (key is not RSACng nativeKey) throw new CryptographicException("秘密鍵を Windows CNG の RSA キーとして開けませんでした。");
                auth.Add(new(IkePayload.Certificate, Wire.Join([4], certificate.RawData)));
                auth.Add(new(IkePayload.Signature, Cng.SignIkeHash(nativeKey, localAuth)));
            }
            else auth.Add(new(IkePayload.Hash, localAuth));

            byte[] iv = state._phaseIv;
            if (aggressive)
            {
                VerifyPeer(p, payloads, choice.Suite, skeyid, dh.Public, peerPublic, cookies, proposal);
                if (natSupported) auth.AddRange(hashes);
                // RFC 3947 port floating authenticates the last Aggressive message under encryption.
                channel.SendIke(nat ? state.Encrypt(exchange, 0, ref iv, [.. auth]) : Clear(cookies, exchange, [.. auth]));
            }
            else
            {
                byte[] packet = state.Encrypt(exchange, 0, ref iv, [.. auth]);
                reply = await channel.ExchangeAsync(packet, exchange, 0, cookies, false, true, ct);
                var clear = state.Decrypt(reply, iv);
                VerifyPeer(p, clear.Payloads, choice.Suite, skeyid, dh.Public, peerPublic, cookies, proposal);
                iv = clear.NextIv;
            }
            state._phaseIv = iv;
            log(rsa ? "IKE の RSA 署名認証が完了しました。" : "IKE の PSK 認証が完了しました。");
            return state;
        }
        catch { state?.Dispose(); throw; }
        finally { CryptographicOperations.ZeroMemory(skeyid); CryptographicOperations.ZeroMemory(shared); }
    }

    public static byte[] Clear(byte[] cookies, IkeExchange exchange, params Payload[] payloads) =>
        new IkeHeader(payloads[0].Type, exchange, 0, 0).Write(cookies, IkeWire.Encode(payloads));

    private static List<Payload> ReadClear(byte[] reply)
    {
        IkeHeader.TryRead(reply, out var header);
        var payloads = IkeWire.Decode(reply.AsSpan(IkeHeader.Size), header.First, out int length);
        if (length != reply.Length - IkeHeader.Size) throw IkeWire.Invalid();
        return payloads;
    }

    private static bool HasVendor(List<Payload> payloads, byte[] vendor) =>
        payloads.Any(x => x.Type == IkePayload.Vendor && x.Data.AsSpan().SequenceEqual(vendor));

    public static byte[] ReadNonce(List<Payload> payloads)
    {
        byte[] nonce = payloads.Require(IkePayload.Nonce);
        if (nonce.Length is < 8 or > 256) throw IkeWire.Invalid();
        return nonce;
    }

    private static Payload[] NatHashes(CryptoSuite suite, byte[] cookies, IPAddress peer, IPAddress local, int localPort) =>
        [new(IkePayload.NatDetection, suite.Hash(Wire.Join(cookies, peer.GetAddressBytes(), Wire.Bytes((ushort)500)))),
         new(IkePayload.NatDetection, suite.Hash(Wire.Join(cookies, local.GetAddressBytes(), Wire.Bytes((ushort)localPort))))];

    private static bool DetectNat(List<Payload> received, Payload[] sent)
    {
        var hashes = received.Where(x => x.Type == IkePayload.NatDetection).Select(x => x.Data).ToArray();
        if (hashes.Length < 2) return false;
        return !hashes[0].AsSpan().SequenceEqual(sent[1].Data) ||
            !hashes.Skip(1).Any(x => x.AsSpan().SequenceEqual(sent[0].Data));
    }

    private static byte[] LocalIdentity(Profile profile, IPAddress local, X509Certificate2? cert)
    {
        if (profile.IkeIdentity.Length == 0)
            return cert != null ? Wire.Join([9, 0, 0, 0], cert.SubjectName.RawData) : IkeWire.Identity(local);
        if (IPAddress.TryParse(profile.IkeIdentity, out var ip) && ip.AddressFamily == local.AddressFamily)
            return IkeWire.Identity(ip);
        var identity = Encoding.UTF8.GetBytes(profile.IkeIdentity);
        if (identity.Length > 255) throw new ArgumentException("IKE ID は UTF-8 で 255 バイト以内です。");
        return Wire.Join([profile.IkeIdentity.Contains('@') ? (byte)3 : (byte)2, 0, 0, 0], identity);
    }

    private static X509Certificate2 LoadCertificate(Profile p, string password)
    {
        if (p.CertificateFile.Length != 0)
            return X509CertificateLoader.LoadPkcs12FromFile(p.CertificateFile, password, X509KeyStorageFlags.EphemeralKeySet);
        string thumbprint = p.CertificateThumbprint.Replace(" ", "", StringComparison.Ordinal);
        foreach (var location in new[] { StoreLocation.CurrentUser, StoreLocation.LocalMachine })
        {
            using var store = new X509Store(StoreName.My, location);
            store.Open(OpenFlags.OpenExistingOnly | OpenFlags.ReadOnly);
            var candidates = store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, false);
            X509Certificate2? chosen = null;
            foreach (var candidate in candidates)
            {
                if (chosen == null && candidate.HasPrivateKey) chosen = candidate;
                else candidate.Dispose();
            }
            if (chosen != null) return chosen;
        }
        throw new CryptographicException("指定した拇印の秘密鍵付き RSA 証明書が見つかりません。");
    }

    private static void VerifyPeer(Profile p, List<Payload> payloads, CryptoSuite suite, byte[] skeyid, byte[] localPublic,
        byte[] peerPublic, byte[] cookies, byte[] proposal)
    {
        byte[] identity = payloads.Require(IkePayload.Identity);
        if (identity.Length < 5) throw IkeWire.Invalid();
        byte[] hash = suite.Prf(skeyid, Wire.Join(peerPublic, localPublic, cookies[8..], cookies[..8], proposal, identity));
        if (p.Tunnel == TunnelKind.L2tpPsk)
        {
            if (!CryptographicOperations.FixedTimeEquals(hash, payloads.Require(IkePayload.Hash)))
                throw new CryptographicException("サーバーの IKE PSK 認証に失敗しました。");
            return;
        }
        var certificates = new List<X509Certificate2>();
        try
        {
            foreach (Payload payload in payloads)
                if (payload.Type == IkePayload.Certificate && payload.Data is [4, ..])
                    certificates.Add(X509CertificateLoader.LoadCertificate(payload.Data.AsSpan(1)));
            if (certificates.Count == 0) throw new CryptographicException("サーバーの X.509 証明書がありません。");
            X509Certificate2 certificate = certificates[0];
            using RSA? rsa = certificate.GetRSAPublicKey();
            if (rsa == null || !Cng.VerifyIkeHash(rsa, hash, payloads.Require(IkePayload.Signature)))
                throw new CryptographicException("サーバーの IKE RSA 署名を検証できませんでした。");
            if (p.ServerCertificatePin.Length != 0)
            {
                if (!CryptographicOperations.FixedTimeEquals(certificate.GetCertHash(HashAlgorithmName.SHA256), Convert.FromHexString(p.ServerCertificatePin)) ||
                    DateTime.Now < certificate.NotBefore || DateTime.Now > certificate.NotAfter)
                    throw new CryptographicException("サーバー証明書の拇印または有効期間を検証できませんでした。");
                return;
            }
            using var chain = new X509Chain();
            chain.ChainPolicy.RevocationMode = X509RevocationMode.Offline;
            chain.ChainPolicy.DisableCertificateDownloads = true;
            foreach (var intermediate in certificates.Skip(1)) chain.ChainPolicy.ExtraStore.Add(intermediate);
            if (!certificate.MatchesHostname(p.Server) || !chain.Build(certificate))
                throw new CryptographicException("サーバー名または Windows の証明書チェーンを検証できませんでした。");
        }
        finally { foreach (var certificate in certificates) certificate.Dispose(); }
    }

    public byte[] InitialIv(uint id) => Suite.Hash(Wire.Join(_phaseIv, Wire.Bytes(id)))[.._cipher.BlockSize];
    public byte[] Authenticate(params byte[][] message) => Suite.Prf(_authKey, Wire.Join(message));

    public byte[] Encrypt(IkeExchange exchange, uint id, ref byte[] iv, params Payload[] payloads)
    {
        byte[] data = IkeWire.Encode(payloads);
        int padded = (data.Length + _cipher.BlockSize - 1) / _cipher.BlockSize * _cipher.BlockSize;
        Array.Resize(ref data, padded);
        byte[] ciphertext = new byte[data.Length];
        _cipher.Transform(true, data, iv, ciphertext);
        iv = ciphertext[^_cipher.BlockSize..];
        return new IkeHeader(payloads[0].Type, exchange, 1, id).Write(Cookies, ciphertext);
    }

    public (List<Payload> Payloads, byte[] Body, byte[] NextIv) Decrypt(ReadOnlySpan<byte> packet, ReadOnlySpan<byte> iv)
    {
        if (!IkeHeader.TryRead(packet, out var header) || header.Flags != 1 || !packet[..16].SequenceEqual(Cookies)) throw IkeWire.Invalid();
        var encrypted = packet[IkeHeader.Size..];
        if (encrypted.Length == 0 || encrypted.Length % _cipher.BlockSize != 0) throw IkeWire.Invalid();
        byte[] plaintext = new byte[encrypted.Length];
        _cipher.Transform(false, encrypted, iv, plaintext);
        var payloads = IkeWire.Decode(plaintext, header.First, out int used);
        if (payloads.Count == 0 || plaintext.Length - used > _cipher.BlockSize)
            throw new InvalidDataException($"IKE の CBC パディング長が不正です（{plaintext.Length - used} バイト）。");
        return (payloads, plaintext[..used], encrypted[^_cipher.BlockSize..].ToArray());
    }

    public byte[] EspKeys(uint spi, byte[] nonceI, byte[] nonceR, CryptoSuite esp) =>
        Expand(Suite, _deriveKey, Wire.Join([3], Wire.Bytes(spi), nonceI, nonceR), esp.KeySize + esp.HashSize, true);

    private static byte[] Expand(CryptoSuite suite, byte[] key, byte[] seed, int size, bool appendSeed)
    {
        byte[] expanded = new byte[size];
        byte[] next = suite.Prf(key, seed);
        for (int offset = 0; ;)
        {
            int length = Math.Min(size - offset, next.Length);
            next.AsSpan(0, length).CopyTo(expanded.AsSpan(offset));
            offset += length;
            if (offset == size) { CryptographicOperations.ZeroMemory(next); return expanded; }
            byte[] previous = next;
            next = suite.Prf(key, appendSeed ? Wire.Join(previous, seed) : previous);
            CryptographicOperations.ZeroMemory(previous);
        }
    }

    public void Dispose()
    {
        _cipher.Dispose();
        CryptographicOperations.ZeroMemory(_authKey);
        CryptographicOperations.ZeroMemory(_deriveKey);
    }
}
