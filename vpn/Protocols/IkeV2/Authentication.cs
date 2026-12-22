using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Nullnium.IkeV2.Protocol;

internal static class IkeAuthentication
{
    public static Payload Identity(PayloadType type, IdentityKind kind, string value, X509Certificate2? leaf = null)
    {
        byte[] data = kind switch
        {
            IdentityKind.IPv4 => IPAddress.Parse(value).GetAddressBytes(),
            IdentityKind.Subject => leaf!.SubjectName.RawData,
            IdentityKind.Fqdn => Encoding.ASCII.GetBytes(new System.Globalization.IdnMapping().GetAscii(value)),
            _ => Encoding.UTF8.GetBytes(value)
        };
        var body = new byte[data.Length + 4];
        body[0] = (byte)kind;
        data.CopyTo(body.AsSpan(4));
        return new(type, body);
    }

    public static void RequireIdentity(ReadOnlySpan<byte> id, string expected)
    {
        Wire.Require(id.Length > 4, "対向 ID が無効です。");
        if (expected.Length == 0)
            return;
        bool matches = IpNumbers.TryIPv4(expected, out var ip)
            ? id[0] == (byte)IdentityKind.IPv4 && id[4..].SequenceEqual(ip.GetAddressBytes())
            : id[0] == (byte)IdentityKind.Fqdn &&
              Encoding.ASCII.GetString(id[4..]).Equals(new System.Globalization.IdnMapping().GetAscii(expected),
                  StringComparison.OrdinalIgnoreCase);
        if (!matches)
            throw new IkeException("応答の IKE ID が構成したサーバー ID と一致しません。");
    }

    public static byte[] SignedOctets(Prf prf, byte[] firstMessage, byte[] oppositeNonce,
        byte[] identityKey, ReadOnlySpan<byte> identity) =>
        Wire.Join(firstMessage, oppositeNonce, IkeCrypto.Mac(prf, identityKey, identity));

    public static Payload SharedProof(Prf prf, ReadOnlySpan<byte> secret, ReadOnlySpan<byte> signed) =>
        Auth(2, IkeCrypto.PskAuth(prf, secret, signed));

    public static void VerifyShared(Prf prf, ReadOnlySpan<byte> secret, ReadOnlySpan<byte> signed, ReadOnlySpan<byte> auth)
    {
        byte[] expected = IkeCrypto.PskAuth(prf, secret, signed);
        try
        {
            if (auth.Length < 4 || auth[0] != 2 || !CryptographicOperations.FixedTimeEquals(auth[4..], expected))
                throw new IkeException("対向の AUTH を検証できませんでした。PSK とサーバー設定を確認してください。");
        }
        finally { CryptographicOperations.ZeroMemory(expected); }
    }

    private static Payload Auth(byte method, byte[] proof)
    {
        var body = new byte[4 + proof.Length];
        body[0] = method;
        proof.CopyTo(body.AsSpan(4));
        return new(PayloadType.Auth, body);
    }

    public static Payload Certificate(X509Certificate2 certificate)
    {
        byte[] der = certificate.RawData;
        byte[] body = new byte[1 + der.Length];
        body[0] = 4;
        der.CopyTo(body.AsSpan(1));
        return new(PayloadType.Cert, body);
    }

    public static Payload Sign(X509Certificate2 leaf, ReadOnlySpan<byte> signed, ushort[] hashes)
    {
        using var rsa = leaf.GetRSAPrivateKey();
        if (rsa != null)
        {
            if (rsa.KeySize < 2048)
                throw new IkeException("RSA 証明書には 2048 ビット以上の鍵が必要です。");
            if (hashes.Length == 0)
                return Auth(1, rsa.SignData(signed, HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1));
            var hash = SelectHash(hashes);
            return DigitalSignature(rsa.SignData(signed, hash, RSASignaturePadding.Pkcs1), RsaOid(hash), includeNull: true);
        }
        using var ec = leaf.GetECDsaPrivateKey() ?? throw new IkeException("証明書に RSA または ECDSA の秘密鍵がありません。");
        if (hashes.Length == 0)
        {
            var (method, hash) = ec.KeySize switch
            {
                256 => ((byte)9, HashAlgorithmName.SHA256), 384 => ((byte)10, HashAlgorithmName.SHA384),
                521 => ((byte)11, HashAlgorithmName.SHA512), _ => throw new IkeException("ECDSA の曲線に対応していません。")
            };
            return Auth(method, ec.SignData(signed, hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
        }
        var useHash = SelectHash(hashes);
        return DigitalSignature(ec.SignData(signed, useHash, DSASignatureFormat.Rfc3279DerSequence),
            EcOid(useHash), includeNull: false);
    }

    public static void VerifyServer(VpnProfile profile, List<Payload> items, ReadOnlySpan<byte> identity,
        byte[] signed, ushort[] peerHashes)
    {
        var certs = new List<X509Certificate2>();
        try
        {
            foreach (var payload in items)
            {
                if (payload.Type == PayloadType.Cert && payload.Data.Length > 1 && payload.Data.Span[0] == 4 && certs.Count < 16)
                    certs.Add(X509CertificateLoader.LoadCertificate(payload.Data.Span[1..]));
            }
            if (certs.Count == 0)
                throw new IkeException("対向の X.509 証明書がありません。");
            var certificate = certs[0];
            string name = profile.ServerIdentity.Length == 0 ? profile.Server : profile.ServerIdentity;
            if (!certificate.MatchesHostname(name, allowWildcards: true, allowCommonName: false) ||
                !CertificateIdentity(certificate, identity))
                throw new IkeException("サーバー名または IKE ID が X.509 証明書に一致しません。");

            using var ca = profile.TrustedCaFile.Length == 0 ? null : X509CertificateLoader.LoadCertificateFromFile(profile.TrustedCaFile);
            bool trusted = false;
            string status = "";
            foreach (string usage in new[] { "1.3.6.1.5.5.7.3.17", "1.3.6.1.5.5.7.3.1" })
            {
                using var chain = new X509Chain();
                var policy = chain.ChainPolicy;
                policy.RevocationMode = X509RevocationMode.Online;
                policy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
                policy.UrlRetrievalTimeout = TimeSpan.FromSeconds(5);
                if (ca != null)
                {
                    policy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                    policy.CustomTrustStore.Add(ca);
                }
                foreach (var intermediate in certs.Skip(1))
                    policy.ExtraStore.Add(intermediate);
                policy.ApplicationPolicy.Add(new Oid(usage));
                if (chain.Build(certificate))
                {
                    trusted = true;
                    break;
                }
                status = string.Join(", ", chain.ChainStatus.Select(s => s.Status));
            }
            if (!trusted)
                throw new IkeException($"サーバー証明書の検証に失敗しました ({status})。");
            var auth = Payload.Get(items, PayloadType.Auth).Span;
            if (!VerifySignature(certificate, signed, auth, peerHashes.Length != 0))
                throw new IkeException("サーバー証明書の IKE AUTH 署名が無効です。");
        }
        finally
        {
            foreach (var certificate in certs)
                certificate.Dispose();
        }
    }

    private static bool CertificateIdentity(X509Certificate2 leaf, ReadOnlySpan<byte> id)
    {
        if (id.Length <= 4)
            return false;
        return (IdentityKind)id[0] switch
        {
            IdentityKind.Subject => id[4..].SequenceEqual(leaf.SubjectName.RawData),
            IdentityKind.Fqdn => leaf.MatchesHostname(Encoding.ASCII.GetString(id[4..]), true, false),
            IdentityKind.IPv4 when id.Length == 8 => leaf.MatchesHostname(new IPAddress(id[4..]).ToString(), false, false),
            IdentityKind.Email => EmailIdentity(leaf, id[4..]),
            _ => false
        };
    }

    private static bool EmailIdentity(X509Certificate2 leaf, ReadOnlySpan<byte> id)
    {
        var extension = leaf.Extensions["2.5.29.17"];
        if (extension == null)
            return false;
        var reader = new AsnReader(extension.RawData, AsnEncodingRules.DER).ReadSequence();
        var mailTag = new Asn1Tag(TagClass.ContextSpecific, 1);
        while (reader.HasData)
        {
            if (reader.PeekTag() == mailTag)
            {
                if (reader.ReadCharacterString(UniversalTagNumber.IA5String, mailTag).Equals(
                    Encoding.ASCII.GetString(id), StringComparison.Ordinal))
                    return true;
            }
            else
                reader.ReadEncodedValue();
        }
        return false;
    }

    internal static bool VerifySignature(X509Certificate2 cert, ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> auth, bool genericExpected)
    {
        if (auth.Length < 5 || (genericExpected ? auth[0] != 14 : auth[0] == 14))
            return false;
        using var rsa = cert.GetRSAPublicKey();
        using var ec = cert.GetECDsaPublicKey();
        if (auth[0] == 1)
            return rsa != null && rsa.KeySize >= 2048 &&
                rsa.VerifyData(data, auth[4..], HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1);
        if (auth[0] is 9 or 10 or 11)
        {
            var (bits, hash) = auth[0] switch
            {
                9 => (256, HashAlgorithmName.SHA256), 10 => (384, HashAlgorithmName.SHA384),
                _ => (521, HashAlgorithmName.SHA512)
            };
            return ec != null && ec.KeySize == bits &&
                ec.VerifyData(data, auth[4..], hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }

        int length = auth[4];
        if (auth[0] != 14 || length == 0 || auth.Length <= 5 + length)
            return false;
        var reader = new AsnReader(auth.Slice(5, length).ToArray(), AsnEncodingRules.DER);
        var algorithm = reader.ReadSequence();
        reader.ThrowIfNotEmpty();
        string oid = algorithm.ReadObjectIdentifier();
        var signature = auth[(5 + length)..];

        if (oid == "1.2.840.113549.1.1.10")
        {
            if (rsa == null || rsa.KeySize < 2048 || !ReadPss(algorithm, out var hash))
                return false;
            return rsa.VerifyData(data, signature, hash, RSASignaturePadding.Pss);
        }

        foreach (var hash in new[] { HashAlgorithmName.SHA256, HashAlgorithmName.SHA384, HashAlgorithmName.SHA512 })
        {
            if (oid == RsaOid(hash) && rsa != null && rsa.KeySize >= 2048)
            {
                if (algorithm.HasData)
                    algorithm.ReadNull();
                algorithm.ThrowIfNotEmpty();
                return rsa.VerifyData(data, signature, hash, RSASignaturePadding.Pkcs1);
            }
            if (oid == EcOid(hash) && ec != null && ec.KeySize is 256 or 384 or 521)
            {
                algorithm.ThrowIfNotEmpty();
                return ec.VerifyData(data, signature, hash, DSASignatureFormat.Rfc3279DerSequence);
            }
        }
        return false;
    }

    private static bool ReadPss(AsnReader algorithm, out HashAlgorithmName hash)
    {
        var parameters = algorithm.ReadSequence();
        algorithm.ThrowIfNotEmpty();
        Asn1Tag Tag(int value) => new(TagClass.ContextSpecific, value, isConstructed: true);
        var digest = parameters.ReadSequence(Tag(0));
        hash = HashOid(digest.ReadSequence());
        digest.ThrowIfNotEmpty();
        var maskParent = parameters.ReadSequence(Tag(1));
        var mask = maskParent.ReadSequence();
        if (mask.ReadObjectIdentifier() != "1.2.840.113549.1.1.8" || HashOid(mask.ReadSequence()) != hash)
            return false;
        mask.ThrowIfNotEmpty();
        maskParent.ThrowIfNotEmpty();
        var salt = parameters.ReadSequence(Tag(2));
        if (!salt.TryReadInt32(out int size) || size != (hash.Name switch { "SHA256" => 32, "SHA384" => 48, "SHA512" => 64, _ => -1 }))
            return false;
        salt.ThrowIfNotEmpty();
        if (parameters.HasData)
        {
            var trailer = parameters.ReadSequence(Tag(3));
            if (!trailer.TryReadInt32(out int number) || number != 1)
                return false;
            trailer.ThrowIfNotEmpty();
        }
        parameters.ThrowIfNotEmpty();
        return true;
    }

    private static HashAlgorithmName HashOid(AsnReader reader)
    {
        string value = reader.ReadObjectIdentifier();
        if (reader.HasData)
            reader.ReadNull();
        reader.ThrowIfNotEmpty();
        return value switch
        {
            "2.16.840.1.101.3.4.2.1" => HashAlgorithmName.SHA256,
            "2.16.840.1.101.3.4.2.2" => HashAlgorithmName.SHA384,
            "2.16.840.1.101.3.4.2.3" => HashAlgorithmName.SHA512, _ => default
        };
    }

    private static Payload DigitalSignature(byte[] signature, string oid, bool includeNull)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(oid);
            if (includeNull)
                writer.WriteNull();
        }
        byte[] id = writer.Encode();
        return Auth(14, Wire.Join([(byte)id.Length], id, signature));
    }

    private static string RsaOid(HashAlgorithmName hash) => hash.Name switch
    {
        "SHA512" => "1.2.840.113549.1.1.13", "SHA384" => "1.2.840.113549.1.1.12", _ => "1.2.840.113549.1.1.11"
    };

    private static string EcOid(HashAlgorithmName hash) => hash.Name switch
    {
        "SHA512" => "1.2.840.10045.4.3.4", "SHA384" => "1.2.840.10045.4.3.3", _ => "1.2.840.10045.4.3.2"
    };

    private static HashAlgorithmName SelectHash(ushort[] supported)
    {
        if (supported.Contains((ushort)2))
            return HashAlgorithmName.SHA256;
        if (supported.Contains((ushort)3))
            return HashAlgorithmName.SHA384;
        if (supported.Contains((ushort)4))
            return HashAlgorithmName.SHA512;
        throw new IkeException("対向は対応する署名ハッシュを提示していません。");
    }
}

internal sealed class ClientCertificate : IDisposable
{
    private readonly X509Certificate2Collection _certificates;
    public X509Certificate2 Leaf { get; }

    public ClientCertificate(VpnProfile profile, byte[] secret)
    {
        string source = profile.ClientCertificate;
        if (profile.CertificateSource == CertificateSource.File)
        {
            var password = Encoding.UTF8.GetString(secret);
            if (source.EndsWith(".pfx", StringComparison.OrdinalIgnoreCase) ||
                source.EndsWith(".p12", StringComparison.OrdinalIgnoreCase))
                _certificates = X509CertificateLoader.LoadPkcs12CollectionFromFile(source, password,
                    X509KeyStorageFlags.EphemeralKeySet);
            else
            {
                string? keyFile = profile.CertificateKeyFile.Length > 0 ? profile.CertificateKeyFile : null;
                _certificates = secret.Length == 0 ? [X509Certificate2.CreateFromPemFile(source, keyFile)] :
                    [X509Certificate2.CreateFromEncryptedPemFile(source, password, keyFile)];
            }
        }
        else
        {
            using var store = new X509Store(StoreName.My, profile.CertificateSource == CertificateSource.LocalMachine
                ? StoreLocation.LocalMachine : StoreLocation.CurrentUser);
            store.Open(OpenFlags.OpenExistingOnly | OpenFlags.ReadOnly);
            var fromStore = store.Certificates;
            try { _certificates = fromStore.Find(X509FindType.FindByThumbprint, source.Replace(" ", ""), validOnly: false); }
            finally
            {
                foreach (var certificate in fromStore)
                    certificate.Dispose();
            }
        }
        Leaf = _certificates.FirstOrDefault(c => c.HasPrivateKey) ?? Fail();
    }

    private X509Certificate2 Fail()
    {
        Dispose();
        throw new IkeException("クライアント証明書または秘密鍵が見つかりません。");
    }

    public IEnumerable<Payload> Payloads()
    {
        yield return IkeAuthentication.Certificate(Leaf);
        using var chain = new X509Chain();
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.ExtraStore.AddRange(_certificates);
        _ = chain.Build(Leaf);
        foreach (var element in chain.ChainElements.Skip(1))
        {
            var certificate = element.Certificate;
            if (!certificate.SubjectName.RawData.AsSpan().SequenceEqual(certificate.IssuerName.RawData))
                yield return IkeAuthentication.Certificate(certificate);
        }
    }

    public void Dispose()
    {
        foreach (var certificate in _certificates)
            certificate.Dispose();
    }
}
