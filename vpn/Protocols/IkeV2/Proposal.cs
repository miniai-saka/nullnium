using System.Security.Cryptography;

namespace Nullnium.IkeV2.Protocol;

internal enum Encryption : ushort { AesCbc = 12, AesGcm = 20, ChaCha20Poly1305 = 28 }
internal enum Prf : ushort { None, Sha1 = 2, Sha256 = 5, Sha384 = 6, Sha512 = 7 }
internal enum Integrity : ushort { None, Sha1 = 2, Sha256 = 12, Sha384 = 13, Sha512 = 14 }

internal readonly record struct Suite(Encryption Encryption, ushort KeyBits, Prf Prf, Integrity Integrity, ushort Dh)
{
    public bool Aead => Encryption != Encryption.AesCbc;
    public int EncryptionKeySize => KeyBits / 8 + (Aead ? 4 : 0);
    public int IvSize => Aead ? 8 : 16;
    public int TagSize => Aead ? 16 : Integrity switch
    {
        Integrity.Sha1 => 12, Integrity.Sha256 => 16, Integrity.Sha384 => 24, Integrity.Sha512 => 32,
        _ => throw new CryptographicException("Integrity transform")
    };

    public int IntegrityKeySize => Integrity switch
    {
        Integrity.None => 0, Integrity.Sha1 => 20, Integrity.Sha256 => 32,
        Integrity.Sha384 => 48, Integrity.Sha512 => 64, _ => throw new CryptographicException("Integrity transform")
    };

    public override string ToString() =>
        $"{Encryption}-{KeyBits}" + (Prf == Prf.None ? "" : $"/PRF-{Prf}") +
        (Integrity == Integrity.None ? "" : $"/HMAC-{Integrity}") + (Dh == 0 ? "" : $"/DH{Dh}");
}

internal readonly record struct Transform(byte Type, ushort Id, ushort Bits = 0);

internal sealed record Proposal(byte Number, byte Protocol, ulong Spi, Transform[] Transforms)
{
    public static Proposal[] Offer(bool ike, ulong spi, ushort preferredDh, bool pfs = false)
    {
        var aead = new List<Transform>();
        if (AesGcm.IsSupported)
            aead.AddRange([new(1, (ushort)Encryption.AesGcm, 256), new(1, (ushort)Encryption.AesGcm, 128)]);
        if (ChaCha20Poly1305.IsSupported || SodiumAead.IsSupported)
            aead.Add(new(1, (ushort)Encryption.ChaCha20Poly1305));
        List<Transform> cbc = [new(1, (ushort)Encryption.AesCbc, 256), new(1, (ushort)Encryption.AesCbc, 128)];
        List<Transform> shared = [];
        if (ike)
            shared.AddRange([new(2, 5), new(2, 7), new(2, 6), new(2, 2)]);
        if (ike || pfs)
        {
            shared.Add(new(4, preferredDh));
            foreach (ushort group in new ushort[] { 19, 20, 14 })
                if (group != preferredDh)
                    shared.Add(new(4, group));
        }
        if (!ike)
            shared.Add(new(5, 0));
        byte protocol = ike ? (byte)1 : (byte)3;
        cbc.AddRange([new(3, 12), new(3, 14), new(3, 13), new(3, 2)]);
        return aead.Count == 0
            ? [new(1, protocol, spi, [..cbc, ..shared])]
            : [new(1, protocol, spi, [..aead, ..shared]), new(2, protocol, spi, [..cbc, ..shared])];
    }

    public static Payload Encode(params Proposal[] proposals)
    {
        using var body = new MemoryStream();
        Span<byte> header = stackalloc byte[8];
        Span<byte> transform = stackalloc byte[12];
        for (int i = 0; i < proposals.Length; i++)
        {
            var p = proposals[i];
            int spiBytes = p.Protocol == 3 ? 4 : p.Spi == 0 ? 0 : 8;
            header.Clear();
            header[0] = i + 1 < proposals.Length ? (byte)2 : (byte)0;
            Wire.Put(header[2..], checked((ushort)(8 + spiBytes + p.Transforms.Sum(t => t.Bits == 0 ? 8 : 12))));
            header[4] = p.Number;
            header[5] = p.Protocol;
            header[6] = (byte)spiBytes;
            header[7] = checked((byte)p.Transforms.Length);
            body.Write(header);
            if (spiBytes == 4)
            {
                Wire.Put(header, (uint)p.Spi);
                body.Write(header[..4]);
            }
            else if (spiBytes == 8)
            {
                Wire.Put(header, p.Spi);
                body.Write(header);
            }
            for (int j = 0; j < p.Transforms.Length; j++)
            {
                var t = p.Transforms[j];
                ushort length = t.Bits == 0 ? (ushort)8 : (ushort)12;
                transform.Clear();
                transform[0] = j + 1 < p.Transforms.Length ? (byte)3 : (byte)0;
                Wire.Put(transform[2..], length);
                transform[4] = t.Type;
                Wire.Put(transform[6..], t.Id);
                if (t.Bits != 0)
                {
                    Wire.Put(transform[8..], (ushort)0x800e);
                    Wire.Put(transform[10..], t.Bits);
                }
                body.Write(transform[..length]);
            }
        }
        return new(PayloadType.Sa, body.ToArray());
    }

    public static List<Proposal> Read(ReadOnlySpan<byte> data)
    {
        List<Proposal> proposals = [];
        while (!data.IsEmpty)
        {
            Wire.Require(data.Length >= 8 && proposals.Count < 64, "SA Proposal のヘッダーが無効です。");
            int length = Wire.U16(data[2..]);
            int spiBytes = data[6];
            Wire.Require(length >= 8 + spiBytes && length <= data.Length && data[7] != 0 &&
                data[0] == (length == data.Length ? 0 : 2), "SA Proposal の長さが無効です。");
            ulong spi = spiBytes switch
            {
                0 => 0, 4 => 0x100000000UL | Wire.U32(data[8..]), 8 => Wire.U64(data[8..]), _ => 0
            };
            var transforms = new Transform[data[7]];
            var rest = data[(8 + spiBytes)..length];
            for (int i = 0; i < transforms.Length; i++)
            {
                Wire.Require(rest.Length >= 8, "Transform のヘッダーが無効です。");
                int size = Wire.U16(rest[2..]);
                Wire.Require(size >= 8 && size <= rest.Length &&
                    rest[0] == (i + 1 == transforms.Length ? 0 : 3), "Transform の長さが無効です。");
                ushort bits = size switch
                {
                    8 => 0,
                    12 when Wire.U16(rest[8..]) == 0x800e && Wire.U16(rest[10..]) != 0 => Wire.U16(rest[10..]),
                    _ => ushort.MaxValue
                };
                transforms[i] = new(rest[4], Wire.U16(rest[6..]), bits);
                rest = rest[size..];
            }
            Wire.Require(rest.IsEmpty && data[4] != 0, "SA Proposal の末尾が無効です。");
            byte protocol = data[5];
            bool valid = protocol switch
            {
                1 => spiBytes == 0 || (spiBytes == 8 && spi != 0),
                3 => spiBytes == 4 && (uint)spi >= 256,
                _ => false
            };
            proposals.Add(new(data[4], valid ? protocol : (byte)0, protocol == 3 ? (uint)spi : spi, transforms));
            data = data[length..];
        }
        Wire.Require(proposals.Count != 0, "SA Proposal がありません。");
        return proposals;
    }

    public static (Proposal Selected, Suite Suite) Accept(List<Proposal> proposals, Proposal[] offered)
    {
        Wire.Require(proposals.Count == 1, "応答の SA Proposal は一つである必要があります。");
        Proposal response = proposals[0];
        var match = offered.FirstOrDefault(p => p.Number == response.Number && p.Protocol == response.Protocol);
        Wire.Require(match != null && (response.Spi == 0) == (match.Spi == 0) &&
            response.Transforms.All(t => match.Transforms.Contains(t)), "提示していない SA が選択されました。");
        Wire.Require(TrySuite(response, match!.Transforms.Any(t => t.Type == 4), out var suite),
            "応答の Transform 構成が無効です。");
        return (response, suite);
    }

    public static (Proposal Selected, Suite Suite) Choose(List<Proposal> remote, Proposal[] local, ushort? receivedKe)
    {
        foreach (var our in local)
        {
            foreach (var their in remote)
            {
                if (our.Protocol != their.Protocol || (our.Spi == 0) != (their.Spi == 0))
                    continue;
                List<Transform> selected = [];
                bool feasible = true;
                foreach (var choices in our.Transforms.GroupBy(t => t.Type))
                {
                    var candidate = choices.FirstOrDefault(t => their.Transforms.Contains(t) &&
                        (t.Type != 4 || receivedKe == null || t.Id == receivedKe.Value));
                    if (candidate.Type == 5 && !their.Transforms.Any(t => t.Type == 5))
                        continue;
                    if (candidate.Type == 0 && choices.Key == 5 && !their.Transforms.Any(t => t.Type == 5))
                        continue;
                    if (candidate.Type == 0)
                    {
                        feasible = false;
                        break;
                    }
                    selected.Add(candidate);
                }
                var chosen = new Proposal(their.Number, their.Protocol, our.Spi, [..selected]);
                if (feasible && their.Transforms.All(t => t.Type == 5 || selected.Any(s => s.Type == t.Type)) &&
                    TrySuite(chosen, our.Transforms.Any(t => t.Type == 4), out var suite))
                    return (chosen, suite);
            }
        }
        throw new IkeException("一致する SA Proposal がありません。");
    }

    private static bool TrySuite(Proposal p, bool needDh, out Suite suite)
    {
        suite = default;
        var transforms = p.Transforms;
        if (transforms.Any(t => t.Type is < 1 or > 5) ||
            transforms.Select(t => t.Type).Distinct().Count() != transforms.Length)
            return false;
        Transform enc = transforms.FirstOrDefault(t => t.Type == 1);
        Transform prf = transforms.FirstOrDefault(t => t.Type == 2);
        Transform integ = transforms.FirstOrDefault(t => t.Type == 3);
        Transform dh = transforms.FirstOrDefault(t => t.Type == 4);
        Transform esn = transforms.FirstOrDefault(t => t.Type == 5);
        bool ike = p.Protocol == 1;
        if (enc.Id is not (12 or 20 or 28) ||
            (enc.Id == 28 ? enc.Bits != 0 : enc.Bits is not (128 or 256)) ||
            (ike ? prf.Id is not (2 or 5 or 6 or 7) || esn.Type != 0 : prf.Type != 0 || esn.Id != 0) ||
            (enc.Id == 12 ? integ.Id is not (2 or 12 or 13 or 14) : integ.Type != 0) ||
            (needDh ? dh.Id is not (14 or 19 or 20) : dh.Type != 0))
            return false;
        suite = new((Encryption)enc.Id, enc.Id == 28 ? (ushort)256 : enc.Bits, (Prf)prf.Id, (Integrity)integ.Id, dh.Id);
        return true;
    }
}
