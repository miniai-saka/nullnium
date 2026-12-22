using System.Security.Cryptography;

namespace Nullnium.IkeV2.Protocol;

internal sealed class IkeKeys : IDisposable
{
    private readonly PacketCipher _toPeer;
    private readonly PacketCipher _fromPeer;
    private ulong _iv;
    public Suite Suite { get; }
    public byte[] SkD { get; }
    public byte[] SkPi { get; }
    public byte[] SkPr { get; }

    public static IkeKeys Derive(Suite suite, bool initiator, ulong spiI, ulong spiR,
        byte[] ni, byte[] nr, byte[] shared, IkeKeys? previous = null)
    {
        byte[] seed = new byte[ni.Length + nr.Length + 16];
        ni.CopyTo(seed, 0);
        nr.CopyTo(seed, ni.Length);
        int nonceBytes = ni.Length + nr.Length;
        Wire.Put(seed.AsSpan(nonceBytes), spiI);
        Wire.Put(seed.AsSpan(nonceBytes + 8), spiR);
        byte[] skeyseed;
        if (previous == null)
        {
            skeyseed = IkeCrypto.Mac(suite.Prf, seed.AsSpan(0, nonceBytes), shared);
        }
        else
        {
            byte[] rekeySeed = new byte[shared.Length + nonceBytes];
            shared.CopyTo(rekeySeed, 0);
            seed.AsSpan(0, nonceBytes).CopyTo(rekeySeed.AsSpan(shared.Length));
            try { skeyseed = IkeCrypto.Mac(previous.Suite.Prf, previous.SkD, rekeySeed); }
            finally { CryptographicOperations.ZeroMemory(rekeySeed); }
        }

        int bytes = 3 * IkeCrypto.PrfSize(suite.Prf) + 2 * (suite.EncryptionKeySize + suite.IntegrityKeySize);
        byte[] keymat;
        try { keymat = IkeCrypto.Expand(suite.Prf, skeyseed, seed, bytes); }
        finally { CryptographicOperations.ZeroMemory(skeyseed); }
        try { return new(suite, initiator, keymat); }
        finally { CryptographicOperations.ZeroMemory(keymat); }
    }

    private IkeKeys(Suite suite, bool initiator, Span<byte> bytes)
    {
        Suite = suite;
        int prf = IkeCrypto.PrfSize(suite.Prf);
        int ai = suite.IntegrityKeySize;
        int ei = suite.EncryptionKeySize;
        SkD = bytes[..prf].ToArray();
        var skAi = bytes.Slice(prf, ai);
        var skAr = bytes.Slice(prf + ai, ai);
        var skEi = bytes.Slice(prf + 2 * ai, ei);
        var skEr = bytes.Slice(prf + 2 * ai + ei, ei);
        SkPi = bytes.Slice(prf + 2 * ai + 2 * ei, prf).ToArray();
        SkPr = bytes[^prf..].ToArray();
        _toPeer = new(suite, initiator ? skEi : skEr, initiator ? skAi : skAr);
        try { _fromPeer = new(suite, initiator ? skEr : skEi, initiator ? skAr : skAi); }
        catch { _toPeer.Dispose(); throw; }
    }

    public byte[][] Seal(IkeHeader header, IReadOnlyList<Payload> items, bool fragment)
    {
        byte[] bytes = Payload.Encode(items, out var first);
        try
        {
            const int maxFragmentPlaintext = 1080;
            if (!fragment || bytes.Length <= maxFragmentPlaintext)
                return [SealOne(header, first, bytes, 0, 0)];
            int count = (bytes.Length + maxFragmentPlaintext - 1) / maxFragmentPlaintext;
            Wire.Require(count <= 64 && bytes.Length <= 65535, "IKE メッセージが長すぎます。");
            var packets = new byte[count][];
            for (int i = 0; i < count; i++)
                packets[i] = SealOne(header, i == 0 ? first : PayloadType.None,
                    bytes.AsSpan(i * maxFragmentPlaintext,
                        Math.Min(maxFragmentPlaintext, bytes.Length - i * maxFragmentPlaintext)),
                    (ushort)(i + 1), (ushort)count);
            return packets;
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    private byte[] SealOne(IkeHeader header, PayloadType first, ReadOnlySpan<byte> bytes, ushort part, ushort parts)
    {
        int padding = Suite.Aead ? 0 : (16 - ((bytes.Length + 1) & 15)) & 15;
        int plainLength = bytes.Length + padding + 1;
        int headerLength = IkeHeader.Size + (part == 0 ? 4 : 8);
        var packet = new byte[headerLength + Suite.IvSize + plainLength + Suite.TagSize];
        (header with { First = part == 0 ? PayloadType.Encrypted : PayloadType.Fragment }).Write(packet);
        packet[28] = (byte)first;
        Wire.Put(packet.AsSpan(30), checked((ushort)(packet.Length - IkeHeader.Size)));
        if (part != 0)
        {
            Wire.Put(packet.AsSpan(32), part);
            Wire.Put(packet.AsSpan(34), parts);
        }
        var plain = new byte[plainLength];
        bytes.CopyTo(plain);
        plain[^1] = (byte)padding;
        try { _toPeer.Seal(plain, packet, headerLength, checked(++_iv)); }
        finally { CryptographicOperations.ZeroMemory(plain); }
        return packet;
    }

    public FragmentPart? Open(ReadOnlySpan<byte> packet, IkeHeader header, bool allowFragments)
    {
        int headerLength = header.First switch
        {
            PayloadType.Encrypted => 32,
            PayloadType.Fragment when allowFragments => 36,
            _ => 0
        };
        if (headerLength == 0 || packet.Length < headerLength + Suite.IvSize + Suite.TagSize + 1 ||
            Wire.U16(packet[30..]) != packet.Length - IkeHeader.Size)
            return null;
        int size = packet.Length - headerLength - Suite.IvSize - Suite.TagSize;
        var bytes = new byte[size];
        if (!_fromPeer.Open(packet, headerLength, bytes))
            return null;

        int padding = bytes[^1];
        Wire.Require(padding < size, "IKE のパディング長が無効です。");
        var first = (PayloadType)packet[28];
        if (headerLength == 32)
            return new(first, 0, 0, bytes.AsMemory(0, size - padding - 1));
        ushort part = Wire.U16(packet[32..]);
        ushort parts = Wire.U16(packet[34..]);
        Wire.Require(part >= 1 && parts >= part && parts <= 64 && (part == 1 || first == PayloadType.None),
            "IKE フラグメント番号が無効です。");
        return new(first, part, parts, bytes.AsMemory(0, size - padding - 1));
    }

    public void Dispose()
    {
        _toPeer.Dispose();
        _fromPeer.Dispose();
        CryptographicOperations.ZeroMemory(SkD);
        CryptographicOperations.ZeroMemory(SkPi);
        CryptographicOperations.ZeroMemory(SkPr);
    }
}

internal readonly record struct FragmentPart(PayloadType First, ushort Part, ushort Parts, ReadOnlyMemory<byte> Bytes);

internal sealed class FragmentCollector
{
    private (Exchange Exchange, uint Id) _message;
    private FragmentPart?[]? _parts;
    private int _totalBytes;
    private int _received;

    public List<Payload>? Accept(IkeHeader header, FragmentPart part)
    {
        if (part.Part == 0)
        {
            Clear();
            return Payload.Read(part.First, part.Bytes);
        }
        var key = (header.Exchange, header.MessageId);
        if (_parts == null || _message != key || _parts.Length < part.Parts)
        {
            Clear();
            _message = key;
            _parts = new FragmentPart?[part.Parts];
        }
        if (_parts.Length != part.Parts || _parts[part.Part - 1] != null)
            return null;
        _totalBytes += part.Bytes.Length;
        if (_totalBytes > 65535)
        {
            Clear();
            throw new WireException("IKE フラグメントの合計長が無効です。");
        }
        _parts[part.Part - 1] = part;
        if (++_received != _parts.Length)
            return null;
        var first = _parts[0]!.Value.First;
        var joined = new byte[_totalBytes];
        int offset = 0;
        foreach (var fragment in _parts)
        {
            fragment!.Value.Bytes.Span.CopyTo(joined.AsSpan(offset));
            offset += fragment.Value.Bytes.Length;
        }
        Clear();
        return Payload.Read(first, joined);
    }

    private void Clear()
    {
        _parts = null;
        _received = _totalBytes = 0;
    }
}
