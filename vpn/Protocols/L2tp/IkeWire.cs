using System.Net;

namespace Nullnium.L2tp;

internal enum IkePayload : byte
{
    Sa = 1, Proposal, Transform, KeyExchange, Identity, Certificate, CertificateRequest,
    Hash, Signature, Nonce, Notify, Delete, Vendor, NatDetection = 20, NatOriginalAddress = 21
}

internal enum IkeExchange : byte { Main = 2, Aggressive = 4, Informational = 5, Quick = 32 }
internal readonly record struct Payload(IkePayload Type, byte[] Data);

internal readonly record struct IkeHeader(IkePayload First, IkeExchange Exchange, byte Flags, uint MessageId)
{
    public const int Size = 28;

    public static bool TryRead(ReadOnlySpan<byte> bytes, out IkeHeader header)
    {
        header = default;
        if (bytes.Length < Size || bytes[17] != 0x10 || Wire.U32(bytes, 24) != bytes.Length) return false;
        header = new IkeHeader((IkePayload)bytes[16], (IkeExchange)bytes[18], bytes[19], Wire.U32(bytes, 20));
        return true;
    }

    public byte[] Write(ReadOnlySpan<byte> cookies, ReadOnlySpan<byte> body)
    {
        byte[] packet = new byte[Size + body.Length];
        cookies.CopyTo(packet);
        packet[16] = (byte)First;
        packet[17] = 0x10;
        packet[18] = (byte)Exchange;
        packet[19] = Flags;
        Wire.Put(packet, 20, MessageId);
        Wire.Put(packet, 24, (uint)packet.Length);
        body.CopyTo(packet.AsSpan(Size));
        return packet;
    }
}

internal static class IkeWire
{
    public static byte[] Encode(params Payload[] payloads)
    {
        byte[] bytes = new byte[payloads.Sum(p => p.Data.Length + 4)];
        int offset = 0;
        for (int i = 0; i < payloads.Length; i++)
        {
            var payload = payloads[i];
            bytes[offset] = i + 1 < payloads.Length ? (byte)payloads[i + 1].Type : (byte)0;
            Wire.Put(bytes, offset + 2, checked((ushort)(payload.Data.Length + 4)));
            payload.Data.CopyTo(bytes, offset + 4);
            offset += payload.Data.Length + 4;
        }
        return bytes;
    }

    public static List<Payload> Decode(ReadOnlySpan<byte> bytes, IkePayload next, out int length)
    {
        List<Payload> payloads = [];
        length = 0;
        while (next != 0)
        {
            if (payloads.Count >= 128 || bytes.Length < 4)
                throw new InvalidDataException($"IKE の {next} ペイロードヘッダーが途中で終わっています。");
            int size = Wire.U16(bytes, 2);
            if (size < 4 || size > bytes.Length)
                throw new InvalidDataException($"IKE の {next} ペイロード長 {size} が残り {bytes.Length} バイトと一致しません。");
            payloads.Add(new Payload(next, bytes[4..size].ToArray()));
            next = (IkePayload)bytes[0];
            bytes = bytes[size..];
            length += size;
        }
        return payloads;
    }

    public static byte[] Require(this List<Payload> payloads, IkePayload type)
    {
        byte[]? value = null;
        foreach (var payload in payloads)
        {
            if (payload.Type != type) continue;
            if (value != null) throw Invalid();
            value = payload.Data;
        }
        return value ?? throw new InvalidDataException($"IKE 応答に {type} がありません。");
    }

    public static byte[] Identity(IPAddress address, byte protocol = 0, ushort port = 0) =>
        Wire.Join([1, protocol], Wire.Bytes(port), address.GetAddressBytes());

    public static byte[] NatAddress(IPAddress address) => Wire.Join([1, 0, 0, 0], address.GetAddressBytes());
    public static InvalidDataException Invalid() => new("IKE / ISAKMP パケットの形式が不正です。");
}

internal readonly record struct IkeTransform(CryptoSuite Suite, DhGroup Group, int Lifetime, uint Spi = 0, int Number = 1);

internal static class IkeSaWire
{
    private const int IkeLife = 28_800, EspLife = 3600;

    public static byte[] PhaseOne(CryptoSuite[] suites, DhGroup[] groups, bool rsa)
    {
        var transforms = from dhGroup in groups from suite in suites select (suite, dhGroup);
        return Encode(1, [], transforms.Select((t, i) => new Payload(IkePayload.Transform,
            Transform(i + 1, 1, (1, CipherId(t.suite.Cipher)), (2, HashId(t.suite.Integrity)), (3, rsa ? 3 : 1),
                (4, (int)t.dhGroup), (11, 1), (12, IkeLife), (14, t.suite.Cipher == Cipher.TripleDes ? 0 : 8 * t.suite.KeySize)))).ToArray());
    }

    public static byte[] PhaseTwo(CryptoSuite[] suites, uint spi, bool nat) => Encode(3, Wire.Bytes(spi),
        suites.Select((s, i) => new Payload(IkePayload.Transform, EspTransform(s, i + 1, EspLife, nat))).ToArray());

    public static byte[] PhaseTwoReply(IkeTransform selection, uint spi, bool nat) => Encode(3, Wire.Bytes(spi),
        [new(IkePayload.Transform, EspTransform(selection.Suite, selection.Number, selection.Lifetime, nat))]);

    private static byte[] EspTransform(CryptoSuite s, int number, int life, bool nat) =>
        Transform(number, s.Cipher == Cipher.TripleDes ? 3 : 12, (1, 1), (2, life), (4, nat ? 4 : 2),
            (5, s.Integrity switch { Integrity.Md5 => 1, Integrity.Sha1 => 2, _ => 5 }),
            (6, s.Cipher == Cipher.TripleDes ? 0 : 8 * s.KeySize));

    private static int CipherId(Cipher c) => c == Cipher.TripleDes ? 5 : 7;
    private static int HashId(Integrity h) => h switch { Integrity.Md5 => 1, Integrity.Sha256 => 4, _ => 2 };

    private static byte[] Transform(int number, int id, params (int Id, int Value)[] attributes)
    {
        using MemoryStream bytes = new();
        bytes.Write([(byte)number, (byte)id, 0, 0]);
        foreach (var attr in attributes)
        {
            if (attr.Value == 0) continue;
            if (attr.Value <= ushort.MaxValue)
            {
                bytes.Write(Wire.Bytes((ushort)(attr.Id | 0x8000)));
                bytes.Write(Wire.Bytes((ushort)attr.Value));
            }
            else
            {
                bytes.Write(Wire.Bytes((ushort)attr.Id));
                bytes.Write(Wire.Bytes((ushort)4));
                bytes.Write(Wire.Bytes((uint)attr.Value));
            }
        }
        return bytes.ToArray();
    }

    private static byte[] Encode(byte protocol, byte[] spi, Payload[] transforms)
    {
        byte[] proposalBody = Wire.Join([1, protocol, (byte)spi.Length, (byte)transforms.Length], spi, IkeWire.Encode(transforms));
        return Wire.Join(Wire.Bytes(1u), Wire.Bytes(1u), IkeWire.Encode(new Payload(IkePayload.Proposal, proposalBody)));
    }

    public static IkeTransform ReadPhaseOne(ReadOnlySpan<byte> body, CryptoSuite[] offered, DhGroup[] groups, bool rsa)
    {
        var (_, transforms) = Read(body, 1);
        if (transforms.Count != 1) throw IkeWire.Invalid();
        byte[] chosen = transforms[0].Data;
        var attr = ReadAttributes(chosen, false, out int lifetime);
        var group = (DhGroup)attr.GetValueOrDefault(4);
        foreach (var s in offered)
        {
            if (attr.GetValueOrDefault(1) == CipherId(s.Cipher) && attr.GetValueOrDefault(2) == HashId(s.Integrity) &&
                attr.GetValueOrDefault(3) == (rsa ? 3 : 1) && groups.Contains(group) && chosen[1] == 1 &&
                ValidKeySize(s, attr.GetValueOrDefault(14)))
                return new IkeTransform(s, group, Math.Min(lifetime, IkeLife));
        }
        throw new InvalidDataException("IKE Phase 1 の選択がクライアントの提案と一致しません。");
    }

    public static IkeTransform ReadPhaseTwo(ReadOnlySpan<byte> body, CryptoSuite[] offered, bool nat, bool response)
    {
        var (spi, transforms) = Read(body, 3);
        if (response && transforms.Count != 1) throw IkeWire.Invalid();
        foreach (var transform in transforms)
        {
            byte[] data = transform.Data;
            var attr = ReadAttributes(data, true, out int lifetime);
            if (attr.GetValueOrDefault(4) != (nat ? 4 : 2) || attr.GetValueOrDefault(3) != 0 || attr.ContainsKey(11)) continue;
            foreach (var suite in offered)
            {
                int auth = suite.Integrity switch { Integrity.Md5 => 1, Integrity.Sha1 => 2, _ => 5 };
                if (data[1] == (suite.Cipher == Cipher.TripleDes ? 3 : 12) && auth == attr.GetValueOrDefault(5) &&
                    ValidKeySize(suite, attr.GetValueOrDefault(6)))
                    return new IkeTransform(suite, DhGroup.Auto, Math.Min(lifetime, EspLife), spi, data[0]);
            }
        }
        throw new InvalidDataException("IKE Quick Mode の ESP 提案に一致する方式がありません。");
    }

    private static bool ValidKeySize(CryptoSuite suite, int bits) => bits == 8 * suite.KeySize ||
        (bits == 0 && suite.Cipher is Cipher.Aes128 or Cipher.TripleDes);

    private static (uint Spi, List<Payload> Transforms) Read(ReadOnlySpan<byte> body, int protocol)
    {
        if (body.Length < 8 || Wire.U32(body) != 1 || Wire.U32(body, 4) != 1) throw IkeWire.Invalid();
        var proposals = IkeWire.Decode(body[8..], IkePayload.Proposal, out int length);
        if (proposals.Count != 1 || length != body.Length - 8) throw IkeWire.Invalid();
        ReadOnlySpan<byte> proposal = proposals[0].Data;
        int spiSize = protocol == 1 ? 0 : 4;
        if (proposal.Length < 4 + spiSize || proposal[1] != protocol || proposal[2] != spiSize) throw IkeWire.Invalid();
        uint spi = spiSize == 4 ? Wire.U32(proposal, 4) : 0;
        if (spiSize == 4 && spi < 256) throw IkeWire.Invalid();
        var transforms = new List<Payload>(proposal[3]);
        var transformBytes = proposal[(4 + spiSize)..];
        for (int i = 0; i < proposal[3]; i++)
        {
            if (transformBytes.Length < 8) throw IkeWire.Invalid();
            byte next = transformBytes[0];
            int size = Wire.U16(transformBytes, 2);
            bool last = i == proposal[3] - 1;
            // Some peers leave Next Payload = Transform on the final entry. Both enclosing
            // lengths and the declared count must still agree before accepting this form.
            if (size < 8 || size > transformBytes.Length || next != 3 && !(last && next == 0)) throw IkeWire.Invalid();
            transforms.Add(new Payload(IkePayload.Transform, transformBytes[4..size].ToArray()));
            transformBytes = transformBytes[size..];
        }
        if (!transformBytes.IsEmpty || transforms.Count == 0) throw IkeWire.Invalid();
        return (spi, transforms);
    }

    private static Dictionary<int, int> ReadAttributes(ReadOnlySpan<byte> transform, bool esp, out int lifetime)
    {
        if (transform.Length < 4) throw IkeWire.Invalid();
        var values = new Dictionary<int, int>();
        lifetime = esp ? EspLife : IkeLife;
        int lifeType = 0;
        var attributes = transform[4..];
        while (!attributes.IsEmpty)
        {
            if (attributes.Length < 4) throw IkeWire.Invalid();
            int type = Wire.U16(attributes);
            uint value = Wire.U16(attributes, 2);
            attributes = attributes[4..];
            if ((type & 0x8000) == 0)
            {
                if (value == 0 || value > attributes.Length) throw IkeWire.Invalid();
                var data = attributes[..(int)value];
                attributes = attributes[(int)value..];
                while (data.Length > 4 && data[0] == 0) data = data[1..];
                if (data.Length > 4) throw IkeWire.Invalid();
                value = 0;
                foreach (byte b in data) value = (value << 8) | b;
            }
            type &= 0x7fff;
            int number = (int)Math.Min(value, int.MaxValue);
            if (type == (esp ? 1 : 11)) lifeType = number;
            else if (type == (esp ? 2 : 12))
            {
                if (lifeType == 1 && number > 0) lifetime = Math.Min(lifetime, number);
            }
            else if (!values.TryAdd(type, number)) throw IkeWire.Invalid();
        }
        return values;
    }
}
