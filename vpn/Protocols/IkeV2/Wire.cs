using System.Buffers.Binary;
using System.Net;
using System.Security.Cryptography;

namespace Nullnium.IkeV2.Protocol;

internal enum PayloadType : byte
{
    None, Sa = 33, Ke, Idi, Idr, Cert, CertReq, Auth, Nonce, Notify, Delete, Vendor,
    Tsi, Tsr, Encrypted, Configuration, Eap, Fragment = 53
}

internal enum Exchange : byte { Init = 34, Auth, Child, Info }
internal enum NotifyType : ushort
{
    UnsupportedCriticalPayload = 1, InvalidSyntax = 7, NoProposal = 14, InvalidKe = 17,
    AuthenticationFailed = 24, NoAdditionalSas = 35, TsUnacceptable = 38,
    TemporaryFailure = 43, ChildSaNotFound = 44,
    NatSource = 16388, NatDestination = 16389, Cookie = 16390,
    RekeySa = 16393, Mobike = 16396, NoAdditionalAddresses = 16399,
    UpdateSaAddresses = 16400, Cookie2 = 16401, Fragmentation = 16430, SignatureHashAlgorithms = 16431
}

internal sealed class IkeException(string message, bool retryable = false) : Exception(message)
{
    public bool Retryable { get; } = retryable;
}

internal sealed class WireException(string message, byte? critical = null) : FormatException(message)
{
    public byte? Critical { get; } = critical;
}

internal static class Wire
{
    public static ushort U16(ReadOnlySpan<byte> source) => BinaryPrimitives.ReadUInt16BigEndian(source);
    public static uint U32(ReadOnlySpan<byte> source) => BinaryPrimitives.ReadUInt32BigEndian(source);
    public static ulong U64(ReadOnlySpan<byte> source) => BinaryPrimitives.ReadUInt64BigEndian(source);
    public static void Put(Span<byte> destination, ushort value) => BinaryPrimitives.WriteUInt16BigEndian(destination, value);
    public static void Put(Span<byte> destination, uint value) => BinaryPrimitives.WriteUInt32BigEndian(destination, value);
    public static void Put(Span<byte> destination, ulong value) => BinaryPrimitives.WriteUInt64BigEndian(destination, value);

    public static void Require(bool valid, string reason)
    {
        if (!valid)
            throw new WireException(reason);
    }

    public static ulong RandomSpi64()
    {
        Span<byte> bytes = stackalloc byte[8];
        do { RandomNumberGenerator.Fill(bytes); } while (U64(bytes) == 0);
        return U64(bytes);
    }

    public static uint RandomSpi32()
    {
        Span<byte> bytes = stackalloc byte[4];
        do { RandomNumberGenerator.Fill(bytes); } while (U32(bytes) < 256);
        return U32(bytes);
    }

    public static byte[] Join(params byte[][] pieces)
    {
        var result = new byte[pieces.Sum(piece => piece.Length)];
        int offset = 0;
        foreach (byte[] piece in pieces)
        {
            piece.CopyTo(result.AsSpan(offset));
            offset += piece.Length;
        }
        return result;
    }
}

internal readonly record struct IkeHeader(ulong SpiI, ulong SpiR, PayloadType First, Exchange Exchange,
    bool Initiator, bool Response, uint MessageId)
{
    public const int Size = 28;

    public static IkeHeader Read(ReadOnlySpan<byte> message)
    {
        Wire.Require(message.Length >= Size && message[17] >> 4 == 2 &&
            Wire.U32(message[24..]) == message.Length, "IKE ヘッダーが無効です。");
        return new(Wire.U64(message), Wire.U64(message[8..]), (PayloadType)message[16], (Exchange)message[18],
            (message[19] & 8) != 0, (message[19] & 32) != 0, Wire.U32(message[20..]));
    }

    public void Write(Span<byte> target)
    {
        Wire.Put(target, SpiI);
        Wire.Put(target[8..], SpiR);
        target[16] = (byte)First;
        target[17] = 0x20;
        target[18] = (byte)Exchange;
        target[19] = (byte)((Initiator ? 8 : 0) | (Response ? 32 : 0));
        Wire.Put(target[20..], MessageId);
        Wire.Put(target[24..], (uint)target.Length);
    }

    public byte[] Encode(params Payload[] payloads)
    {
        byte[] body = Payload.Encode(payloads, out var first);
        var packet = new byte[Size + body.Length];
        (this with { First = first }).Write(packet);
        body.CopyTo(packet.AsSpan(Size));
        return packet;
    }
}

internal readonly record struct Payload(PayloadType Type, ReadOnlyMemory<byte> Data)
{
    public static byte[] Encode(IReadOnlyList<Payload> payloads, out PayloadType first)
    {
        first = payloads.Count == 0 ? PayloadType.None : payloads[0].Type;
        byte[] encoded = new byte[payloads.Sum(p => p.Data.Length + 4)];
        int position = 0;
        for (int i = 0; i < payloads.Count; i++)
        {
            var payload = payloads[i];
            int length = payload.Data.Length + 4;
            encoded[position] = (byte)(i + 1 < payloads.Count ? payloads[i + 1].Type : PayloadType.None);
            Wire.Put(encoded.AsSpan(position + 2), checked((ushort)length));
            payload.Data.Span.CopyTo(encoded.AsSpan(position + 4));
            position += length;
        }
        return encoded;
    }

    public static List<Payload> Read(PayloadType first, ReadOnlyMemory<byte> content)
    {
        List<Payload> result = [];
        var type = first;
        while (type != PayloadType.None)
        {
            Wire.Require(content.Length >= 4 && result.Count < 128, "IKE ペイロードチェーンが無効です。");
            var span = content.Span;
            int len = Wire.U16(span[2..]);
            Wire.Require(len >= 4 && len <= span.Length, "IKE ペイロード長が無効です。");
            if (type is PayloadType.Encrypted or PayloadType.Fragment)
                throw new WireException("暗号化ペイロードの位置が無効です。");
            if (type < PayloadType.Sa || type > PayloadType.Eap)
            {
                if ((span[1] & 0x80) != 0)
                    throw new WireException("未対応の必須ペイロードです。", (byte)type);
            }
            else
            {
                result.Add(new(type, content.Slice(4, len - 4)));
            }
            type = (PayloadType)span[0];
            content = content[len..];
        }
        Wire.Require(content.IsEmpty, "IKE ペイロード末尾に余分なデータがあります。");
        return result;
    }

    public static ReadOnlyMemory<byte>? Optional(IEnumerable<Payload> items, PayloadType type)
    {
        ReadOnlyMemory<byte>? found = null;
        foreach (var item in items)
        {
            if (item.Type != type)
                continue;
            Wire.Require(found is null, $"IKE ペイロード {type} が重複しています。");
            found = item.Data;
        }
        return found;
    }

    public static ReadOnlyMemory<byte> Get(IEnumerable<Payload> items, PayloadType type) =>
        Optional(items, type) ?? throw new WireException($"IKE ペイロード {type} がありません。");

    public static Payload Notification(NotifyType type, ReadOnlySpan<byte> data = default, byte protocol = 0,
        uint spi = 0)
    {
        bool hasSpi = spi != 0;
        var body = new byte[4 + (hasSpi ? 4 : 0) + data.Length];
        body[0] = protocol;
        body[1] = hasSpi ? (byte)4 : (byte)0;
        Wire.Put(body.AsSpan(2), (ushort)type);
        if (hasSpi)
            Wire.Put(body.AsSpan(4), spi);
        data.CopyTo(body.AsSpan(hasSpi ? 8 : 4));
        return new(PayloadType.Notify, body);
    }

    public static Payload KeyExchange(ushort group, byte[] publicKey)
    {
        var data = new byte[4 + publicKey.Length];
        Wire.Put(data, group);
        publicKey.CopyTo(data.AsSpan(4));
        return new(PayloadType.Ke, data);
    }

    public static ReadOnlySpan<byte> ReadKe(List<Payload> items, ushort group)
    {
        var ke = Get(items, PayloadType.Ke).Span;
        Wire.Require(ke.Length > 4 && Wire.U16(ke) == group, "KE の DH グループが一致しません。");
        return ke[4..];
    }

    public static byte[] ReadNonce(List<Payload> items, int minimum = 16)
    {
        var nonce = Get(items, PayloadType.Nonce);
        Wire.Require(nonce.Length >= minimum && nonce.Length <= 256, "IKE nonce の長さが無効です。");
        return nonce.ToArray();
    }

    public static Payload Delete(byte protocol, params uint[] spis)
    {
        var body = new byte[4 + 4 * spis.Length];
        body[0] = protocol;
        body[1] = protocol == 1 ? (byte)0 : (byte)4;
        Wire.Put(body.AsSpan(2), (ushort)spis.Length);
        for (int i = 0; i < spis.Length; i++)
            Wire.Put(body.AsSpan(4 + 4 * i), spis[i]);
        return new(PayloadType.Delete, body);
    }
}

internal readonly record struct Notification(NotifyType Type, byte Protocol, ReadOnlyMemory<byte> Spi,
    ReadOnlyMemory<byte> Data)
{
    public static List<Notification> Read(IEnumerable<Payload> items)
    {
        List<Notification> result = [];
        foreach (var item in items)
        {
            if (item.Type != PayloadType.Notify)
                continue;
            var span = item.Data.Span;
            Wire.Require(span.Length >= 4 && span.Length >= 4 + span[1], "Notify の長さが無効です。");
            int size = span[1];
            result.Add(new((NotifyType)Wire.U16(span[2..]), span[0],
                item.Data.Slice(4, size), item.Data[(4 + size)..]));
        }
        return result;
    }

    public static void ThrowErrors(IEnumerable<Notification> notifications, Exchange exchange)
    {
        foreach (var item in notifications)
        {
            if ((ushort)item.Type < 16384)
                throw new IkeException($"{exchange}: 対向が IKE エラー {(ushort)item.Type} ({item.Type}) を返しました。",
                    item.Type is NotifyType.TemporaryFailure);
        }
    }

    public static byte[] NatHash(ulong spiI, ulong spiR, IPEndPoint endpoint)
    {
        Span<byte> material = stackalloc byte[22];
        Wire.Put(material, spiI);
        Wire.Put(material[8..], spiR);
        Wire.Put(material[16..], IpNumbers.ToUInt32(endpoint.Address));
        Wire.Put(material[20..], (ushort)endpoint.Port);
        return SHA1.HashData(material);
    }
}
