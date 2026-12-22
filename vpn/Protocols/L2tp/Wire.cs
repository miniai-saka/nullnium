using System.Buffers.Binary;
using System.Net;
using System.Security.Cryptography;

namespace Nullnium.L2tp;

internal static class Wire
{
    public static ushort U16(ReadOnlySpan<byte> data, int offset = 0) => BinaryPrimitives.ReadUInt16BigEndian(data[offset..]);
    public static uint U32(ReadOnlySpan<byte> data, int offset = 0) => BinaryPrimitives.ReadUInt32BigEndian(data[offset..]);
    public static void Put(Span<byte> data, int offset, ushort value) => BinaryPrimitives.WriteUInt16BigEndian(data[offset..], value);
    public static void Put(Span<byte> data, int offset, uint value) => BinaryPrimitives.WriteUInt32BigEndian(data[offset..], value);
    public static byte[] Bytes(ushort value) { byte[] bytes = new byte[2]; Put(bytes, 0, value); return bytes; }
    public static byte[] Bytes(uint value) { byte[] bytes = new byte[4]; Put(bytes, 0, value); return bytes; }

    public static ushort RandomId() => (ushort)RandomNumberGenerator.GetInt32(1, 65536);
    public static uint RandomSpi() => (uint)RandomNumberGenerator.GetInt32(256, int.MaxValue);

    public static byte[] Join(params byte[][] parts)
    {
        byte[] joined = new byte[parts.Sum(x => x.Length)];
        int offset = 0;
        foreach (byte[] part in parts)
        {
            part.CopyTo(joined, offset);
            offset += part.Length;
        }
        return joined;
    }

    public static int Ipv4Header(ReadOnlySpan<byte> packet)
    {
        if (packet.Length < 20 || packet[0] >> 4 != 4) return 0;
        int size = (packet[0] & 15) * 4;
        return size >= 20 && size <= packet.Length && U16(packet, 2) >= size && U16(packet, 2) <= packet.Length ? size : 0;
    }

    public static bool IsUnicast(IPAddress address)
    {
        uint value = Ipv4Prefix.ToUInt32(address);
        return value >> 24 is > 0 and < 224 and not 127 && value >> 16 != 0xa9fe;
    }
}
