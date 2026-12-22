using System.Security.Cryptography;
using System.Text;

namespace Nullnium.L2tp;

internal static class MsChapV2
{
    public static byte[] PasswordHash(string password)
    {
        byte[] utf16 = Encoding.Unicode.GetBytes(password);
        try { return Md4(utf16); }
        finally { CryptographicOperations.ZeroMemory(utf16); }
    }

    public static byte[] Md4(ReadOnlySpan<byte> input)
    {
        using var hash = new Cng.HashKey("MD4", 16, []);
        byte[] result = new byte[16];
        hash.Compute(input, result);
        return result;
    }

    public static byte[] ChallengeHash(ReadOnlySpan<byte> peer, ReadOnlySpan<byte> server, string user)
    {
        int slash = user.LastIndexOf('\\');
        return SHA1.HashData(Wire.Join(peer.ToArray(), server.ToArray(), Encoding.UTF8.GetBytes(user[(slash + 1)..])))[..8];
    }

    public static byte[] NtResponse(ReadOnlySpan<byte> challenge, ReadOnlySpan<byte> passwordHash)
    {
        Span<byte> padded = stackalloc byte[21], key = stackalloc byte[8];
        padded.Clear();
        passwordHash.CopyTo(padded);
        byte[] answer = new byte[24];
        try
        {
            for (int block = 0; block < 3; block++)
            {
                ReadOnlySpan<byte> source = padded.Slice(block * 7, 7);
                key[0] = (byte)(source[0] & 0xfe);
                for (int i = 1; i < 7; i++) key[i] = (byte)(((source[i - 1] << (8 - i)) | (source[i] >> i)) & 0xfe);
                key[7] = (byte)(source[6] << 1);
                for (int i = 0; i < 8; i++) if ((System.Numerics.BitOperations.PopCount(key[i]) & 1) == 0) key[i] |= 1;
                using var des = new Cng.BlockKey("DES", key, false);
                des.Transform(true, challenge, [], answer.AsSpan(block * 8, 8));
            }
            return answer;
        }
        finally { CryptographicOperations.ZeroMemory(padded); CryptographicOperations.ZeroMemory(key); }
    }

    public static byte[] Authenticator(ReadOnlySpan<byte> passwordHashHash, byte[] ntResponse, byte[] challenge)
    {
        byte[] digest = SHA1.HashData(Wire.Join(passwordHashHash.ToArray(), ntResponse, "Magic server to client signing constant"u8.ToArray()));
        return SHA1.HashData(Wire.Join(digest, challenge, "Pad to make it do more than one iteration"u8.ToArray()));
    }

    public static byte[] MasterKey(ReadOnlySpan<byte> passwordHashHash, byte[] ntResponse) =>
        SHA1.HashData(Wire.Join(passwordHashHash.ToArray(), ntResponse, "This is the MPPE Master Key"u8.ToArray()))[..16];
}

internal sealed class Mppe128 : IDisposable
{
    private readonly byte[] _start, _session = new byte[16];
    private int _coherency = 4095;

    public Mppe128(ReadOnlySpan<byte> master, bool clientSend)
    {
        ReadOnlySpan<byte> magic = clientSend
            ? "On the client side, this is the send key; on the server side, it is the receive key."u8
            : "On the client side, this is the receive key; on the server side, it is the send key."u8;
        Span<byte> material = stackalloc byte[16 + 80 + magic.Length];
        master.CopyTo(material);
        material.Slice(16, 40).Clear();
        magic.CopyTo(material[56..]);
        material[^40..].Fill(0xf2);
        Span<byte> digest = stackalloc byte[20];
        SHA1.HashData(material, digest);
        _start = digest[..16].ToArray();
        Derive(_start, _session);
        CryptographicOperations.ZeroMemory(material);
        CryptographicOperations.ZeroMemory(digest);
    }

    private void Derive(ReadOnlySpan<byte> current, Span<byte> output)
    {
        Span<byte> material = stackalloc byte[112], hash = stackalloc byte[20];
        _start.CopyTo(material);
        material.Slice(16, 40).Clear();
        current.CopyTo(material[56..]);
        material[^40..].Fill(0xf2);
        SHA1.HashData(material, hash);
        hash[..16].CopyTo(output);
        CryptographicOperations.ZeroMemory(material);
        CryptographicOperations.ZeroMemory(hash);
    }

    private void Advance()
    {
        _coherency = (_coherency + 1) & 4095;
        Span<byte> interim = stackalloc byte[16];
        Derive(_session, interim);
        interim.CopyTo(_session);
        Rc4(interim, _session);
        CryptographicOperations.ZeroMemory(interim);
    }

    public int Seal(ReadOnlySpan<byte> payload, Span<byte> output)
    {
        Advance();
        Wire.Put(output, 0, (ushort)(0x9000 | _coherency));
        Wire.Put(output, 2, (ushort)0x0021);
        payload.CopyTo(output[4..]);
        Rc4(_session, output.Slice(2, payload.Length + 2));
        return payload.Length + 4;
    }

    public int Open(ReadOnlySpan<byte> packet, Span<byte> output)
    {
        if (packet.Length < 3 || packet.Length - 2 > output.Length || (Wire.U16(packet) & 0xf000) != 0x9000) return 0;
        int difference = ((Wire.U16(packet) & 4095) - _coherency) & 4095;
        if (difference is 0 or > 2048) return 0;
        for (int i = 0; i < difference; i++) Advance();
        packet[2..].CopyTo(output);
        Rc4(_session, output[..(packet.Length - 2)]);
        return packet.Length - 2;
    }

    internal static void Rc4(ReadOnlySpan<byte> key, Span<byte> bytes)
    {
        Span<byte> s = stackalloc byte[256];
        for (int i = 0; i < s.Length; i++) s[i] = (byte)i;
        int j = 0;
        for (int i = 0; i < s.Length; i++)
        {
            j = (j + s[i] + key[i % key.Length]) & 255;
            (s[i], s[j]) = (s[j], s[i]);
        }
        j = 0;
        int a = 0;
        for (int i = 0; i < bytes.Length; i++)
        {
            a = (a + 1) & 255;
            j = (j + s[a]) & 255;
            (s[a], s[j]) = (s[j], s[a]);
            bytes[i] ^= s[(s[a] + s[j]) & 255];
        }
        CryptographicOperations.ZeroMemory(s);
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(_start);
        CryptographicOperations.ZeroMemory(_session);
    }
}
