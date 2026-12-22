using System.Numerics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace Nullnium.IkeV2.Protocol;

internal sealed class MschapV2(string user, byte[] password) : IDisposable
{
    private byte[]? _expected;
    private byte[]? _msk;
    private byte _chapId;
    private byte _eapId;
    private bool _verified;
    private bool _sentIdentity;

    public ReadOnlySpan<byte> Finish(ReadOnlySpan<byte> success)
    {
        Wire.Require(_verified && success.Length == 4 && Wire.U16(success[2..]) == 4 &&
            success[0] == 3 && success[1] == _eapId, "EAP Success が無効です。");
        return _msk;
    }

    public Payload Process(ReadOnlySpan<byte> request)
    {
        Wire.Require(request.Length >= 4 && Wire.U16(request[2..]) == request.Length, "EAP の長さが無効です。");
        if (request[0] == 4)
            throw new IkeException("対向が EAP 認証を拒否しました。");
        Wire.Require(!_verified && request[0] == 1 && request.Length >= 5, "EAP Request が無効です。");
        _eapId = request[1];
        byte type = request[4];
        var body = request[5..];
        if (type == 1 && _msk == null && !_sentIdentity)
        {
            _sentIdentity = true;
            return Response(_eapId, 1, Encoding.UTF8.GetBytes(user));
        }

        if (type != 26 && _msk == null)
            return Response(_eapId, 3, [26]);

        Wire.Require(type == 26 && body.Length >= 4 && Wire.U16(body[2..]) == body.Length, "MSCHAPv2 が無効です。");
        if (body[0] == 4)
            throw new IkeException("対向が MSCHAPv2 認証を拒否しました。");
        if (body[0] == 1 && _msk == null)
        {
            Wire.Require(body.Length >= 21 && body[4] == 16, "MSCHAPv2 チャレンジが無効です。");
            _chapId = body[1];
            byte[] local = RandomNumberGenerator.GetBytes(16);
            byte[] userBytes = Encoding.UTF8.GetBytes(user);
            byte[] response = new byte[54 + userBytes.Length];
            response[0] = 2;
            response[1] = _chapId;
            Wire.Put(response.AsSpan(2), (ushort)response.Length);
            response[4] = 49;
            local.CopyTo(response.AsSpan(5));
            userBytes.CopyTo(response.AsSpan(54));
            var proof = Calculate(user, password, local, body.Slice(5, 16));
            proof.NtResponse.CopyTo(response.AsSpan(29, 24));
            _expected = proof.Authenticator;
            _msk = proof.Msk;
            return Response(_eapId, 26, response);
        }

        Wire.Require(body[0] == 3 && body[1] == _chapId && _expected != null && body.Length >= 46 &&
            body.Slice(4, 2).SequenceEqual("S="u8), "MSCHAPv2 Success が無効です。");
        byte[] remote = Convert.FromHexString(Encoding.ASCII.GetString(body.Slice(6, 40)));
        if (!CryptographicOperations.FixedTimeEquals(remote, _expected))
            throw new IkeException("MSCHAPv2 のサーバー応答を認証できませんでした。");
        _verified = true;
        return Response(_eapId, 26, [3]);
    }

    private static Payload Response(byte id, byte type, byte[] data)
    {
        var result = new byte[5 + data.Length];
        result[0] = 2;
        result[1] = id;
        Wire.Put(result.AsSpan(2), (ushort)result.Length);
        result[4] = type;
        data.CopyTo(result.AsSpan(5));
        return new(PayloadType.Eap, result);
    }

    internal static (byte[] NtResponse, byte[] Authenticator, byte[] Msk) Calculate(string user,
        byte[] utf8Password, ReadOnlySpan<byte> peer, ReadOnlySpan<byte> server)
    {
        string account = user[(user.LastIndexOf('\\') + 1)..];
        byte[] both = Wire.Join(peer.ToArray(), server.ToArray(), Encoding.UTF8.GetBytes(account));
        byte[] challenge = SHA1.HashData(both)[..8];

        Span<char> characters = utf8Password.Length <= 512 ? stackalloc char[utf8Password.Length] : new char[utf8Password.Length];
        int charCount = Encoding.UTF8.GetChars(utf8Password, characters);
        Span<byte> passwordHash = stackalloc byte[21];
        Span<byte> passwordHashHash = stackalloc byte[16];
        passwordHash.Clear();
        try
        {
            HashMd4(MemoryMarshal.AsBytes(characters[..charCount]), passwordHash[..16]);
            HashMd4(passwordHash[..16], passwordHashHash);
            var nt = new byte[24];
            for (int i = 0; i < 3; i++)
                DesEncrypt(passwordHash.Slice(i * 7, 7), challenge, nt.AsSpan(i * 8, 8));
            byte[] hash = passwordHashHash.ToArray();
            try
            {
                byte[] digest = Sha1Parts(hash, nt, "Magic server to client signing constant"u8);
                byte[] authenticator = Sha1Parts(digest, challenge, "Pad to make it do more than one iteration"u8);
                byte[] master = Sha1Parts(hash, nt, "This is the MPPE Master Key"u8);
                try
                {
                    var msk = new byte[64];
                    AsymmetricKey(master.AsSpan(0, 16),
                        "On the client side, this is the send key; on the server side, it is the receive key."u8,
                        msk.AsSpan(0, 16));
                    AsymmetricKey(master.AsSpan(0, 16),
                        "On the client side, this is the receive key; on the server side, it is the send key."u8,
                        msk.AsSpan(16, 16));
                    return (nt, authenticator, msk);
                }
                finally { CryptographicOperations.ZeroMemory(master); }
            }
            finally { CryptographicOperations.ZeroMemory(hash); }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(characters));
            CryptographicOperations.ZeroMemory(passwordHash);
            CryptographicOperations.ZeroMemory(passwordHashHash);
        }
    }

    private static byte[] Sha1Parts(ReadOnlySpan<byte> first, ReadOnlySpan<byte> second, ReadOnlySpan<byte> third)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA1);
        hash.AppendData(first);
        hash.AppendData(second);
        hash.AppendData(third);
        return hash.GetHashAndReset();
    }

    private static void AsymmetricKey(ReadOnlySpan<byte> master, ReadOnlySpan<byte> description, Span<byte> output)
    {
        Span<byte> pad = stackalloc byte[40];
        pad.Clear();
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA1);
        hash.AppendData(master);
        hash.AppendData(pad);
        hash.AppendData(description);
        pad.Fill(0xf2);
        hash.AppendData(pad);
        byte[] result = hash.GetHashAndReset();
        result.AsSpan(0, 16).CopyTo(output);
        CryptographicOperations.ZeroMemory(result);
    }

    private static unsafe void HashMd4(ReadOnlySpan<byte> message, Span<byte> output)
    {
        Cng.Check(Cng.Open(out nint algorithm, "MD4", null, 0));
        try
        {
            fixed (byte* input = message, result = output)
                Cng.Check(Cng.Hash(algorithm, null, 0, input, message.Length, result, output.Length));
        }
        finally { _ = Cng.Close(algorithm, 0); }
    }

    private static unsafe void DesEncrypt(ReadOnlySpan<byte> source, ReadOnlySpan<byte> message, Span<byte> output)
    {
        Span<byte> key = stackalloc byte[8];
        ulong reversed = ((ulong)Wire.U32(source) << 24) | ((ulong)Wire.U16(source[4..]) << 8) | source[6];
        for (int i = 0; i < key.Length; i++)
        {
            byte septet = (byte)((reversed >> (49 - i * 7)) & 127);
            key[i] = (byte)((septet << 1) | (1 ^ (BitOperations.PopCount(septet) & 1)));
        }

        Cng.Check(Cng.Open(out nint algorithm, "DES", null, 0));
        nint handle = 0;
        try
        {
            Cng.SetString(algorithm, "ChainingMode", "ChainingModeECB");
            fixed (byte* secret = key, from = message, to = output)
            {
                Cng.Check(Cng.GenerateSymmetricKey(algorithm, out handle, null, 0, secret, key.Length, 0));
                Cng.Check(Cng.Encrypt(handle, from, message.Length, 0, null, 0, to, output.Length, out _, 0));
            }
        }
        finally
        {
            if (handle != 0)
                _ = Cng.DestroyKey(handle);
            _ = Cng.Close(algorithm, 0);
            CryptographicOperations.ZeroMemory(key);
        }
    }

    public void Dispose()
    {
        if (_msk != null)
            CryptographicOperations.ZeroMemory(_msk);
        if (_expected != null)
            CryptographicOperations.ZeroMemory(_expected);
    }
}
