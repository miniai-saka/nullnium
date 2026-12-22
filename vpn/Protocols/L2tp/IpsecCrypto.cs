using System.Numerics;
using System.Security.Cryptography;

namespace Nullnium.L2tp;

internal readonly record struct CryptoSuite(Cipher Cipher, Integrity Integrity)
{
    public string CngCipher => Cipher == Cipher.TripleDes ? "3DES" : "AES";
    public string CngHash => Integrity switch { Integrity.Sha256 => "SHA256", Integrity.Md5 => "MD5", _ => "SHA1" };
    public int KeySize => Cipher switch { Cipher.Aes256 => 32, Cipher.TripleDes => 24, _ => 16 };
    public int HashSize => Integrity switch { Integrity.Sha256 => 32, Integrity.Md5 => 16, _ => 20 };
    public int TagSize => Integrity == Integrity.Sha256 ? 16 : 12;
    public byte[] Hash(ReadOnlySpan<byte> input) => Integrity switch
    {
        Integrity.Sha256 => SHA256.HashData(input), Integrity.Md5 => MD5.HashData(input), _ => SHA1.HashData(input)
    };
    public byte[] Prf(ReadOnlySpan<byte> key, ReadOnlySpan<byte> input) => Integrity switch
    {
        Integrity.Sha256 => HMACSHA256.HashData(key, input), Integrity.Md5 => HMACMD5.HashData(key, input),
        _ => HMACSHA1.HashData(key, input)
    };

    public static CryptoSuite[] Proposals(Cipher cipher, Integrity integrity)
    {
        Cipher[] ciphers = cipher == Cipher.Auto ? [Cipher.Aes256, Cipher.Aes128] : [cipher];
        Integrity[] hashes = integrity == Integrity.Auto ? [Integrity.Sha256, Integrity.Sha1] : [integrity];
        return (from c in ciphers from h in hashes select new CryptoSuite(c, h)).ToArray();
    }
}

internal sealed class Modp
{
    private const string Prime2 = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74" +
        "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437" +
        "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF";
    private const string Prime14 = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74" +
        "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437" +
        "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05" +
        "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB" +
        "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
        "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718" +
        "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF";

    private readonly BigInteger _prime;
    private readonly int _size;
    private BigInteger _secret;
    public byte[] Public { get; }

    public Modp(DhGroup group)
    {
        byte[] prime = Convert.FromHexString(group == DhGroup.Modp2048 ? Prime14 : Prime2);
        _prime = new BigInteger(prime, true, true);
        _size = prime.Length;
        Span<byte> secret = stackalloc byte[32];
        RandomNumberGenerator.Fill(secret);
        secret[0] |= 0x80;
        _secret = new BigInteger(secret, true, true);
        CryptographicOperations.ZeroMemory(secret);
        Public = Encode(BigInteger.ModPow(2, _secret, _prime));
    }

    public byte[] Derive(ReadOnlySpan<byte> peer)
    {
        if (peer.Length != _size) throw new InvalidDataException("IKE の DH 公開値の長さが異常です。");
        BigInteger y = new(peer, true, true);
        if (y < 2 || y > _prime - 2 || BigInteger.ModPow(y, (_prime - 1) / 2, _prime) != 1)
            throw new InvalidDataException("IKE の DH 公開値が有効範囲外です。");
        byte[] shared = Encode(BigInteger.ModPow(y, _secret, _prime));
        _secret = 0;
        return shared;
    }

    private byte[] Encode(BigInteger value)
    {
        byte[] bytes = new byte[_size];
        value.TryWriteBytes(bytes.AsSpan(_size - value.GetByteCount(true)), out _, true, true);
        return bytes;
    }
}

internal sealed class EspSa : IDisposable
{
    private readonly Cng.BlockKey _cipher;
    private readonly Cng.HashKey _hmac;
    private readonly int _tagSize;
    private uint _sent, _highest;
    private ulong _seen;
    public uint Spi { get; }
    public uint Sent => _sent;

    public EspSa(uint spi, CryptoSuite suite, ReadOnlySpan<byte> keyMaterial)
    {
        Spi = spi;
        _tagSize = suite.TagSize;
        _cipher = new Cng.BlockKey(suite.CngCipher, keyMaterial[..suite.KeySize]);
        try { _hmac = new Cng.HashKey(suite.CngHash, suite.HashSize, keyMaterial.Slice(suite.KeySize, suite.HashSize)); }
        catch { _cipher.Dispose(); throw; }
    }

    // The transport-mode next header is UDP. Plaintext buffer reserves one CBC block and the ESP trailer.
    public int Seal(Span<byte> plaintext, int size, Span<byte> wire)
    {
        if (_sent == uint.MaxValue) throw new IOException("ESP のシーケンス番号を使い切りました。");
        int block = _cipher.BlockSize;
        int pad = (block - (size + 2) % block) % block;
        for (int i = 0; i < pad; i++) plaintext[size + i] = (byte)(i + 1);
        plaintext[size + pad] = (byte)pad;
        plaintext[size + pad + 1] = 17;
        int encrypted = size + pad + 2;
        int header = 8 + block;
        Wire.Put(wire, 0, Spi);
        Wire.Put(wire, 4, ++_sent);
        Span<byte> iv = wire.Slice(8, block);
        RandomNumberGenerator.Fill(iv);
        _cipher.Transform(true, plaintext[..encrypted], iv, wire[header..]);
        Span<byte> tag = stackalloc byte[32];
        _hmac.Compute(wire[..(header + encrypted)], tag);
        tag[.._tagSize].CopyTo(wire[(header + encrypted)..]);
        return header + encrypted + _tagSize;
    }

    public int Open(ReadOnlySpan<byte> packet, Span<byte> plaintext)
    {
        int block = _cipher.BlockSize;
        int header = 8 + block;
        int cipherSize = packet.Length - header - _tagSize;
        if (cipherSize < block || cipherSize % block != 0 || cipherSize > plaintext.Length || Wire.U32(packet) != Spi)
            return 0;
        uint seq = Wire.U32(packet, 4);
        if (seq == 0) return 0;
        uint behind = seq <= _highest ? _highest - seq : 0;
        if (seq <= _highest && (behind >= 64 || (_seen & (1UL << (int)behind)) != 0)) return 0;
        Span<byte> tag = stackalloc byte[32];
        _hmac.Compute(packet[..^_tagSize], tag);
        if (!CryptographicOperations.FixedTimeEquals(packet[^_tagSize..], tag[.._tagSize])) return 0;

        _cipher.Transform(false, packet.Slice(header, cipherSize), packet.Slice(8, block), plaintext);
        if (plaintext[cipherSize - 1] != 17) return 0;
        int pad = plaintext[cipherSize - 2];
        int size = cipherSize - 2 - pad;
        if (size < 8) return 0;
        for (int i = 0; i < pad; i++) if (plaintext[size + i] != i + 1) return 0;

        if (seq > _highest)
        {
            uint ahead = seq - _highest;
            _seen = ahead >= 64 ? 1 : (_seen << (int)ahead) | 1;
            _highest = seq;
        }
        else _seen |= 1UL << (int)behind;
        return size;
    }

    public void Dispose() { _hmac.Dispose(); _cipher.Dispose(); }
}
