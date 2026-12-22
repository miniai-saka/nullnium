using System.Buffers;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Nullnium.IkeV2.Protocol;

internal static class IkeCrypto
{
    public static int PrfSize(Prf prf) => prf switch
    {
        Prf.Sha1 => 20, Prf.Sha256 => 32, Prf.Sha384 => 48, Prf.Sha512 => 64,
        _ => throw new CryptographicException("PRF transform")
    };

    public static byte[] Mac(Prf prf, ReadOnlySpan<byte> key, ReadOnlySpan<byte> data) => prf switch
    {
        Prf.Sha1 => HMACSHA1.HashData(key, data),
        Prf.Sha256 => HMACSHA256.HashData(key, data),
        Prf.Sha384 => HMACSHA384.HashData(key, data),
        Prf.Sha512 => HMACSHA512.HashData(key, data),
        _ => throw new CryptographicException("PRF transform")
    };

    public static byte[] Expand(Prf prf, ReadOnlySpan<byte> key, ReadOnlySpan<byte> seed, int length)
    {
        int blockSize = PrfSize(prf);
        if (length > 255 * blockSize)
            throw new ArgumentOutOfRangeException(nameof(length));
        var output = new byte[length];
        var scratch = new byte[blockSize + seed.Length + 1];
        seed.CopyTo(scratch.AsSpan(blockSize));
        try
        {
            for (int i = 0; i < length; i += blockSize)
            {
                scratch[^1]++;
                byte[] block = Mac(prf, key, i == 0 ? scratch.AsSpan(blockSize) : scratch);
                block.CopyTo(scratch, 0);
                block.AsSpan(0, Math.Min(blockSize, length - i)).CopyTo(output.AsSpan(i));
                CryptographicOperations.ZeroMemory(block);
            }
            return output;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(scratch);
        }
    }

    public static byte[] PskAuth(Prf prf, ReadOnlySpan<byte> secret, ReadOnlySpan<byte> signed)
    {
        byte[] intermediate = Mac(prf, secret, "Key Pad for IKEv2"u8);
        try { return Mac(prf, intermediate, signed); }
        finally { CryptographicOperations.ZeroMemory(intermediate); }
    }
}

internal sealed class PacketCipher : IDisposable
{
    private readonly AesGcm? _gcm;
    private readonly ChaCha20Poly1305? _chacha;
    private readonly SodiumAead? _chachaFallback;
    private readonly CngCbc? _cbc;
    private readonly IncrementalHash? _hmac;
    private readonly int _tagSize;
    private readonly uint _salt;

    public PacketCipher(Suite suite, ReadOnlySpan<byte> encryptionKey, ReadOnlySpan<byte> authKey)
    {
        _tagSize = suite.TagSize;
        if (suite.Aead)
        {
            _salt = Wire.U32(encryptionKey[^4..]);
            var key = encryptionKey[..^4];
            if (suite.Encryption == Encryption.AesGcm)
                _gcm = new AesGcm(key, _tagSize);
            else if (ChaCha20Poly1305.IsSupported)
                _chacha = new ChaCha20Poly1305(key);
            else
                _chachaFallback = new SodiumAead(key);
        }
        else
        {
            var algorithm = suite.Integrity switch
            {
                Integrity.Sha1 => HashAlgorithmName.SHA1, Integrity.Sha256 => HashAlgorithmName.SHA256,
                Integrity.Sha384 => HashAlgorithmName.SHA384, Integrity.Sha512 => HashAlgorithmName.SHA512,
                _ => throw new CryptographicException("Integrity transform")
            };
            _cbc = new CngCbc(encryptionKey);
            try { _hmac = IncrementalHash.CreateHMAC(algorithm, authKey); }
            catch { _cbc.Dispose(); throw; }
        }
    }

    public void Seal(ReadOnlySpan<byte> plaintext, Span<byte> packet, int headerLength, ulong explicitIv)
    {
        int ivSize = _cbc == null ? 8 : 16;
        var iv = packet.Slice(headerLength, ivSize);
        var body = packet.Slice(headerLength + ivSize, plaintext.Length);
        var tag = packet[^_tagSize..];
        if (_cbc != null)
        {
            RandomNumberGenerator.Fill(iv);
            _cbc.Transform(plaintext, body, iv, encrypt: true);
            Mac(packet[..^_tagSize], tag);
            return;
        }

        Wire.Put(iv, explicitIv);
        Span<byte> nonce = stackalloc byte[12];
        Wire.Put(nonce, _salt);
        iv.CopyTo(nonce[4..]);
        if (_gcm != null)
            _gcm.Encrypt(nonce, plaintext, body, tag, packet[..headerLength]);
        else if (_chacha != null)
            _chacha.Encrypt(nonce, plaintext, body, tag, packet[..headerLength]);
        else
            _chachaFallback!.Seal(nonce, plaintext, body, tag, packet[..headerLength]);
    }

    public bool Open(ReadOnlySpan<byte> packet, int headerLength, Span<byte> output)
    {
        int ivSize = _cbc == null ? 8 : 16;
        if (packet.Length != headerLength + ivSize + output.Length + _tagSize)
            return false;
        var iv = packet.Slice(headerLength, ivSize);
        var body = packet.Slice(headerLength + ivSize, output.Length);
        var tag = packet[^_tagSize..];
        if (_cbc != null)
        {
            if (body.Length == 0 || (body.Length & 15) != 0)
                return false;
            Span<byte> expected = stackalloc byte[64];
            Mac(packet[..^_tagSize], expected[.._tagSize]);
            if (!CryptographicOperations.FixedTimeEquals(tag, expected[.._tagSize]))
                return false;
            _cbc.Transform(body, output, iv, encrypt: false);
            return true;
        }

        Span<byte> nonce = stackalloc byte[12];
        Wire.Put(nonce, _salt);
        iv.CopyTo(nonce[4..]);
        try
        {
            if (_gcm != null)
                _gcm.Decrypt(nonce, body, tag, output, packet[..headerLength]);
            else if (_chacha != null)
                _chacha.Decrypt(nonce, body, tag, output, packet[..headerLength]);
            else
                return _chachaFallback!.Open(nonce, body, tag, output, packet[..headerLength]);
            return true;
        }
        catch (AuthenticationTagMismatchException)
        {
            return false;
        }
    }

    private void Mac(ReadOnlySpan<byte> message, Span<byte> truncated)
    {
        Span<byte> buffer = stackalloc byte[64];
        _hmac!.AppendData(message);
        if (!_hmac.TryGetHashAndReset(buffer, out _))
            throw new CryptographicException("HMAC buffer");
        buffer[.._tagSize].CopyTo(truncated);
        CryptographicOperations.ZeroMemory(buffer);
    }

    public void Dispose()
    {
        _gcm?.Dispose();
        _chacha?.Dispose();
        _chachaFallback?.Dispose();
        _cbc?.Dispose();
        _hmac?.Dispose();
    }
}

internal sealed class CngCbc : IDisposable
{
    private readonly Nullnium.L2tp.Cng.BlockKey _key;
    public CngCbc(ReadOnlySpan<byte> secret) => _key = new("AES", secret);
    public void Transform(ReadOnlySpan<byte> input, Span<byte> output, ReadOnlySpan<byte> iv, bool encrypt) => _key.Transform(encrypt, input, iv, output);
    public void Dispose() => _key.Dispose();
}

internal abstract class KeyAgreement : IDisposable
{
    public abstract byte[] Public { get; }
    public abstract byte[] Calculate(ReadOnlySpan<byte> peer);
    public abstract void Dispose();

    public static KeyAgreement Create(ushort group) => group switch
    {
        14 => new Modp2048(), 19 => new Ecp(ECCurve.NamedCurves.nistP256, 32),
        20 => new Ecp(ECCurve.NamedCurves.nistP384, 48),
        _ => throw new CryptographicException("DH group")
    };

    private sealed class Ecp : KeyAgreement
    {
        private readonly ECDiffieHellman _local;
        private readonly ECCurve _curve;
        private readonly int _size;

        public Ecp(ECCurve curve, int size)
        {
            _size = size;
            _curve = curve;
            _local = ECDiffieHellman.Create(curve);
            var key = _local.ExportParameters(false);
            Public = Wire.Join(key.Q.X!, key.Q.Y!);
        }

        public override byte[] Public { get; }

        public override byte[] Calculate(ReadOnlySpan<byte> peer)
        {
            Wire.Require(peer.Length == 2 * _size, "ECDH 公開鍵サイズが無効です。");
            using var other = ECDiffieHellman.Create(new ECParameters
            {
                Curve = _curve, Q = new ECPoint { X = peer[.._size].ToArray(), Y = peer[_size..].ToArray() }
            });
            using var publicKey = other.PublicKey;
            byte[] raw = _local.DeriveRawSecretAgreement(publicKey);
            if (raw.Length != _size)
                throw new CryptographicException("ECDH secret length");
            return raw;
        }

        public override void Dispose() => _local.Dispose();
    }

    private sealed unsafe class Modp2048 : KeyAgreement
    {
        private static readonly byte[] Modulus = Convert.FromHexString(
            "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74" +
            "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437" +
            "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
            "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05" +
            "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB" +
            "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
            "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718" +
            "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF");
        private const int Size = 256;
        private readonly byte[] _publicBlob = new byte[8 + 3 * Size];
        private Org.BouncyCastle.Crypto.Parameters.DHPrivateKeyParameters? _portable;
        private Org.BouncyCastle.Crypto.Parameters.DHParameters? _parameters;
        private nint _algorithm;
        private nint _key;

        public Modp2048()
        {
            if (!OperatingSystem.IsWindows())
            {
                var prime = new Org.BouncyCastle.Math.BigInteger(1, Modulus);
                _parameters = new(prime, Org.BouncyCastle.Math.BigInteger.Two, prime.Subtract(Org.BouncyCastle.Math.BigInteger.One).ShiftRight(1));
                var generator = new Org.BouncyCastle.Crypto.Generators.DHKeyPairGenerator();
                generator.Init(new Org.BouncyCastle.Crypto.Parameters.DHKeyGenerationParameters(new Org.BouncyCastle.Security.SecureRandom(), _parameters));
                var pair = generator.GenerateKeyPair();
                _portable = (Org.BouncyCastle.Crypto.Parameters.DHPrivateKeyParameters)pair.Private;
                Public = Org.BouncyCastle.Utilities.BigIntegers.AsUnsignedByteArray(Size, ((Org.BouncyCastle.Crypto.Parameters.DHPublicKeyParameters)pair.Public).Y);
                return;
            }
            Cng.Check(Cng.Open(out _algorithm, "DH", null, 0));
            try
            {
                Cng.Check(Cng.GenerateKeyPair(_algorithm, out _key, Size * 8, 0));
                var parameters = new byte[12 + 2 * Size];
                System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(parameters, parameters.Length);
                "DHPM"u8.CopyTo(parameters.AsSpan(4));
                System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(parameters.AsSpan(8), Size);
                Modulus.CopyTo(parameters.AsSpan(12));
                parameters[^1] = 2;
                fixed (byte* ptr = parameters)
                    Cng.Check(Cng.SetProperty(_key, "DHParameters", ptr, parameters.Length, 0));
                Cng.Check(Cng.FinalizeKeyPair(_key, 0));
                fixed (byte* ptr = _publicBlob)
                    Cng.Check(Cng.ExportKey(_key, 0, "DHPUBLICBLOB", ptr, _publicBlob.Length, out _, 0));
                Public = _publicBlob[^Size..];
            }
            catch { Dispose(); throw; }
        }

        public override byte[] Public { get; }

        public override byte[] Calculate(ReadOnlySpan<byte> peer)
        {
            Wire.Require(peer.Length == Size, "DH 公開鍵サイズが無効です。");
            var y = new System.Numerics.BigInteger(peer, isUnsigned: true, isBigEndian: true);
            var p = new System.Numerics.BigInteger(Modulus, isUnsigned: true, isBigEndian: true);
            Wire.Require(y > 1 && y < p - 1, "DH 公開鍵が範囲外です。");

            if (_portable != null)
            {
                var agreement = new Org.BouncyCastle.Crypto.Agreement.DHBasicAgreement();
                agreement.Init(_portable);
                var remoteKey = new Org.BouncyCastle.Crypto.Parameters.DHPublicKeyParameters(new Org.BouncyCastle.Math.BigInteger(1, peer.ToArray()), _parameters!);
                return Org.BouncyCastle.Utilities.BigIntegers.AsUnsignedByteArray(Size, agreement.CalculateAgreement(remoteKey));
            }
            byte[] blob = (byte[])_publicBlob.Clone();
            peer.CopyTo(blob.AsSpan(blob.Length - Size));
            nint remote;
            fixed (byte* ptr = blob)
                Cng.Check(Cng.ImportKeyPair(_algorithm, 0, "DHPUBLICBLOB", out remote, ptr, blob.Length, 0));
            try
            {
                Cng.Check(Cng.SecretAgreement(_key, remote, out nint shared, 0));
                try
                {
                    byte[] result = new byte[Size];
                    int size;
                    fixed (byte* ptr = result)
                        Cng.Check(Cng.DeriveKey(shared, "TRUNCATE", 0, ptr, result.Length, out size, 0));
                    if (size is <= 0 or > Size)
                        throw new CryptographicException("DH secret length");
                    result.AsSpan().Reverse();
                    return result;
                }
                finally { _ = Cng.DestroySecret(shared); }
            }
            finally { _ = Cng.DestroyKey(remote); }
        }

        public override void Dispose()
        {
            if (_key != 0)
                _ = Cng.DestroyKey(_key);
            if (_algorithm != 0)
                _ = Cng.Close(_algorithm, 0);
            _key = _algorithm = 0;
        }
    }
}

internal static unsafe partial class Cng
{
    public static void Check(int status)
    {
        if (status < 0)
            throw new CryptographicException($"CNG: 0x{status:X8}");
    }

    public static void SetString(nint handle, string property, string value)
    {
        fixed (char* ptr = value)
            Check(SetProperty(handle, property, (byte*)ptr, (value.Length + 1) * 2, 0));
    }

    [LibraryImport("bcrypt.dll", EntryPoint = "BCryptOpenAlgorithmProvider", StringMarshalling = StringMarshalling.Utf16)]
    internal static partial int Open(out nint algorithm, string id, string? implementation, int flags);
    [LibraryImport("bcrypt.dll", EntryPoint = "BCryptCloseAlgorithmProvider")]
    internal static partial int Close(nint algorithm, int flags);
    [LibraryImport("bcrypt.dll", EntryPoint = "BCryptSetProperty", StringMarshalling = StringMarshalling.Utf16)]
    internal static partial int SetProperty(nint handle, string property, byte* bytes, int size, int flags);
    [LibraryImport("bcrypt.dll", EntryPoint = "BCryptGenerateSymmetricKey")]
    internal static partial int GenerateSymmetricKey(nint algorithm, out nint key, byte* keyObject,
        int objectSize, byte* secret, int secretSize, int flags);
    [LibraryImport("bcrypt.dll", EntryPoint = "BCryptDestroyKey")]
    internal static partial int DestroyKey(nint key);
    [LibraryImport("bcrypt.dll", EntryPoint = "BCryptHash")]
    internal static partial int Hash(nint algorithm, byte* secret, int secretLength, byte* input,
        int len, byte* output, int hashLen);
    [LibraryImport("bcrypt.dll", EntryPoint = "BCryptEncrypt")]
    internal static partial int Encrypt(nint key, byte* input, int length, nint padding, byte* iv, int ivLength,
        byte* output, int outputLength, out int written, int flags);
    [LibraryImport("bcrypt.dll", EntryPoint = "BCryptDecrypt")]
    internal static partial int Decrypt(nint key, byte* input, int length, nint padding, byte* iv, int ivLength,
        byte* output, int outputLength, out int written, int flags);
    [LibraryImport("bcrypt.dll", EntryPoint = "BCryptGenerateKeyPair")]
    internal static partial int GenerateKeyPair(nint algorithm, out nint key, int bits, int flags);
    [LibraryImport("bcrypt.dll", EntryPoint = "BCryptFinalizeKeyPair")]
    internal static partial int FinalizeKeyPair(nint key, int flags);
    [LibraryImport("bcrypt.dll", EntryPoint = "BCryptExportKey", StringMarshalling = StringMarshalling.Utf16)]
    internal static partial int ExportKey(nint key, nint wrappingKey, string blobType, byte* output,
        int length, out int written, int flags);
    [LibraryImport("bcrypt.dll", EntryPoint = "BCryptImportKeyPair", StringMarshalling = StringMarshalling.Utf16)]
    internal static partial int ImportKeyPair(nint algorithm, nint importKey, string blobType,
        out nint key, byte* input, int length, int flags);
    [LibraryImport("bcrypt.dll", EntryPoint = "BCryptSecretAgreement")]
    internal static partial int SecretAgreement(nint local, nint peer, out nint secret, int flags);
    [LibraryImport("bcrypt.dll", EntryPoint = "BCryptDestroySecret")]
    internal static partial int DestroySecret(nint secret);
    [LibraryImport("bcrypt.dll", EntryPoint = "BCryptDeriveKey", StringMarshalling = StringMarshalling.Utf16)]
    internal static partial int DeriveKey(nint secret, string algorithm, nint parameters, byte* output,
        int length, out int written, int flags);
}
