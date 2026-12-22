using System.Numerics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Nullnium.L2tp;

internal static unsafe partial class Cng
{
    [LibraryImport("bcrypt.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int BCryptOpenAlgorithmProvider(out nint handle, string algorithm, string? implementation, uint flags);
    [LibraryImport("bcrypt.dll")] private static partial int BCryptCloseAlgorithmProvider(nint handle, uint flags);
    [LibraryImport("bcrypt.dll")] private static partial int BCryptDestroyKey(nint key);
    [LibraryImport("bcrypt.dll")] private static partial int BCryptDestroyHash(nint hash);
    [LibraryImport("bcrypt.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int BCryptSetProperty(nint handle, string name, byte* value, int size, uint flags);
    [LibraryImport("bcrypt.dll")] private static partial int BCryptGenerateSymmetricKey(nint algorithm, out nint key,
        byte* keyObject, int keyObjectSize, byte* secret, int secretSize, uint flags);
    [LibraryImport("bcrypt.dll")] private static partial int BCryptEncrypt(nint key, byte* input, int size,
        nint padding, byte* iv, int ivSize, byte* output, int capacity, out int written, uint flags);
    [LibraryImport("bcrypt.dll")] private static partial int BCryptDecrypt(nint key, byte* input, int size,
        nint padding, byte* iv, int ivSize, byte* output, int capacity, out int written, uint flags);
    [LibraryImport("bcrypt.dll")] private static partial int BCryptCreateHash(nint algorithm, out nint hash,
        byte* hashObject, int hashObjectSize, byte* secret, int secretSize, uint flags);
    [LibraryImport("bcrypt.dll")] private static partial int BCryptHashData(nint hash, byte* input, int size, uint flags);
    [LibraryImport("bcrypt.dll")] private static partial int BCryptFinishHash(nint hash, byte* output, int size, uint flags);
    [LibraryImport("ncrypt.dll")] private static partial int NCryptSignHash(nint key, nint* paddingInfo,
        byte* hash, int size, byte* result, int capacity, out int written, uint flags);

    private static void Check(int status)
    {
        if (status != 0) throw new CryptographicException($"Windows CNG: 0x{status:X8}");
    }

    public sealed class BlockKey : IDisposable
    {
        private nint _provider, _key;
        private SymmetricAlgorithm? _portable;
        private Org.BouncyCastle.Crypto.Engines.DesEngine? _des;
        private byte[]? _desKey;
        private readonly bool _cbc;
        public int BlockSize { get; }

        public BlockKey(string algorithm, ReadOnlySpan<byte> key, bool cbc = true)
        {
            BlockSize = algorithm == "AES" ? 16 : 8;
            _cbc = cbc;
            if (!OperatingSystem.IsWindows())
            {
                if (algorithm == "DES") { _des = new(); _desKey = key.ToArray(); return; }
                _portable = algorithm == "AES" ? Aes.Create() : TripleDES.Create();
                _portable.Key = key.ToArray();
                return;
            }
            Check(BCryptOpenAlgorithmProvider(out _provider, algorithm, null, 0));
            try
            {
                string chaining = cbc ? "ChainingModeCBC" : "ChainingModeECB";
                fixed (char* mode = chaining)
                    Check(BCryptSetProperty(_provider, "ChainingMode", (byte*)mode, (chaining.Length + 1) * 2, 0));
                fixed (byte* secret = key)
                    Check(BCryptGenerateSymmetricKey(_provider, out _key, null, 0, secret, key.Length, 0));
            }
            catch { Dispose(); throw; }
        }

        public void Transform(bool encrypt, ReadOnlySpan<byte> source, ReadOnlySpan<byte> iv, Span<byte> destination)
        {
            if (_des != null)
            {
                _des.Init(encrypt, new Org.BouncyCastle.Crypto.Parameters.KeyParameter(_desKey!));
                for (int i = 0; i < source.Length; i += 8) _des.ProcessBlock(source[i..], destination[i..]);
                return;
            }
            if (_portable != null)
            {
                int written = _cbc
                    ? (encrypt ? _portable.EncryptCbc(source, iv, destination, PaddingMode.None) : _portable.DecryptCbc(source, iv, destination, PaddingMode.None))
                    : (encrypt ? _portable.EncryptEcb(source, destination, PaddingMode.None) : _portable.DecryptEcb(source, destination, PaddingMode.None));
                if (written != source.Length) throw new CryptographicException("Block output length");
                return;
            }
            // BCrypt changes the IV in place. Caller retains its original per-packet IV.
            Span<byte> mutableIv = stackalloc byte[16];
            iv.CopyTo(mutableIv);
            fixed (byte* input = source, output = destination, pIv = mutableIv[..iv.Length])
            {
                int status = encrypt
                    ? BCryptEncrypt(_key, input, source.Length, 0, pIv, iv.Length, output, destination.Length, out int size, 0)
                    : BCryptDecrypt(_key, input, source.Length, 0, pIv, iv.Length, output, destination.Length, out size, 0);
                Check(status);
                if (size != source.Length) throw new CryptographicException("Unexpected CNG output size.");
            }
        }

        public void Dispose()
        {
            _portable?.Dispose();
            if (_desKey != null) CryptographicOperations.ZeroMemory(_desKey);
            if (_key != 0) BCryptDestroyKey(_key);
            if (_provider != 0) BCryptCloseAlgorithmProvider(_provider, 0);
            _key = _provider = 0;
        }
    }

    public sealed class HashKey : IDisposable
    {
        private nint _provider, _hash;
        private readonly int _size;
        private IncrementalHash? _portable;
        private Org.BouncyCastle.Crypto.Digests.MD4Digest? _md4;

        public HashKey(string algorithm, int size, ReadOnlySpan<byte> key)
        {
            _size = size;
            if (!OperatingSystem.IsWindows())
            {
                if (algorithm == "MD4") { _md4 = new(); return; }
                _portable = key.IsEmpty ? IncrementalHash.CreateHash(new HashAlgorithmName(algorithm)) :
                    IncrementalHash.CreateHMAC(new HashAlgorithmName(algorithm), key);
                return;
            }
            Check(BCryptOpenAlgorithmProvider(out _provider, algorithm, null, key.IsEmpty ? 0u : 8u));
            try
            {
                fixed (byte* secret = key)
                    Check(BCryptCreateHash(_provider, out _hash, null, 0, secret, key.Length, 0x20));
            }
            catch { Dispose(); throw; }
        }

        public void Compute(ReadOnlySpan<byte> source, Span<byte> destination)
        {
            if (destination.Length < _size) throw new ArgumentException("Hash output is too small.");
            if (_md4 != null) { _md4.BlockUpdate(source); _md4.DoFinal(destination); return; }
            if (_portable != null) { _portable.AppendData(source); _portable.GetHashAndReset(destination); return; }
            fixed (byte* input = source, output = destination)
            {
                Check(BCryptHashData(_hash, input, source.Length, 0));
                Check(BCryptFinishHash(_hash, output, _size, 0));
            }
        }

        public void Dispose()
        {
            _portable?.Dispose();
            if (_hash != 0) BCryptDestroyHash(_hash);
            if (_provider != 0) BCryptCloseAlgorithmProvider(_provider, 0);
            _hash = _provider = 0;
        }
    }

    public static byte[] SignIkeHash(RSACng rsa, ReadOnlySpan<byte> hash)
    {
        byte[] signature = new byte[(rsa.KeySize + 7) / 8];
        using var handle = rsa.Key.Handle;
        nint noAlgorithmIdentifier = 0;
        fixed (byte* input = hash, output = signature)
        {
            Check(NCryptSignHash(handle.DangerousGetHandle(), &noAlgorithmIdentifier, input, hash.Length,
                output, signature.Length, out int size, 2));
            if (size != signature.Length) throw new CryptographicException("Unexpected RSA signature size.");
        }
        return signature;
    }

    public static bool VerifyIkeHash(RSA rsa, ReadOnlySpan<byte> hash, ReadOnlySpan<byte> signature)
    {
        RSAParameters publicKey = rsa.ExportParameters(false);
        int size = publicKey.Modulus!.Length;
        if (signature.Length != size || size < hash.Length + 11) return false;
        BigInteger s = new(signature, true, true);
        BigInteger n = new(publicKey.Modulus, true, true);
        if (s >= n) return false;
        byte[] decoded = BigInteger.ModPow(s, new BigInteger(publicKey.Exponent!, true, true), n).ToByteArray(true, true);
        byte[] expected = new byte[size - 1];
        expected[0] = 1;
        expected.AsSpan(1, size - hash.Length - 3).Fill(0xff);
        hash.CopyTo(expected.AsSpan(expected.Length - hash.Length));
        return CryptographicOperations.FixedTimeEquals(decoded, expected);
    }
}
