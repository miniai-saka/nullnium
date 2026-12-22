using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Nullnium.IkeV2.Protocol;

internal sealed unsafe partial class SodiumAead : IDisposable
{
    private const DllImportSearchPath Search =
        DllImportSearchPath.AssemblyDirectory | DllImportSearchPath.UseDllDirectoryForDependencies | DllImportSearchPath.System32;
    private static readonly Lazy<bool> Available = new(Initialize);
    private readonly byte[] _key;

    public static bool IsSupported => Available.Value;

    public SodiumAead(ReadOnlySpan<byte> key)
    {
        if (!IsSupported || key.Length != 32)
            throw new CryptographicException("libsodium ChaCha20-Poly1305 is unavailable.");
        _key = key.ToArray();
    }

    private static bool Initialize()
    {
        if (!File.Exists(Path.Combine(AppContext.BaseDirectory, "libsodium.dll")))
            return false;
        try { return SodiumInit() >= 0; }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        {
            return false;
        }
    }

    public void Seal(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, Span<byte> ciphertext,
        Span<byte> tag, ReadOnlySpan<byte> aad)
    {
        CheckBuffers(nonce.Length, plaintext.Length, ciphertext.Length, tag.Length);
        fixed (byte* n = nonce, p = plaintext, c = ciphertext, t = tag, a = aad, k = _key)
        {
            if (Encrypt(c, t, null, p, (ulong)plaintext.Length, a, (ulong)aad.Length, null, n, k) != 0)
                throw new CryptographicException("ChaCha20-Poly1305 encryption failed.");
        }
    }

    public bool Open(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> tag,
        Span<byte> plaintext, ReadOnlySpan<byte> aad)
    {
        CheckBuffers(nonce.Length, plaintext.Length, ciphertext.Length, tag.Length);
        fixed (byte* n = nonce, p = plaintext, c = ciphertext, t = tag, a = aad, k = _key)
            return Decrypt(p, null, c, (ulong)ciphertext.Length, t, a, (ulong)aad.Length, n, k) == 0;
    }

    private static void CheckBuffers(int nonce, int plaintext, int ciphertext, int tag)
    {
        if (nonce != 12 || plaintext != ciphertext || tag != 16)
            throw new ArgumentException("Invalid ChaCha20-Poly1305 buffer size.");
    }

    public void Dispose() => CryptographicOperations.ZeroMemory(_key);

    [DefaultDllImportSearchPaths(Search)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    [LibraryImport("libsodium.dll", EntryPoint = "sodium_init")]
    private static partial int SodiumInit();

    [DefaultDllImportSearchPaths(Search)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    [LibraryImport("libsodium.dll", EntryPoint = "crypto_aead_chacha20poly1305_ietf_encrypt_detached")]
    private static partial int Encrypt(byte* cipher, byte* tag, ulong* tagLength, byte* message, ulong messageLength,
        byte* aad, ulong aadLength, byte* secretNonce, byte* nonce, byte* key);

    [DefaultDllImportSearchPaths(Search)]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    [LibraryImport("libsodium.dll", EntryPoint = "crypto_aead_chacha20poly1305_ietf_decrypt_detached")]
    private static partial int Decrypt(byte* message, byte* secretNonce, byte* cipher, ulong cipherLength, byte* tag,
        byte* aad, ulong aadLength, byte* nonce, byte* key);
}
