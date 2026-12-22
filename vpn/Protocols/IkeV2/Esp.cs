using System.Security.Cryptography;

namespace Nullnium.IkeV2.Protocol;

internal struct ReplayWindow
{
    private uint _high;
    private UInt128 _seen;

    public readonly bool Allows(uint sequence)
    {
        if (sequence == 0)
            return false;
        if (sequence > _high)
            return true;
        uint behind = _high - sequence;
        return behind < 128 && (_seen & ((UInt128)1 << (int)behind)) == 0;
    }

    public void Mark(uint sequence)
    {
        if (sequence > _high)
        {
            uint shift = sequence - _high;
            _seen = shift >= 128 ? 1 : (_seen << (int)shift) | 1;
            _high = sequence;
        }
        else
        {
            _seen |= (UInt128)1 << (int)(_high - sequence);
        }
    }
}

internal sealed class ChildSa : IDisposable
{
    private readonly PacketCipher _outbound;
    private readonly PacketCipher _inbound;
    private readonly uint _localAddress;
    private readonly ushort _mtu;
    private ReplayWindow _replay;
    private uint _sequence;

    public ChildSa(Suite suite, IkeKeys ike, uint inbound, uint outbound, IPAddressAndMtu link,
        Selector[] local, Selector[] remote, bool initiator, byte[] ni, byte[] nr, byte[] shared)
    {
        Suite = suite;
        Inbound = inbound;
        Outbound = outbound;
        Local = local;
        Remote = remote;
        _localAddress = link.Address;
        _mtu = link.Mtu;
        int e = suite.EncryptionKeySize;
        int a = suite.IntegrityKeySize;
        byte[] seed = Wire.Join(shared, ni, nr);
        byte[] bytes;
        try { bytes = IkeCrypto.Expand(ike.Suite.Prf, ike.SkD, seed, 2 * (e + a)); }
        finally { CryptographicOperations.ZeroMemory(seed); }
        try
        {
            var first = bytes.AsSpan(0, e + a);
            var second = bytes.AsSpan(e + a);
            var tx = initiator ? first : second;
            var rx = initiator ? second : first;
            _outbound = new(suite, tx[..e], tx[e..]);
            try { _inbound = new(suite, rx[..e], rx[e..]); }
            catch { _outbound.Dispose(); throw; }
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    internal readonly record struct IPAddressAndMtu(uint Address, ushort Mtu);
    public uint Inbound { get; }
    public uint Outbound { get; }
    public Suite Suite { get; }
    public Selector[] Local { get; }
    public Selector[] Remote { get; }
    public bool SequenceNearLimit => Volatile.Read(ref _sequence) >= 0xfff00000;

    public int Encode(ReadOnlySpan<byte> packet, Span<byte> workspace, Span<byte> destination)
    {
        if (_sequence == uint.MaxValue || packet.Length > _mtu ||
            !InnerPacket.TryRead(packet, out var ip) || ip.Source != _localAddress ||
            !ip.AllowedThroughSa(packet, Local, Remote))
            return 0;

        int alignment = Suite.Aead ? 4 : 16;
        int pad = (alignment - ((packet.Length + 2) % alignment)) % alignment;
        var raw = workspace[..(packet.Length + pad + 2)];
        packet.CopyTo(raw);
        for (int i = 1; i <= pad; i++)
            raw[packet.Length + i - 1] = (byte)i;
        raw[^2] = (byte)pad;
        raw[^1] = 4; // IP-in-IP, RFC 4303
        int count = 8 + Suite.IvSize + raw.Length + Suite.TagSize;
        var esp = destination[..count];
        Wire.Put(esp, Outbound);
        uint sequence = ++_sequence;
        Wire.Put(esp[4..], sequence);
        _outbound.Seal(raw, esp, 8, sequence);
        return count;
    }

    public int Decode(ReadOnlySpan<byte> esp, Span<byte> plaintext)
    {
        int length = esp.Length - 8 - Suite.IvSize - Suite.TagSize;
        if (length < 22 || length > plaintext.Length || Wire.U32(esp) != Inbound)
            return 0;
        uint sequence = Wire.U32(esp[4..]);
        if (!_replay.Allows(sequence))
            return 0;

        var raw = plaintext[..length];
        if (!_inbound.Open(esp, 8, raw))
            return 0;
        _replay.Mark(sequence);
        int pad = raw[^2];
        int size = length - pad - 2;
        if (raw[^1] != 4 || size < 20)
            return 0;
        for (int i = 1; i <= pad; i++)
            if (raw[size + i - 1] != (byte)i)
                return 0;
        var inner = raw[..size];
        return InnerPacket.TryRead(inner, out var ip) && ip.Destination == _localAddress &&
            ip.AllowedThroughSa(inner, Remote, Local) ? size : 0;
    }

    public void Dispose()
    {
        _outbound.Dispose();
        _inbound.Dispose();
    }
}

internal sealed class EspState : IDisposable
{
    private readonly Lock _send = new();
    private readonly Lock _receive = new();
    private readonly List<(ChildSa Sa, long Expires)> _old = [];
    private ChildSa _active;
    private ChildSa? _pendingSend;
    private ChildSa _sendUsing;

    public EspState(ChildSa initial) => _active = _sendUsing = initial;

    // The control plane is the sole writer and owns the lifetime of this reference.
    public ChildSa Active => _active;

    public void Install(ChildSa next, bool waitForPeer)
    {
        lock (_send)
        lock (_receive)
        {
            if (_pendingSend != null)
                _sendUsing = _active;
            _old.Add((_active, Environment.TickCount64 + 45000));
            _active = next;
            _pendingSend = waitForPeer ? next : null;
            if (!waitForPeer)
                _sendUsing = next;
        }
    }

    public uint DeletePeerSpi(uint outbound)
    {
        lock (_send)
        lock (_receive)
        {
            for (int i = 0; i < _old.Count; i++)
            {
                var child = _old[i].Sa;
                if (child.Outbound != outbound)
                    continue;
                if (child == _sendUsing)
                {
                    _sendUsing = _active;
                    _pendingSend = null;
                }
                _old.RemoveAt(i);
                child.Dispose();
                return child.Inbound;
            }
        }
        return 0;
    }

    public void Prune()
    {
        lock (_send)
        lock (_receive)
        {
            long now = Environment.TickCount64;
            for (int i = _old.Count - 1; i >= 0; i--)
            {
                var row = _old[i];
                if (row.Expires > now)
                    continue;
                if (_sendUsing == row.Sa)
                {
                    _sendUsing = _active;
                    _pendingSend = null;
                }
                _old.RemoveAt(i);
                row.Sa.Dispose();
            }
        }
    }

    public int Encode(ReadOnlySpan<byte> packet, Span<byte> workspace, Span<byte> output)
    {
        lock (_send)
            return _sendUsing.Encode(packet, workspace, output);
    }

    public int Decode(ReadOnlySpan<byte> packet, Span<byte> output)
    {
        if (packet.Length < 8)
            return 0;
        uint spi = Wire.U32(packet);
        int length;
        ChildSa? pending = null;
        lock (_receive)
        {
            if (_active.Inbound == spi)
            {
                length = _active.Decode(packet, output);
                if (length != 0)
                    pending = _pendingSend;
            }
            else
            {
                foreach (var child in _old)
                    if (child.Sa.Inbound == spi)
                        return child.Sa.Decode(packet, output);
                return 0;
            }
        }
        if (pending != null)
        {
            lock (_send)
            {
                if (_pendingSend == pending)
                {
                    _sendUsing = pending;
                    _pendingSend = null;
                }
            }
        }
        return length;
    }

    public void Dispose()
    {
        lock (_send)
        lock (_receive)
        {
            _active.Dispose();
            foreach (var child in _old)
                child.Sa.Dispose();
            _old.Clear();
        }
    }
}
