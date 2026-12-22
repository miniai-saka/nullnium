namespace Nullnium.IkeV2;

public sealed class VpnLog
{
    private const int Capacity = 3000;
    private readonly Lock _gate = new();
    private readonly Queue<string> _entries = new();
    private long _revision;
    public volatile bool DebugEnabled;

    public void Write(string message)
    {
        lock (_gate)
        {
            if (_entries.Count == Capacity)
                _entries.Dequeue();
            _entries.Enqueue($"{DateTime.Now:yyyy-MM-dd HH:mm:ss}  {message}");
            _revision++;
        }
    }

    public void Debug(string message)
    {
        if (DebugEnabled)
            Write(message);
    }

    public (long Revision, string? Text) Snapshot(long after = -1)
    {
        lock (_gate)
            return (_revision, after == _revision ? null : string.Join(Environment.NewLine, _entries));
    }
}
