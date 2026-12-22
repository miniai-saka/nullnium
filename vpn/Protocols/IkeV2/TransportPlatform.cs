namespace Nullnium.IkeV2.Protocol;
internal static class TransportPlatform
{
    public static void DisableUdpReset(System.Net.Sockets.Socket socket, int code, byte[] value)
    {
        if (OperatingSystem.IsWindows()) socket.IOControl(code, value, null);
    }
}
