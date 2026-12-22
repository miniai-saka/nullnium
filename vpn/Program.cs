using System.Text.Json;

namespace Nullnium;

internal static class Program
{
    private static readonly Lock Output = new();
    private static void Publish(Status status)
    {
        lock (Output) Console.WriteLine(JsonSerializer.Serialize(status, ControlJson.Default.Status));
    }
    public static async Task<int> Main(string[] args)
    {
        Console.InputEncoding = new System.Text.UTF8Encoding(false);
        Console.OutputEncoding = new System.Text.UTF8Encoding(false);
        if (args.Contains("--self-test")) return await SelfTest.RunAsync();
        using var lifetime = new CancellationTokenSource();
        await using var server = new SocksServer();
        Task accept = server.RunAsync(lifetime.Token);
        CancellationTokenSource? connection = null;
        Task? worker = null;
        Publish(new("ready", Port: server.Port));
        try
        {
            while (await Console.In.ReadLineAsync(lifetime.Token) is { } line)
            {
                if (line.Length > 65536) throw new InvalidDataException("control message too large");
                var command = JsonSerializer.Deserialize(line, ControlJson.Default.Command)
                    ?? throw new InvalidDataException("invalid command");
                if (command.Action == "status") continue;
                server.SetMode("blocked");
                if (connection != null) await connection.CancelAsync();
                if (worker != null) { try { await worker; } catch (OperationCanceledException) { } }
                connection?.Dispose();
                connection = null;
                worker = null;
                if (command.Action == "shutdown") break;
                if (command.Action == "disconnect")
                {
                    server.SetMode(command.Block ? "blocked" : "direct");
                    Publish(new(command.Block ? "blocked" : "disconnected", Port: server.Port));
                    continue;
                }
                if (command.Action != "connect" || command.Profile == null) throw new InvalidDataException("unknown command");
                try { command.Profile.Validate(); }
                catch (ArgumentException) { Publish(new("error", Error: "invalid_profile", Port: server.Port)); continue; }
                connection = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
                worker = RunTunnelAsync(command.Profile, server, connection.Token);
            }
        }
        catch (Exception error) when (error is IOException or JsonException or OperationCanceledException) { }
        finally
        {
            server.SetMode("blocked");
            await lifetime.CancelAsync();
            if (connection != null) await connection.CancelAsync();
            if (worker != null) { try { await worker; } catch (OperationCanceledException) { } }
            connection?.Dispose();
            await accept;
        }
        return 0;
    }

    private static async Task RunTunnelAsync(ConnectionSettings settings, SocksServer server, CancellationToken cancel)
    {
        int failures = 0;
        while (!cancel.IsCancellationRequested)
        {
            try
            {
                Publish(new("connecting", settings.Id, server.Port));
                using var handshake = CancellationTokenSource.CreateLinkedTokenSource(cancel);
                handshake.CancelAfter(TimeSpan.FromMinutes(3));
                await using var tunnel = await Tunnels.ConnectAsync(settings, handshake.Token);
                await using var bridge = await Bridge.StartAsync(tunnel, settings, handshake.Token);
                using var session = CancellationTokenSource.CreateLinkedTokenSource(cancel);
                var receive = tunnel.ReceiveAsync(bridge, session.Token);
                var maintain = tunnel.MaintainAsync(session.Token);
                var pump = bridge.PumpAsync(tunnel, session.Token);
                server.SetMode("vpn", bridge.Port);
                Publish(new("connected", settings.Id, server.Port));
                failures = 0;
                try { await await Task.WhenAny(receive, maintain, pump); }
                finally
                {
                    server.SetMode("blocked");
                    await session.CancelAsync();
                    try { await Task.WhenAll(receive, maintain, pump); }
                    catch (Exception error) when (error is IOException or OperationCanceledException or System.Net.Sockets.SocketException) { }
                }
                cancel.ThrowIfCancellationRequested();
                throw new IOException("tunnel stopped");
            }
            catch (OperationCanceledException) when (cancel.IsCancellationRequested) { break; }
            catch (Exception error)
            {
                if (Environment.GetEnvironmentVariable("NULLNIUM_LOCAL_DIAGNOSTICS") == "1")
                    Console.Error.WriteLine(error.GetType().Name + ": " + error.Message);
                server.SetMode("blocked");
                Publish(new("error", settings.Id, server.Port, "connection_failed"));
                if (!(settings.AutoReconnect || settings.AlwaysOn)) break;
                int delay = Math.Min(60, 2 << Math.Min(failures++, 5));
                Publish(new("retrying", settings.Id, server.Port));
                await Task.Delay(TimeSpan.FromSeconds(delay), cancel);
            }
        }
    }
}
