using System.CommandLine;
using System.Net;
using System.Net.Sockets;
using SentinelWorkbench.Cli.Web;
using SentinelWorkbench.Common;

namespace SentinelWorkbench.Cli.Commands;

internal static class ServeCommand
{
    public static Command Build(CommandContext context)
    {
        var port = new Option<int>("--port", "-p") { Description = "Port on 127.0.0.1.", DefaultValueFactory = _ => 5177 };
        var open = new Option<bool>("--open") { Description = "Open the workbench in your browser." };
        var command = new Command("serve", "Run the web workbench on this machine only.") { port, open };
        context.Handle(command, async (parse, cancellationToken) =>
        {
            var number = parse.GetValue(port);
            if (number is < 0 or > IPEndPoint.MaxPort)
            {
                throw new WorkbenchException($"The port must be between 0 and {IPEndPoint.MaxPort}. With 0, a free one is picked.");
            }

            await using var server = new WebServer(context.Host, context.Open(parse), number);
            try
            {
                await server.StartAsync(cancellationToken);
            }
            catch (Exception ex) when (ex is IOException or SocketException)
            {
                throw ListenFailure(number, ex);
            }

            context.Host.Out.WriteLine($"Sentinel Workbench is running at {server.SignInUrl}");
            context.Host.Out.WriteLine("Only this machine can reach it. The link holds a one-time key for this session, so do not share it. Press Ctrl+C to stop.");
            await context.Host.Out.FlushAsync(cancellationToken);
            if (parse.GetValue(open))
            {
                context.Host.OpenBrowser(server.SignInUrl);
            }

            await server.WaitAsync(cancellationToken);
            return 0;
        });
        return command;
    }

    internal static WorkbenchException ListenFailure(int port, Exception ex) => new(
        $"Could not listen on port {port}: " + (ex is SocketException { SocketErrorCode: SocketError.AccessDenied }
            // Hyper-V, WSL and Docker reserve ranges on Windows that can include any port, even the default one.
            ? "the system does not allow it. Low ports often need administrator rights, and Windows can reserve others for itself."
            : ex.Message),
        ex, "Choose another with --port, or use --port 0 to have a free one picked.");
}
