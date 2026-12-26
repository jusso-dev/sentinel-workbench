using System.CommandLine;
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
            await using var server = new WebServer(context.Host, context.Open(parse), parse.GetValue(port));
            try
            {
                await server.StartAsync(cancellationToken);
            }
            catch (IOException ex)
            {
                throw new WorkbenchException($"Could not listen on port {parse.GetValue(port)}: {ex.Message} Try another with --port.", ex);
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
}
