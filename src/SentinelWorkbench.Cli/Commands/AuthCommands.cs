using System.CommandLine;
using System.Text.Json.Nodes;
using SentinelWorkbench.Auth;
using SentinelWorkbench.Common;
using SentinelWorkbench.Diagnostics;

namespace SentinelWorkbench.Cli.Commands;

internal static class AuthCommands
{
    public static Command Build(CommandContext context) => new("auth", "Sign in and find out why access is failing.")
    {
        Doctor(context),
        Login(context),
        Logout(context),
    };

    private static Command Doctor(CommandContext context)
    {
        var format = CommandContext.Format("table", "json");
        var command = new Command("doctor", "Test ARM, Log Analytics and Microsoft Graph, and name any missing role or permission.") { format };
        context.Handle(command, async (parse, cancellationToken) =>
        {
            var report = await context.Open(parse).Doctor.RunAsync(cancellationToken);
            if (parse.GetValue(format) == "json")
            {
                context.WriteJson(ToJson(report));
            }
            else
            {
                var output = context.Host.Out;
                foreach (var area in report.Checks.GroupBy(c => c.Area))
                {
                    output.WriteLine(area.Key);
                    foreach (var check in area)
                    {
                        output.WriteLine($"  {check.Status.ToString().ToUpperInvariant(),-5} {check.Name}: {Output.Text.Printable(check.Detail)}");
                        if (check.Fix is not null)
                        {
                            output.WriteLine($"        Fix: {check.Fix}");
                        }
                    }

                    output.WriteLine();
                }

                output.WriteLine(report.Healthy ? "No access failures found." : "Some access checks failed. Apply the fixes above and run this again.");
            }

            return report.Healthy ? 0 : 1;
        });
        return command;
    }

    public static JsonObject ToJson(DoctorReport report)
    {
        var checks = new JsonArray();
        foreach (var check in report.Checks)
        {
            checks.Add((JsonNode)new JsonObject
            {
                ["area"] = check.Area,
                ["name"] = check.Name,
                ["status"] = check.Status.ToString().ToLowerInvariant(),
                ["detail"] = check.Detail,
                ["fix"] = check.Fix,
            });
        }

        return new JsonObject { ["healthy"] = report.Healthy, ["checks"] = checks };
    }

    private static Command Login(CommandContext context)
    {
        var clientId = new Option<string?>("--client-id") { Description = "App registration to sign in to. Defaults to auth.clientId." };
        var tenant = new Option<string?>("--tenant") { Description = "Entra tenant ID or domain. Defaults to tenantId." };
        var deviceCode = new Option<bool>("--device-code") { Description = "Show a code to enter on another device. Use this over SSH or without a browser." };
        var command = new Command("login", "Sign in to Entra ID. Opens your browser and uses single sign-on if you already have a session.") { clientId, tenant, deviceCode };
        context.Handle(command, async (parse, cancellationToken) =>
        {
            var host = context.Host;
            var workbench = context.Open(parse);
            var client = parse.GetValue(clientId) ?? workbench.Config.ClientId;
            var tenantId = parse.GetValue(tenant) ?? workbench.Config.TenantId;
            var token = parse.GetValue(deviceCode) || workbench.Config.AuthMode == "device-code"
                ? await workbench.UserSignIn(tenantId, client).SignInWithDeviceCodeAsync(
                    prompt => host.Out.WriteLine($"Open {prompt.VerificationUri} and enter the code {prompt.UserCode}"), cancellationToken)
                : await workbench.SignInAsync(tenantId, client, url =>
                    host.Out.WriteLine(host.OpenBrowser(url)
                        ? $"Finish signing in in your browser. If it did not open, go to:\n{url}"
                        : $"No browser could be opened. Go to this address on this machine, or use --device-code:\n{url}"), cancellationToken);
            var claims = TokenClaims.TryParse(token.Value);
            host.Out.WriteLine($"Signed in as {claims?.User ?? "unknown user"}.");
            host.Out.WriteLine($"Graph permissions: {(claims is null || claims.Scopes.Count == 0 ? "none reported" : string.Join(", ", claims.Scopes))}");
            if (workbench.Config.ClientId != client || workbench.Config.TenantId != tenantId)
            {
                host.Out.WriteLine($"To use this sign-in, set tenantId: {tenantId} and auth.clientId: {client} in sentinel-workbench.yaml.");
            }

            return 0;
        });
        return command;
    }

    private static Command Logout(CommandContext context)
    {
        var command = new Command("logout", "Delete the saved sign-in. The Azure CLI and browser sessions are not touched.");
        context.Handle(command, (parse, _) =>
        {
            context.Host.Out.WriteLine(SessionStore.Default(context.Host.Env).Delete() ? "Signed out." : "There was no saved sign-in.");
            return Task.FromResult(0);
        });
        return command;
    }
}
