using System.CommandLine;
using System.Text.Json.Nodes;
using SentinelWorkbench.Auth;
using SentinelWorkbench.Common;
using SentinelWorkbench.Config;
using SentinelWorkbench.Diagnostics;

namespace SentinelWorkbench.Cli.Commands;

internal static class AuthCommands
{
    public static Command Build(CommandContext context) => new("auth", "Sign in and find out why access is failing.")
    {
        Doctor(context),
        Setup(context),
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

    private static Command Setup(CommandContext context)
    {
        var name = new Option<string?>("--name") { Description = "Name of the app registration. An app that already has this name is reused." };
        var tenant = new Option<string?>("--tenant") { Description = "Entra tenant ID or domain. Defaults to tenantId, then to the Azure CLI's current tenant." };
        var readOnly = new Option<bool>("--read-only") { Description = "Ask for read permissions only." };
        var dryRun = new Option<bool>("--dry-run") { Description = "Show what would be created without changing anything." };
        var yes = CommandContext.Yes();
        var command = new Command("setup", "Create the app registration that desktop sign-in needs, using your Azure CLI session.") { name, tenant, readOnly, dryRun, yes };
        context.Handle(command, async (parse, cancellationToken) =>
        {
            var host = context.Host;
            var workbench = context.Open(parse);
            var configured = workbench.Config.TenantId == Guid.Empty.ToString() ? null : workbench.Config.TenantId;
            var graph = workbench.AzureCliApi(parse.GetValue(tenant) ?? configured);
            var claims = TokenClaims.TryParse((await graph.Tokens.GetTokenAsync(ApiResource.Graph, cancellationToken)).Value);
            var tenantId = claims?.TenantId ?? parse.GetValue(tenant) ?? configured ?? throw new AuthException("The Azure CLI token does not name a tenant.", "Pass --tenant.");

            var registration = new AppRegistration(graph);
            var appName = parse.GetValue(name) ?? (parse.GetValue(readOnly) ? "Sentinel Workbench (read-only)" : "Sentinel Workbench");
            var plan = await registration.PlanAsync(appName, AppRegistration.Permissions(parse.GetValue(readOnly)), cancellationToken);
            // Read without environment variables, because only the value in the file can be replaced.
            var oldClient = workbench.Config.FilePath is { } file ? WorkbenchConfig.Load(file, host.WorkingDirectory, _ => null).ClientId : null;

            host.Out.WriteLine($"Tenant:       {tenantId}");
            host.Out.WriteLine($"Signed in as: {Output.Text.Printable(claims?.User ?? "unknown user")} (Azure CLI)");
            host.Out.WriteLine($"App:          {Output.Text.Printable(appName)} ({(plan.IsNew ? "new, single tenant, no secret" : $"exists, {plan.AppId}")})");
            host.Out.WriteLine($"Permissions:  {string.Join(", ", plan.Permissions)}");
            host.Out.WriteLine("              Delegated: the app can only do what the person signed in can do.");
            if (!plan.IsNew)
            {
                host.Out.WriteLine($"Changes:      {(plan.IsComplete ? "none" : string.Join(", ", Changes(plan)))}");
            }

            if (workbench.Config.FilePath is { } path)
            {
                host.Out.WriteLine($"Config:       {path}{(oldClient is not null && oldClient != plan.AppId ? $" (replaces auth.clientId {Output.Text.Printable(oldClient)})" : "")}");
            }

            if (parse.GetValue(dryRun))
            {
                host.Out.WriteLine("\nDry run: nothing was changed.");
                return 0;
            }

            if (!plan.IsComplete && !host.Confirm(plan.IsNew ? "\nCreate this app registration?" : "\nUpdate this app registration?", parse.GetValue(yes)))
            {
                host.Error.WriteLine("Nothing was changed.");
                return 1;
            }

            var (appId, warning) = await registration.ApplyAsync(plan, cancellationToken);
            host.Out.WriteLine($"\n{(plan.IsNew ? "Created" : plan.IsComplete ? "Using" : "Updated")} app registration {appId}.");
            if (warning is not null)
            {
                host.Error.WriteLine($"warning: {Output.Text.Printable(warning)}");
            }

            SaveClientId(host, workbench.Config, tenantId, appId);
            host.Out.WriteLine("\nNext: run 'sentinel-workbench auth login'. An administrator has to approve the permissions once, on the first sign-in or at this address:");
            host.Out.WriteLine(AppRegistration.ConsentUrl(tenantId, appId));
            host.Out.WriteLine("After approving there, the browser may show an error page for localhost. That is expected.");
            return 0;
        });
        return command;

        static IEnumerable<string> Changes(AppPlan plan)
        {
            if (plan.PermissionsToAdd.Count > 0)
            {
                yield return $"add {string.Join(", ", plan.PermissionsToAdd)}";
            }

            if (plan.AddRedirect)
            {
                yield return $"add redirect URI {AppRegistration.RedirectUri}";
            }

            if (plan.AddServicePrincipal)
            {
                yield return "add the enterprise app entry";
            }
        }
    }

    private static void SaveClientId(CliHost host, WorkbenchConfig config, string tenantId, string appId)
    {
        if (config.FilePath is not { } path)
        {
            host.Out.WriteLine($"There is no {WorkbenchConfig.FileName} here yet. Create one with:\n  sentinel-workbench gitops init --tenant-id {tenantId} --client-id {appId}");
            return;
        }

        var before = File.ReadAllText(path);
        var after = ConfigEditor.Set(before, "auth", "clientId", appId);
        if (after is not null && (config.TenantId is null || config.TenantId == Guid.Empty.ToString()))
        {
            after = ConfigEditor.Set(after, null, "tenantId", tenantId);
        }

        if (after is null)
        {
            host.Out.WriteLine($"Set tenantId: {tenantId} and auth.clientId: {appId} in {path}. It was not edited, because its layout is not one this command can change safely.");
        }
        else if (after != before)
        {
            File.WriteAllText(path, after);
            host.Out.WriteLine($"Saved auth.clientId in {path}.");
        }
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
            var useCode = parse.GetValue(deviceCode) || workbench.Config.AuthMode == "device-code";
            var (token, problems) = await workbench.SignInAsync(tenantId, client, (user, step) =>
            {
                if (step != SignInStep.First)
                {
                    host.Out.WriteLine($"{Name(step.Resource)} needs another step, such as multi-factor authentication.");
                }

                return useCode
                    ? user.SignInWithDeviceCodeAsync(step, prompt => host.Out.WriteLine($"Open {prompt.VerificationUri} and enter the code {prompt.UserCode}"), cancellationToken)
                    : user.SignInWithBrowserAsync(step, url => host.Out.WriteLine(host.OpenBrowser(url)
                        ? $"Finish signing in in your browser. If it did not open, go to:\n{url}"
                        : $"No browser could be opened. Go to this address on this machine, or use --device-code:\n{url}"), cancellationToken);
            }, cancellationToken);
            var claims = TokenClaims.TryParse(token.Value);
            host.Out.WriteLine($"Signed in as {claims?.User ?? "unknown user"}.");
            host.Out.WriteLine($"Graph permissions: {(claims is null || claims.Scopes.Count == 0 ? "none reported" : string.Join(", ", claims.Scopes))}");
            foreach (var (resource, problem) in problems)
            {
                host.Error.WriteLine($"warning: This sign-in does not cover {Name(resource)}. {Output.Text.Printable(problem.Message)}{(problem.Fix is null ? "" : $"\nfix:   {problem.Fix}")}");
            }

            if (workbench.Config.ClientId != client || workbench.Config.TenantId != tenantId)
            {
                host.Out.WriteLine($"To use this sign-in, set tenantId: {tenantId} and auth.clientId: {client} in sentinel-workbench.yaml.");
            }

            return 0;
        });
        return command;

        static string Name(ApiResource resource) => resource == ApiResource.Arm ? "Azure" : "Log Analytics";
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
