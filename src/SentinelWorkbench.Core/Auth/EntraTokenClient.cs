using System.Text.Json.Nodes;
using SentinelWorkbench.Common;
using SentinelWorkbench.Http;

namespace SentinelWorkbench.Auth;

/// <summary>Calls the Entra ID v2.0 token endpoints directly.</summary>
public sealed class EntraTokenClient(HttpClient http, Endpoints endpoints, string tenantId, TimeProvider time)
{
    public string TenantId => tenantId;

    public static string Scope(ApiResource resource) => Endpoints.Audience(resource) + "/.default";

    public string AuthorizeUrl(Dictionary<string, string> parameters) =>
        $"{Url("authorize")}?{string.Join('&', parameters.Select(p => $"{p.Key}={Uri.EscapeDataString(p.Value)}"))}";

    private Uri Url(string path) => new(endpoints.Login, $"/{Uri.EscapeDataString(tenantId)}/oauth2/v2.0/{path}");

    public async Task<(JsonObject Body, bool Success)> PostAsync(string path, Dictionary<string, string> form, CancellationToken cancellationToken)
    {
        try
        {
            // A sign-in code works once, so a request that may have arrived is not sent again.
            using var response = await ConnectionRetry.SendAsync(() => http.PostAsync(Url(path), new FormUrlEncodedContent(form), cancellationToken), onlyReads: false,
                (wait, token) => Task.Delay(wait, time, token), cancellationToken);
            var body = JsonNodes.ParseObject(await response.Content.ReadAsStringAsync(cancellationToken), "The Entra ID response");
            return (body, response.IsSuccessStatusCode);
        }
        catch (HttpRequestException ex)
        {
            var (reason, fix) = ConnectionFailure.Explain(ex);
            throw new AuthException($"Could not reach {endpoints.Login.Host} to sign in: {reason}.", fix, ex);
        }
    }

    public async Task<JsonObject> RequestTokenAsync(Dictionary<string, string> form, CancellationToken cancellationToken)
    {
        var (body, success) = await PostAsync("token", form, cancellationToken);
        return success ? body : throw Failure(body);
    }

    public AccessToken ReadToken(JsonObject body) => new(
        body.Str("access_token") ?? throw new AuthException("Entra ID did not return an access token."),
        time.GetUtcNow().AddSeconds(body.Int("expires_in") ?? 300));

    /// <summary>
    /// Answers that a person can settle by signing in again for the same API: multi-factor authentication that is missing, expired
    /// or not set up, and other checks such as terms of use. Codes that start with 53 are policies that block the sign-in or the
    /// device, so trying again changes nothing. From https://learn.microsoft.com/entra/identity-platform/reference-error-codes.
    /// </summary>
    public static bool NeedsPerson(string error) =>
        !error.Contains("AADSTS53", StringComparison.Ordinal)
        && new[] { "interaction_required", "AADSTS50072", "AADSTS50074", "AADSTS50076", "AADSTS50078", "AADSTS50079", "AADSTS50158" }.Any(c => error.Contains(c, StringComparison.Ordinal));

    public static AuthException Failure(JsonObject body)
    {
        // The first line carries the AADSTS code. The rest is trace IDs and timestamps.
        var description = (body.Str("error_description") ?? body.Str("error") ?? "unknown error").Split('\n', 2)[0].Trim();
        var needsPerson = NeedsPerson($"{body.Str("error")} {description}");
        string? fix = description switch
        {
            _ when description.Contains("AADSTS700016") => "Check auth.clientId and tenantId: the app registration does not exist in this tenant.",
            _ when description.Contains("AADSTS50011") =>
                "Add the redirect URI http://localhost to the app registration, under Authentication > Mobile and desktop applications.",
            _ when description.Contains("AADSTS65004") || description.Contains("access_denied") => "The sign-in or consent was cancelled.",
            _ when description.Contains("AADSTS700082") || description.Contains("AADSTS50173") || description.Contains("AADSTS70043")
                || description.Contains("AADSTS50132") || description.Contains("AADSTS50133") =>
                "The saved sign-in has expired. Run 'sentinel-workbench auth login' again.",
            _ when description.Contains("AADSTS70021") || description.Contains("AADSTS700213") =>
                "The federated credential subject, issuer or audience on the app registration does not match this pipeline.",
            _ when description.Contains("AADSTS7000215") => "The client secret is wrong or has been replaced.",
            _ when description.Contains("AADSTS7000222") => "The client secret has expired. Create a new one or move to OIDC.",
            _ when description.Contains("AADSTS7000218") => "Turn on 'Allow public client flows' for the app registration.",
            _ when description.Contains("AADSTS65001") => "An administrator has not consented to the app's API permissions.",
            _ when description.Contains("AADSTS650057") =>
                "The app registration does not have this API. Sign in to the Azure CLI, which covers it, or add the delegated permissions Azure Service Management user_impersonation and Log Analytics API Data.Read to the app.",
            _ when description.Contains("AADSTS53000") || description.Contains("AADSTS53001") =>
                "A Conditional Access policy only allows a managed device. Sign in on one, in a browser that can prove it, such as Microsoft Edge.",
            _ when description.Contains("AADSTS53003") || description.Contains("AADSTS50199") || description.Contains("AADSTS530036") =>
                "A Conditional Access policy blocked this sign-in. Many tenants block the device code flow on purpose, so use the browser sign-in ('auth login' without --device-code).",
            _ when needsPerson => "Entra ID wants another step, such as multi-factor authentication. Run 'sentinel-workbench auth login' and finish it in your browser.",
            _ => null,
        };
        return new AuthException($"Entra ID refused the sign-in: {description}", fix) { NeedsPerson = needsPerson, Claims = body.Str("claims") };
    }
}
