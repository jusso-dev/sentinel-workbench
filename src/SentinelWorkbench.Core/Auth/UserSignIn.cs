using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using SentinelWorkbench.Common;

namespace SentinelWorkbench.Auth;

public sealed record DeviceCodePrompt(string VerificationUri, string UserCode);

/// <summary>One interactive sign-in. The first is for Graph, and another follows for an API that asks for more.</summary>
/// <param name="Claims">What Entra ID asked for when it refused a token for this API.</param>
/// <param name="User">Who signed in first, so that the same account is used again.</param>
public sealed record SignInStep(ApiResource Resource, string? Claims = null, string? User = null)
{
    public static readonly SignInStep First = new(ApiResource.Graph);
}

/// <summary>
/// Signs a person in and keeps the refresh token. The browser flow gives desktop single sign-on: it runs in the
/// system browser, so an existing Entra session or device sign-in (Windows, or macOS Platform SSO) is reused.
/// One sign-in covers ARM, Graph and Log Analytics, because Entra refresh tokens are not tied to one API.
/// </summary>
public sealed class UserSignIn(EntraTokenClient entra, string clientId, SessionStore store, Func<TimeSpan, CancellationToken, Task>? delay = null) : ITokenSource
{
    private static readonly TimeSpan BrowserTimeout = TimeSpan.FromMinutes(5);
    private readonly Func<TimeSpan, CancellationToken, Task> _delay = delay ?? Task.Delay;

    public string Describe(ApiResource resource) => "Entra ID sign-in";

    public bool HasSession => store.Read(entra.TenantId, clientId) is not null;

    /// <summary>Authorisation code flow with PKCE, answered on a temporary loopback port.</summary>
    public async Task<AccessToken> SignInWithBrowserAsync(SignInStep step, Action<string> openBrowser, CancellationToken cancellationToken)
    {
        using var listener = StartListener(out var redirectUri);
        var verifier = RandomText();
        var state = RandomText();
        var request = new Dictionary<string, string>
        {
            ["client_id"] = clientId,
            ["response_type"] = "code",
            ["redirect_uri"] = redirectUri,
            ["response_mode"] = "query",
            ["scope"] = EntraTokenClient.Scope(step.Resource) + " offline_access",
            ["state"] = state,
            ["code_challenge"] = Encode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier))),
            ["code_challenge_method"] = "S256",
        };
        if (step.Claims is { } claims)
        {
            request["claims"] = claims;
        }

        if (step.User is { } user)
        {
            request["login_hint"] = user;
        }

        openBrowser(entra.AuthorizeUrl(request));

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(BrowserTimeout);
        string code;
        try
        {
            code = await WaitForCodeAsync(listener, state, deadline.Token);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new AuthException("The browser sign-in was not finished within 5 minutes.", "Run 'sentinel-workbench auth login' again, or add --device-code if this machine has no browser.");
        }

        return Save(await entra.RequestTokenAsync(new()
        {
            ["grant_type"] = "authorization_code",
            ["client_id"] = clientId,
            ["code"] = code,
            ["redirect_uri"] = redirectUri,
            ["code_verifier"] = verifier,
        }, cancellationToken));
    }

    /// <summary>Device code flow, for SSH sessions and machines without a browser.</summary>
    public async Task<AccessToken> SignInWithDeviceCodeAsync(SignInStep step, Action<DeviceCodePrompt> prompt, CancellationToken cancellationToken)
    {
        var (start, started) = await entra.PostAsync("devicecode", new()
        {
            ["client_id"] = clientId,
            ["scope"] = EntraTokenClient.Scope(step.Resource) + " offline_access",
        }, cancellationToken);
        if (!started)
        {
            throw EntraTokenClient.Failure(start);
        }

        var deviceCode = start.Str("device_code") ?? throw new AuthException("Entra ID did not return a device code.");
        prompt(new DeviceCodePrompt(start.Str("verification_uri") ?? "https://microsoft.com/devicelogin", start.Str("user_code") ?? ""));

        var interval = TimeSpan.FromSeconds(Math.Max(1, start.Int("interval") ?? 5));
        while (true)
        {
            await _delay(interval, cancellationToken);
            var (body, success) = await entra.PostAsync("token", new()
            {
                ["grant_type"] = "urn:ietf:params:oauth:grant-type:device_code",
                ["client_id"] = clientId,
                ["device_code"] = deviceCode,
            }, cancellationToken);
            if (success)
            {
                return Save(body);
            }

            switch (body.Str("error"))
            {
                case "authorization_pending":
                    break;
                case "slow_down":
                    interval += TimeSpan.FromSeconds(5);
                    break;
                case "expired_token":
                    throw new AuthException("The device code expired before the sign-in finished.", "Run 'sentinel-workbench auth login --device-code' again.");
                case "authorization_declined":
                    throw new AuthException("The sign-in was declined.");
                default:
                    throw EntraTokenClient.Failure(body);
            }
        }
    }

    /// <summary>
    /// Makes the saved sign-in cover more APIs. Entra ID checks Conditional Access when a token is requested, for that API alone,
    /// so a sign-in that was enough for Graph can still need multi-factor authentication for Azure. Only a sign-in for the API
    /// itself settles that: https://learn.microsoft.com/entra/identity-platform/v2-conditional-access-dev-guide.
    /// </summary>
    /// <returns>Why an API is still not covered, for each one that is not.</returns>
    public async Task<IReadOnlyList<(ApiResource Resource, AuthException Problem)>> CoverAsync(
        IEnumerable<ApiResource> resources, AccessToken first, Func<SignInStep, Task> signIn, CancellationToken cancellationToken)
    {
        var problems = new List<(ApiResource, AuthException)>();
        foreach (var resource in resources)
        {
            try
            {
                try
                {
                    await GetTokenAsync(resource, cancellationToken);
                }
                catch (AuthException ex) when (ex.NeedsPerson)
                {
                    await signIn(new(resource, ex.Claims, TokenClaims.TryParse(first.Value)?.User));
                }
            }
            catch (AuthException ex)
            {
                problems.Add((resource, ex));
            }
        }

        return problems;
    }

    public async Task<AccessToken> GetTokenAsync(ApiResource resource, CancellationToken cancellationToken)
    {
        var refreshToken = store.Read(entra.TenantId, clientId)
            ?? throw new AuthException("You are not signed in.", "Run 'sentinel-workbench auth login'.");
        var body = await entra.RequestTokenAsync(new()
        {
            ["grant_type"] = "refresh_token",
            ["client_id"] = clientId,
            ["refresh_token"] = refreshToken,
            ["scope"] = EntraTokenClient.Scope(resource) + " offline_access",
        }, cancellationToken);
        try
        {
            // Someone may have signed out in the meantime, or signed in as somebody else. That must not be undone.
            if (store.Read(entra.TenantId, clientId) == refreshToken)
            {
                Save(body);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // The disk may be full or the folder read-only, and on Windows another request can have the file open. Entra ID does
            // not revoke a refresh token that was used, so the saved one still works:
            // https://learn.microsoft.com/entra/identity-platform/refresh-tokens.
        }

        return entra.ReadToken(body);
    }

    private AccessToken Save(JsonObject body)
    {
        if (body.Str("refresh_token") is { } refreshToken)
        {
            store.Write(entra.TenantId, clientId, refreshToken);
        }

        return entra.ReadToken(body);
    }

    /// <summary>Entra accepts any port on http://localhost for a public client, so a free one is picked each time.</summary>
    private static HttpListener StartListener(out string redirectUri)
    {
        for (var attempt = 0; ; attempt++)
        {
            var port = RandomNumberGenerator.GetInt32(49152, 65536);
            var listener = new HttpListener();
            listener.Prefixes.Add($"http://localhost:{port}/");
            if (!OperatingSystem.IsWindows())
            {
                // Browsers may resolve localhost to either loopback address. On Windows the first prefix covers both,
                // and this one would need administrator rights.
                listener.Prefixes.Add($"http://127.0.0.1:{port}/");
            }

            try
            {
                listener.Start();
                redirectUri = $"http://localhost:{port}";
                return listener;
            }
            catch (HttpListenerException) when (attempt < 20)
            {
                ((IDisposable)listener).Dispose();
            }
        }
    }

    private static async Task<string> WaitForCodeAsync(HttpListener listener, string state, CancellationToken cancellationToken)
    {
        while (true)
        {
            var context = await listener.GetContextAsync().WaitAsync(cancellationToken);
            var query = context.Request.QueryString;

            // Ignore anything that does not carry our state value, such as favicon requests or a forged callback.
            if (query["state"] is not { } received
                || !CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(received), Encoding.UTF8.GetBytes(state)))
            {
                context.Response.StatusCode = 404;
                context.Response.Close();
                continue;
            }

            var code = query["code"];
            await RespondAsync(context.Response, code is { Length: > 0 }
                ? "You are signed in to Sentinel Workbench. You can close this tab."
                : "The sign-in did not finish. Go back to Sentinel Workbench for details.", cancellationToken);
            return code is { Length: > 0 }
                ? code
                : throw EntraTokenClient.Failure(new JsonObject { ["error"] = query["error"], ["error_description"] = query["error_description"] });
        }
    }

    private static async Task RespondAsync(HttpListenerResponse response, string message, CancellationToken cancellationToken)
    {
        var page = Encoding.UTF8.GetBytes($"<!doctype html><html lang=\"en-AU\"><meta charset=\"utf-8\"><title>Sentinel Workbench</title><p>{message}</p></html>");
        response.ContentType = "text/html; charset=utf-8";
        response.Headers["Content-Security-Policy"] = "default-src 'none'";
        response.Headers["Referrer-Policy"] = "no-referrer";
        response.ContentLength64 = page.Length;
        await response.OutputStream.WriteAsync(page, cancellationToken);
        response.Close();
    }

    private static string RandomText() => Encode(RandomNumberGenerator.GetBytes(32));

    private static string Encode(byte[] bytes) => System.Buffers.Text.Base64Url.EncodeToString(bytes);
}

/// <summary>Uses the Azure CLI, and the saved Entra sign-in when the CLI is missing or signed out.</summary>
public sealed class FallbackTokenSource(ITokenSource first, ITokenSource second) : ITokenSource
{
    private bool _useSecond;

    public string Describe(ApiResource resource) => (_useSecond ? second : first).Describe(resource);

    public async Task<AccessToken> GetTokenAsync(ApiResource resource, CancellationToken cancellationToken)
    {
        try
        {
            return await first.GetTokenAsync(resource, cancellationToken);
        }
        catch (AuthException)
        {
            _useSecond = true;
            return await second.GetTokenAsync(resource, cancellationToken);
        }
    }
}
