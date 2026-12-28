using System.Net;
using System.Security.Cryptography;
using System.Text;
using SentinelWorkbench.Auth;
using SentinelWorkbench.Http;

namespace SentinelWorkbench.Tests;

public sealed class AuthTests : IDisposable
{
    private const string TokenJson = """{"access_token":"at","expires_in":3600,"refresh_token":"rt-2"}""";
    private readonly string _home = Directory.CreateTempSubdirectory("swb-auth-").FullName;

    public void Dispose() => Directory.Delete(_home, recursive: true);

    private static EntraTokenClient Entra(FakeHttp http) => new(new HttpClient(http), Endpoints.Public, "tenant-1", TimeProvider.System);

    private TokenBroker Broker(FakeHttp http, string mode, Dictionary<string, string> env, IProcessRunner? processes = null) => TokenBroker.Create(
        new AuthSettings(mode, "tenant-1", "client-1"), new HttpClient(http), Endpoints.Public,
        processes ?? new FakeProcesses((_, _) => null), new SessionStore(_home), env.GetValueOrDefault, TimeProvider.System);

    [Fact]
    public async Task Azure_cli_token_is_requested_for_the_right_audience()
    {
        IReadOnlyList<string>? seen = null;
        var source = new AzureCliTokenSource(new FakeProcesses((program, args) =>
        {
            Assert.Equal("az", program);
            seen = args;
            return new ProcessResult(0, Encoding.UTF8.GetBytes("""{"accessToken":"cli-token","expires_on":1900000000}"""), "");
        }), "tenant-1");

        var token = await source.GetTokenAsync(ApiResource.LogAnalytics, default);

        Assert.Equal("cli-token", token.Value);
        Assert.Equal(1900000000, token.ExpiresOn.ToUnixTimeSeconds());
        Assert.Contains("https://api.loganalytics.io", seen!);
        Assert.Equal(["--tenant", "tenant-1"], seen!.TakeLast(2));
    }

    [Theory]
    [InlineData(HttpStatusCode.Forbidden, 0, 1)]
    [InlineData(HttpStatusCode.Forbidden, 2, 2)]
    [InlineData(HttpStatusCode.Unauthorized, 2, 2)]
    [InlineData(HttpStatusCode.NotFound, 2, 1)]
    public async Task Token_that_was_refused_is_replaced_unless_it_is_new(HttpStatusCode status, int minutes, int issued)
    {
        var clock = new Clock();
        var made = 0;
        var broker = new TokenBroker(_ => new Issuer(() => new AccessToken($"token-{++made}", clock.Now.AddHours(1))), clock);
        var http = new FakeHttp(r => r.Url.AbsolutePath == "/bad" ? Make.Error(status) : Make.Json("{}"));
        var api = new ApiClient(new HttpClient(http), broker, Endpoints.Public);

        await api.SendAsync(Operations.ReadIncidents, HttpMethod.Get, "/good", null, default);
        clock.Now += TimeSpan.FromMinutes(minutes);
        await Assert.ThrowsAsync<ApiException>(() => api.SendAsync(Operations.ReadIncidents, HttpMethod.Get, "/bad", null, default));
        await api.SendAsync(Operations.ReadIncidents, HttpMethod.Get, "/good", null, default);

        Assert.Equal($"Bearer token-{issued}", http.Requests[^1].Authorization);
    }

    private sealed class Clock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = new(2026, 12, 29, 0, 0, 0, TimeSpan.Zero);

        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class Issuer(Func<AccessToken> issue) : ITokenSource
    {
        public string Describe(ApiResource resource) => "test";

        public Task<AccessToken> GetTokenAsync(ApiResource resource, CancellationToken cancellationToken) => Task.FromResult(issue());
    }

    [Fact]
    public async Task Missing_or_signed_out_azure_cli_says_how_to_fix_it()
    {
        var missing = await Assert.ThrowsAsync<AuthException>(() => new AzureCliTokenSource(new FakeProcesses((_, _) => null), null).GetTokenAsync(ApiResource.Arm, default));
        Assert.Contains("auth login", missing.Fix);

        var signedOut = new FakeProcesses((_, _) => new ProcessResult(1, [], "ERROR: Please run 'az login' to setup account."));
        var error = await Assert.ThrowsAsync<AuthException>(() => new AzureCliTokenSource(signedOut, "t").GetTokenAsync(ApiResource.Arm, default));
        Assert.Equal("Run 'az login --tenant t' and try again.", error.Fix);
    }

    [Fact]
    public async Task Azure_cli_that_needs_another_step_is_sent_to_the_right_api()
    {
        var refused = new FakeProcesses((_, _) => new ProcessResult(1, [], "ERROR: AADSTS50076: Due to a configuration change made by your administrator, you must use multi-factor authentication to access 'x'."));
        var error = await Assert.ThrowsAsync<AuthException>(() => new AzureCliTokenSource(refused, "t").GetTokenAsync(ApiResource.LogAnalytics, default));
        Assert.Contains("Run 'az login --tenant t --scope https://api.loganalytics.io/.default'", error.Fix);
    }

    [Fact]
    public async Task Azure_cli_crash_shows_the_cause_and_not_the_traceback()
    {
        const string Crash = """
            ERROR: The command failed with an unexpected error. Here is the traceback:
            ERROR: HTTPSConnectionPool(host='login.microsoftonline.com', port=443): Max retries exceeded with url: /t (Caused by ProxyError('http://alex:s3cret@proxy.example'))
            Traceback (most recent call last):
              File "connection.py", line 204, in _new_conn
            """;
        var crashed = new FakeProcesses((_, _) => new ProcessResult(1, [], Crash));
        var error = await Assert.ThrowsAsync<AuthException>(() => new AzureCliTokenSource(crashed, "t").GetTokenAsync(ApiResource.Arm, default));

        Assert.Contains("management.azure.com: HTTPSConnectionPool(host='login.microsoftonline.com'", error.Message);
        Assert.DoesNotContain("raceback", error.Message);
        Assert.DoesNotContain("s3cret", error.Message);
        Assert.Contains("proxy settings", error.Fix);
    }

    [Fact]
    public async Task Client_secret_is_used_when_set()
    {
        var http = new FakeHttp(_ => Make.Json(TokenJson));
        var broker = Broker(http, "auto", new() { ["AZURE_CLIENT_SECRET"] = "s3cret" });

        await broker.GetTokenAsync(ApiResource.Arm, default);

        var request = Assert.Single(http.Requests);
        Assert.Equal("https://login.microsoftonline.com/tenant-1/oauth2/v2.0/token", request.Url.ToString());
        Assert.Equal("s3cret", request.Form["client_secret"]);
        Assert.Equal("https://management.azure.com/.default", request.Form["scope"]);
    }

    [Fact]
    public async Task GitHub_oidc_token_is_exchanged_for_an_entra_token()
    {
        var http = new FakeHttp(r => r.Url.Host == "actions.example" ? Make.Json("""{"value":"github-jwt"}""") : Make.Json(TokenJson));
        var broker = Broker(http, "auto", new() { ["ACTIONS_ID_TOKEN_REQUEST_URL"] = "https://actions.example/token?v=1", ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"] = "runner" });

        await broker.GetTokenAsync(ApiResource.Graph, default);

        Assert.Equal("?v=1&audience=api%3A%2F%2FAzureADTokenExchange", http.Requests[0].Url.Query);
        Assert.Equal("Bearer runner", http.Requests[0].Authorization);
        Assert.Equal("github-jwt", http.Requests[1].Form["client_assertion"]);
        Assert.Equal("https://graph.microsoft.com/.default", http.Requests[1].Form["scope"]);
    }

    private const string BusyJson = """{"error":"temporarily_unavailable","error_description":"AADSTS90033: The service is temporarily unavailable.\r\nTrace ID: 1"}""";

    /// <summary>Signs in the way a GitHub pipeline does. Each service gives the next of its answers, and the last one again and again.</summary>
    private async Task<(AccessToken? Token, AuthException? Error, List<SentRequest> Requests, List<double> Waits)> PipelineAsync(Func<HttpResponseMessage>[] github, Func<HttpResponseMessage>[] entra)
    {
        var (g, e) = (0, 0);
        var http = new FakeHttp(r => r.Url.Host == "actions.example" ? github[Math.Min(g++, github.Length - 1)]() : entra[Math.Min(e++, entra.Length - 1)]());
        var time = new NoWaiting();
        var env = new Dictionary<string, string> { ["ACTIONS_ID_TOKEN_REQUEST_URL"] = "https://actions.example/token?v=1", ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"] = "runner" };
        var broker = TokenBroker.Create(new AuthSettings("oidc", "tenant-1", "client-1"), new HttpClient(http), Endpoints.Public, new FakeProcesses((_, _) => null), new SessionStore(_home), env.GetValueOrDefault, time);
        try
        {
            return (await broker.GetTokenAsync(ApiResource.Graph, default), null, http.Requests, time.Seconds.Where(s => s > 0).ToList());
        }
        catch (AuthException ex)
        {
            return (null, ex, http.Requests, time.Seconds.Where(s => s > 0).ToList());
        }
    }

    private static readonly Func<HttpResponseMessage> GitHubToken = () => Make.Json("""{"value":"github-jwt"}""");
    private static readonly Func<HttpResponseMessage> EntraToken = () => Make.Json(TokenJson);
    private static readonly Func<HttpResponseMessage> Gateway = () => new(HttpStatusCode.ServiceUnavailable) { Content = new StringContent("<html>Service unavailable</html>") };

    [Fact]
    public async Task Pipeline_sign_in_outlasts_a_short_outage()
    {
        var limited = () =>
        {
            var response = Make.Json("{}", HttpStatusCode.TooManyRequests);
            response.Headers.RetryAfter = new(TimeSpan.FromSeconds(7));
            return response;
        };

        var (token, _, requests, waits) = await PipelineAsync([Gateway, () => throw new HttpRequestException(HttpRequestError.ResponseEnded), GitHubToken],
            [() => Make.Json(BusyJson, HttpStatusCode.BadRequest), limited, EntraToken]);

        Assert.Equal("at", token!.Value);
        Assert.Equal(6, requests.Count);
        Assert.Equal([2, 0.5, 2, 7], waits);
    }

    [Fact]
    public async Task Outage_of_a_token_service_is_not_blamed_on_the_settings()
    {
        var github = await PipelineAsync([Gateway], [EntraToken]);
        Assert.Equal("Could not sign in: actions.example is not available at the moment (HTTP 503, 4 attempts).", github.Error!.Message);
        Assert.DoesNotContain("id-token", github.Error.Fix);
        Assert.Equal(4, github.Requests.Count);

        var entra = await PipelineAsync([GitHubToken], [() => Make.Json(BusyJson, HttpStatusCode.BadRequest)]);
        Assert.Equal("Could not sign in: login.microsoftonline.com is not available at the moment (HTTP 400, 4 attempts). AADSTS90033: The service is temporarily unavailable.", entra.Error!.Message);
    }

    [Fact]
    public async Task Refusal_by_a_token_service_is_final()
    {
        var github = await PipelineAsync([() => Make.Json("{}", HttpStatusCode.Forbidden)], [EntraToken]);
        Assert.Contains("id-token: write", github.Error!.Fix);
        Assert.Single(github.Requests);

        var entra = await PipelineAsync([GitHubToken], [() => Make.Json("""{"error":"invalid_client","error_description":"AADSTS700213: No matching federated identity."}""", HttpStatusCode.BadRequest)]);
        Assert.Contains("federated credential", entra.Error!.Fix);
        Assert.Equal(2, entra.Requests.Count);
        Assert.Empty(entra.Waits);
    }

    [Fact]
    public async Task Token_service_that_cannot_be_reached_is_named()
    {
        var unreachable = await PipelineAsync([() => throw new HttpRequestException(HttpRequestError.NameResolutionError)], [EntraToken]);
        Assert.Equal("Could not reach actions.example to sign in: a host name could not be found.", unreachable.Error!.Message);

        var silent = await PipelineAsync([GitHubToken], [() => throw new TaskCanceledException("", new TimeoutException())]);
        Assert.Equal("Could not sign in: login.microsoftonline.com did not answer in time.", silent.Error!.Message);
    }

    [Fact]
    public async Task Sign_in_code_that_may_have_arrived_is_not_sent_again()
    {
        var http = new FakeHttp(_ => throw new HttpRequestException(HttpRequestError.ResponseEnded));
        var entra = new EntraTokenClient(new HttpClient(http), Endpoints.Public, "tenant-1", new NoWaiting());

        await Assert.ThrowsAsync<AuthException>(() => entra.RequestTokenAsync(new() { ["grant_type"] = "authorization_code", ["code"] = "c" }, default));
        Assert.Single(http.Requests);

        await Assert.ThrowsAsync<AuthException>(() => entra.RequestTokenAsync(new() { ["grant_type"] = "refresh_token" }, default));
        Assert.Equal(4, http.Requests.Count);
    }

    [Fact]
    public async Task Federated_token_file_is_read_again_for_each_exchange()
    {
        var file = Path.Combine(_home, "token");
        var http = new FakeHttp(_ => Make.Json(TokenJson));
        var broker = Broker(http, "oidc", new() { ["AZURE_FEDERATED_TOKEN_FILE"] = file });

        await File.WriteAllTextAsync(file, "first\n");
        await broker.GetTokenAsync(ApiResource.Arm, default);
        await File.WriteAllTextAsync(file, "second\n");
        await broker.GetTokenAsync(ApiResource.Graph, default);

        Assert.Equal(["first", "second"], http.Requests.Select(r => r.Form["client_assertion"]));
    }

    [Fact]
    public async Task Tokens_are_cached_per_api()
    {
        var http = new FakeHttp(_ => Make.Json(TokenJson));
        var broker = Broker(http, "client-secret", new() { ["AZURE_CLIENT_SECRET"] = "x" });

        await Task.WhenAll(Enumerable.Range(0, 5).Select(_ => broker.GetTokenAsync(ApiResource.Arm, default)));
        await broker.GetTokenAsync(ApiResource.Graph, default);

        Assert.Equal(2, http.Requests.Count);
    }

    [Fact]
    public async Task Browser_sign_in_uses_pkce_and_saves_the_session()
    {
        var http = new FakeHttp(_ => Make.Json(TokenJson));
        var store = new SessionStore(_home);
        using var browser = new HttpClient();
        Dictionary<string, string> sent = [];
        Task<string>? page = null;

        var token = await new UserSignIn(Entra(http), "client-1", store).SignInWithBrowserAsync(SignInStep.First, url =>
        {
            Assert.StartsWith("https://login.microsoftonline.com/tenant-1/oauth2/v2.0/authorize?", url);
            sent = new Uri(url).Query.TrimStart('?').Split('&').Select(p => p.Split('=')).ToDictionary(p => p[0], p => Uri.UnescapeDataString(p[1]));
            page = Visit();

            async Task<string> Visit()
            {
                // A callback with the wrong state is ignored, so another page cannot inject its own code.
                var forged = await browser.GetAsync($"{sent["redirect_uri"]}/?code=forged&state=wrong");
                Assert.Equal(HttpStatusCode.NotFound, forged.StatusCode);
                return await browser.GetStringAsync($"{sent["redirect_uri"]}/?code=good&state={sent["state"]}");
            }
        }, default);

        Assert.Equal("at", token.Value);
        Assert.Contains("You are signed in", await page!);
        Assert.StartsWith("http://localhost:", sent["redirect_uri"]);
        Assert.Equal("S256", sent["code_challenge_method"]);
        var form = Assert.Single(http.Requests).Form;
        Assert.Equal("good", form["code"]);
        Assert.Equal(sent["redirect_uri"], form["redirect_uri"]);
        Assert.Equal(sent["code_challenge"], System.Buffers.Text.Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(form["code_verifier"]))));
        Assert.Equal("rt-2", store.Read("tenant-1", "client-1"));
    }

    [Fact]
    public async Task Sign_in_goes_back_for_an_api_that_asks_for_more()
    {
        const string Claims = """{"access_token":{"polids":{"essential":true,"Values":["p"]}}}""";
        var http = new FakeHttp(request => request.Form["scope"].Contains("management")
            ? Make.Json(new JsonObject { ["error"] = "interaction_required", ["error_description"] = "AADSTS50076: You must use multi-factor authentication.\r\nTrace ID: 1", ["claims"] = Claims }.ToText(), HttpStatusCode.BadRequest)
            : Make.Json("""{"error":"invalid_client","error_description":"AADSTS650057: Invalid resource."}""", HttpStatusCode.BadRequest));
        var store = new SessionStore(_home);
        store.Write("tenant-1", "client-1", "rt-1");
        var signIn = new UserSignIn(Entra(http), "client-1", store);
        var steps = new List<SignInStep>();

        var problems = await signIn.CoverAsync([ApiResource.Arm, ApiResource.LogAnalytics], new(Make.Token(new { upn = "a@b.c", scp = "x" }), default), step =>
        {
            steps.Add(step);
            return Task.CompletedTask;
        }, default);

        Assert.Equal([new SignInStep(ApiResource.Arm, Claims, "a@b.c")], steps);
        // Signing in again does not help an app that was never set up for the API.
        var (resource, problem) = Assert.Single(problems);
        Assert.Equal(ApiResource.LogAnalytics, resource);
        Assert.Contains("Log Analytics API Data.Read", problem.Fix);
    }

    [Theory]
    [InlineData("interaction_required", "AADSTS50076: Multi-factor authentication.", true, "auth login")]
    [InlineData("invalid_grant", "AADSTS50079: Multi-factor authentication.", true, "auth login")]
    [InlineData("interaction_required", "AADSTS53003: Blocked by Conditional Access.", false, "Conditional Access policy blocked")]
    [InlineData("interaction_required", "AADSTS53000: Device not compliant.", false, "managed device")]
    [InlineData("invalid_grant", "AADSTS50173: Revoked.", false, "auth login")]
    public void Only_what_a_person_can_settle_leads_to_another_sign_in(string error, string description, bool needsPerson, string fix)
    {
        var failure = EntraTokenClient.Failure(new JsonObject { ["error"] = error, ["error_description"] = description });
        Assert.Equal(needsPerson, failure.NeedsPerson);
        Assert.Contains(fix, failure.Fix);
    }

    [Fact]
    public async Task Browser_sign_in_reports_the_entra_error()
    {
        using var browser = new HttpClient();
        var signIn = new UserSignIn(Entra(new FakeHttp(_ => Make.Json(TokenJson))), "client-1", new SessionStore(_home));

        var error = await Assert.ThrowsAsync<AuthException>(() => signIn.SignInWithBrowserAsync(SignInStep.First, url =>
        {
            var query = new Uri(url).Query.TrimStart('?').Split('&').Select(p => p.Split('=')).ToDictionary(p => p[0], p => Uri.UnescapeDataString(p[1]));
            _ = browser.GetAsync($"{query["redirect_uri"]}/?error=access_denied&error_description=AADSTS65004%3A%20User%20declined&state={query["state"]}");
        }, default));

        Assert.Contains("AADSTS65004", error.Message);
        Assert.False(signIn.HasSession);
    }

    [Fact]
    public async Task Device_code_flow_waits_until_the_user_finishes()
    {
        var answers = new Queue<HttpResponseMessage>(
        [
            Make.Json("""{"device_code":"dc","user_code":"ABC-123","verification_uri":"https://microsoft.com/devicelogin","interval":5}"""),
            Make.Json("""{"error":"authorization_pending"}""", HttpStatusCode.BadRequest),
            Make.Json("""{"error":"slow_down"}""", HttpStatusCode.BadRequest),
            Make.Json(TokenJson),
        ]);
        var waits = new List<TimeSpan>();
        DeviceCodePrompt? shown = null;
        var signIn = new UserSignIn(Entra(new FakeHttp(_ => answers.Dequeue())), "client-1", new SessionStore(_home), (wait, _) =>
        {
            waits.Add(wait);
            return Task.CompletedTask;
        });

        var token = await signIn.SignInWithDeviceCodeAsync(SignInStep.First, p => shown = p, default);

        Assert.Equal("at", token.Value);
        Assert.Equal("ABC-123", shown!.UserCode);
        Assert.Equal([5, 5, 10], waits.Select(w => w.TotalSeconds));
        Assert.True(signIn.HasSession);
    }

    [Fact]
    public async Task Auto_mode_uses_the_sign_in_for_graph_and_falls_back_to_it_when_the_cli_is_missing()
    {
        new SessionStore(_home).Write("tenant-1", "client-1", "rt-1");
        var http = new FakeHttp(_ => Make.Json(TokenJson));
        var broker = Broker(http, "auto", []);

        await broker.GetTokenAsync(ApiResource.Graph, default);
        await broker.GetTokenAsync(ApiResource.Arm, default);

        Assert.Equal(["https://graph.microsoft.com/.default offline_access", "https://management.azure.com/.default offline_access"], http.Requests.Select(r => r.Form["scope"]));
        Assert.Equal(["rt-1", "rt-2"], http.Requests.Select(r => r.Form["refresh_token"]));
        Assert.Equal("Entra ID sign-in", broker.Describe(ApiResource.Arm));
    }

    [Fact]
    public async Task Token_is_used_even_when_the_new_session_cannot_be_saved()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows() || Environment.UserName == "root", "Needs a folder that this user cannot write to.");
        var store = new SessionStore(_home);
        store.Write("tenant-1", "client-1", "rt-1");
        var signIn = new UserSignIn(Entra(new FakeHttp(_ => Make.Json(TokenJson))), "client-1", store);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(_home, UnixFileMode.UserRead | UnixFileMode.UserExecute);
            try
            {
                Assert.Equal("at", (await signIn.GetTokenAsync(ApiResource.Graph, default)).Value);
            }
            finally
            {
                File.SetUnixFileMode(_home, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }
        }

        Assert.Equal("rt-1", store.Read("tenant-1", "client-1"));
        Assert.Equal([store.FilePath], Directory.GetFiles(_home));
    }

    [Fact]
    public void Session_that_cannot_be_put_in_place_leaves_no_copy_behind()
    {
        // A folder in its place stops the last step on every system.
        var store = new SessionStore(_home);
        Directory.CreateDirectory(Path.Combine(store.FilePath, "in the way"));
        Assert.ThrowsAny<Exception>(() => store.Write("t", "c", "secret"));
        Assert.Empty(Directory.GetFiles(_home, "*", SearchOption.AllDirectories));
    }

    [Theory]
    [InlineData(false)] // Signed out while the refresh was under way.
    [InlineData(true)] // Signed in as somebody else.
    public async Task Refresh_does_not_undo_a_sign_out_or_another_sign_in(bool another)
    {
        var store = new SessionStore(_home);
        store.Write("tenant-1", "client-1", "rt-1");
        var http = new FakeHttp(_ =>
        {
            store.Delete();
            if (another)
            {
                store.Write("tenant-1", "client-1", "somebody else");
            }

            return Make.Json(TokenJson);
        });

        Assert.Equal("at", (await new UserSignIn(Entra(http), "client-1", store).GetTokenAsync(ApiResource.Graph, default)).Value);
        Assert.Equal(another ? "somebody else" : null, store.Read("tenant-1", "client-1"));
    }

    [Fact]
    public async Task Many_requests_can_refresh_at_the_same_time()
    {
        var store = new SessionStore(_home);
        store.Write("tenant-1", "client-1", "rt-0");
        var count = 0;
        var http = new FakeHttp(_ => Make.Json($$"""{"access_token":"at","expires_in":3600,"refresh_token":"rt-{{Interlocked.Increment(ref count)}}"}"""));
        await Task.WhenAll(Enumerable.Range(0, 200).Select(_ => Task.Run(() => new UserSignIn(Entra(http), "client-1", store).GetTokenAsync(ApiResource.Graph, default))));

        Assert.StartsWith("rt-", store.Read("tenant-1", "client-1"));
        Assert.Equal([store.FilePath], Directory.GetFiles(_home));
    }

    [Fact]
    public void Session_file_is_private_and_tied_to_one_tenant_and_app()
    {
        var store = new SessionStore(Path.Combine(_home, "nested"));
        store.Write("t", "c", "secret");

        Assert.Equal("secret", store.Read("t", "c"));
        Assert.Null(store.Read("other", "c"));
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(store.FilePath));
        }

        Assert.True(store.Delete());
        Assert.False(store.Delete());
    }

    [Fact]
    public async Task Unreachable_entra_is_a_clear_error_not_a_crash()
    {
        using var directory = new TempRepo();
        var http = new FakeHttp(_ => throw new HttpRequestException("no route to host"));

        var result = await Cli.RunAsync(directory.Root, http, new() { ["AZURE_CLIENT_ID"] = "c", ["AZURE_CLIENT_SECRET"] = "s" }, "detections", "list");

        Assert.Equal(1, result.ExitCode);
        Assert.StartsWith("error: Could not reach login.microsoftonline.com", result.Error);
        Assert.DoesNotContain("   at ", result.Error);
    }

    [Theory]
    [InlineData("https://evil.example")]
    [InlineData("http://10.0.0.5:80")]
    [InlineData("not a url")]
    public void Test_endpoint_must_be_loopback(string url) =>
        Assert.Throws<WorkbenchException>(() => Endpoints.FromEnvironment(_ => url));

    [Fact]
    public void Claims_tell_users_and_apps_apart()
    {
        var user = TokenClaims.TryParse(Make.Token(new { appid = TokenClaims.AzureCliAppId, upn = "a@b.c", scp = "User.Read Group.Read.All" }))!;
        var app = TokenClaims.TryParse(Make.Token(new { appid = "x", roles = new[] { "CustomDetection.Read.All" } }))!;

        Assert.True(user.IsAzureCli);
        Assert.False(user.IsAppOnly);
        Assert.True(app.IsAppOnly);
        Assert.True(app.HasAny(["CustomDetection.Read.All"]));
        Assert.Null(TokenClaims.TryParse("opaque"));
        Assert.Null(TokenClaims.TryParse("a.!!!.c"));
    }
}
