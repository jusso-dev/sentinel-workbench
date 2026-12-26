using System.Net;
using SentinelWorkbench.Auth;
using SentinelWorkbench.Config;
using SentinelWorkbench.Diagnostics;
using SentinelWorkbench.Http;

namespace SentinelWorkbench.Tests;

public sealed class ApiTests
{
    private static WorkbenchConfig Config => WorkbenchConfig.Parse("", "/tmp", null, _ => null) with { Workspace = Make.Workspace };

    private static async Task<ApiException> Fail(ApiOperation operation, HttpStatusCode status, object claims)
    {
        var api = Make.Api(new FakeHttp(_ => Make.Error(status)), Make.Token(claims));
        return await Assert.ThrowsAsync<ApiException>(() => api.SendAsync(operation, HttpMethod.Get, "/x", null, default));
    }

    [Fact]
    public async Task Throttled_calls_wait_for_retry_after()
    {
        var calls = 0;
        var waits = new List<TimeSpan>();
        var http = new FakeHttp(_ =>
        {
            if (++calls > 2)
            {
                return Make.Json("{}");
            }

            var response = Make.Error(HttpStatusCode.TooManyRequests);
            response.Headers.RetryAfter = new(TimeSpan.FromSeconds(calls == 1 ? 7 : 9999));
            return response;
        });
        var api = new ApiClient(new HttpClient(http), new FakeTokens(), Endpoints.Public, (wait, _) =>
        {
            waits.Add(wait);
            return Task.CompletedTask;
        });

        await api.SendAsync(Operations.WriteDetections, HttpMethod.Post, "/x", new JsonObject(), default);

        Assert.Equal([7, 60], waits.Select(w => w.TotalSeconds));
    }

    [Fact]
    public async Task Gateway_errors_are_retried_only_when_repeating_is_safe()
    {
        var http = new FakeHttp(_ => Make.Error(HttpStatusCode.ServiceUnavailable));
        await Assert.ThrowsAsync<ApiException>(() => Make.Api(http).SendAsync(Operations.WriteDetections, HttpMethod.Post, "/x", new JsonObject(), default));
        Assert.Single(http.Requests);

        http.Requests.Clear();
        await Assert.ThrowsAsync<ApiException>(() => Make.Api(http).SendAsync(Operations.ReadDetections, HttpMethod.Get, "/x", null, default));
        Assert.Equal(4, http.Requests.Count);
    }

    [Fact]
    public async Task Paging_never_sends_the_token_to_another_host()
    {
        var http = new FakeHttp(_ => Make.Json("""{"value":[{}],"@odata.nextLink":"https://evil.example/next"}"""));

        await Assert.ThrowsAsync<WorkbenchException>(async () =>
        {
            await foreach (var _ in Make.Api(http).ListAsync(Operations.ReadDetections, "/v1.0/x", default))
            {
            }
        });

        Assert.Equal("graph.microsoft.com", Assert.Single(http.Requests).Url.Host);
    }

    [Fact]
    public async Task Azure_403_names_the_action_and_role()
    {
        var diagnosis = AccessDiagnosis.For(await Fail(Operations.WriteAlertRules, HttpStatusCode.Forbidden, new { upn = "a@b.c" }))!;

        Assert.Equal(AccessProblem.AzureRbac, diagnosis.Problem);
        Assert.Contains("Microsoft.SecurityInsights/alertRules/write", diagnosis.Summary);
        Assert.Contains("Microsoft Sentinel Contributor", diagnosis.Fix);
    }

    [Fact]
    public async Task Azure_401_is_a_sign_in_problem_not_a_role_problem() =>
        Assert.Equal(AccessProblem.TokenRejected, AccessDiagnosis.For(await Fail(Operations.ReadAlertRules, HttpStatusCode.Unauthorized, new { }))!.Problem);

    [Fact]
    public async Task Graph_403_with_an_azure_cli_token_explains_the_app_registration()
    {
        var diagnosis = AccessDiagnosis.For(await Fail(Operations.ReadDetections, HttpStatusCode.Forbidden, new { appid = TokenClaims.AzureCliAppId, upn = "a@b.c", scp = "User.Read" }))!;

        Assert.Equal(AccessProblem.MissingGraphPermission, diagnosis.Problem);
        Assert.Contains("CustomDetection.Read.All", diagnosis.Summary);
        Assert.Contains("auth login --client-id", diagnosis.Fix);
    }

    [Fact]
    public async Task Graph_403_with_the_right_permission_is_a_defender_role_problem()
    {
        var diagnosis = AccessDiagnosis.For(await Fail(Operations.WriteDetections, HttpStatusCode.Forbidden, new { appid = "app", upn = "a@b.c", scp = "CustomDetection.ReadWrite.All" }))!;

        Assert.Equal(AccessProblem.DefenderRbac, diagnosis.Problem);
        Assert.Contains("Detection tuning (Manage)", diagnosis.Fix);
        Assert.Contains("do not grant this", diagnosis.Fix);
    }

    [Fact]
    public async Task Graph_403_for_an_app_with_the_permission_points_at_the_tenant() =>
        Assert.Equal(AccessProblem.TenantOrLicence, AccessDiagnosis.For(await Fail(Operations.ReadIncidents, HttpStatusCode.Forbidden, new { appid = "app", roles = new[] { "SecurityIncident.Read.All" } }))!.Problem);

    [Fact]
    public async Task Doctor_spots_azure_working_while_defender_fails()
    {
        var http = new FakeHttp(r => r.Url.Host switch
        {
            "graph.microsoft.com" => Make.Error(HttpStatusCode.Forbidden),
            _ when r.Url.AbsolutePath.EndsWith("/permissions", StringComparison.Ordinal) => Make.Json("""{"value":[{"actions":["*/read"],"notActions":[]}]}"""),
            _ => Make.Json("""{"value":[]}"""),
        });

        var report = await new Doctor(Make.Api(http, Make.Token(new { appid = "app", upn = "a@b.c", scp = "SecurityIncident.Read.All" })), Config).RunAsync(default);

        Assert.False(report.Healthy);
        Assert.Contains(report.Checks, c => c.Name == "Azure RBAC and Defender RBAC disagree");
        Assert.Contains(report.Checks, c => c is { Name: "Read custom detections", Status: CheckStatus.Fail } && c.Detail.Contains("does not carry"));
        Assert.Contains(report.Checks, c => c is { Name: "Read incidents", Status: CheckStatus.Fail } && c.Detail.Contains("lacks a Defender role"));
        var write = Assert.Single(report.Checks, c => c.Name == "Change analytics rules");
        Assert.Equal(CheckStatus.Warn, write.Status);
        Assert.Contains("Microsoft Sentinel Contributor", write.Fix);
        Assert.DoesNotContain(http.Requests, r => r.Method == HttpMethod.Put || r.Method == HttpMethod.Patch || r.Method == HttpMethod.Delete);
    }

    [Fact]
    public async Task Doctor_gives_up_on_an_api_that_never_answers()
    {
        var doctor = new Doctor(new ApiClient(new HttpClient(new HangingHandler()), new FakeTokens(), Endpoints.Public), Config, TimeSpan.FromMilliseconds(100));

        var report = await doctor.RunAsync(default).WaitAsync(TimeSpan.FromSeconds(10));

        Assert.Contains(report.Checks, c => c.Status == CheckStatus.Fail && c.Detail.StartsWith("No answer after", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("""[{"actions":["*"],"notActions":[]}]""", true)]
    [InlineData("""[{"actions":["Microsoft.SecurityInsights/*"],"notActions":[]}]""", true)]
    [InlineData("""[{"actions":["*/read"],"notActions":[]}]""", false)]
    [InlineData("""[{"actions":["*"],"notActions":["Microsoft.SecurityInsights/*/write"]}]""", false)]
    [InlineData("""[{"actions":["*"],"notActions":["*/write"]},{"actions":["microsoft.securityinsights/alertrules/*"],"notActions":[]}]""", true)]
    [InlineData("[]", false)]
    public void Azure_permissions_are_evaluated_like_arm_does(string entries, bool allowed) =>
        Assert.Equal(allowed, AzurePermissions.Allows(JsonNodes.ParseObject($$"""{"value":{{entries}}}""", "test"), "Microsoft.SecurityInsights/alertRules/write"));

    private sealed class HangingHandler : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            await Task.Delay(Timeout.Infinite, cancellationToken);
            throw new InvalidOperationException();
        }
    }
}
