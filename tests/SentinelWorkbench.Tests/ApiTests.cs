using System.Net;
using SentinelWorkbench.Auth;
using SentinelWorkbench.Common;
using SentinelWorkbench.Config;
using SentinelWorkbench.Defender;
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
    public async Task Throttling_without_a_time_to_wait_is_ridden_out_for_more_than_a_minute()
    {
        var waits = new List<double>();
        var http = new FakeHttp(_ => waits.Count < 3 ? Make.Error(HttpStatusCode.TooManyRequests) : Make.Json("{}"));
        var api = new ApiClient(new HttpClient(http), new FakeTokens(), Endpoints.Public, (wait, _) =>
        {
            waits.Add(wait.TotalSeconds);
            return Task.CompletedTask;
        });

        await api.SendAsync(Operations.WriteDetections, HttpMethod.Post, "/x", new JsonObject(), default);

        Assert.Equal([10, 20, 40], waits);
    }

    [Fact]
    public async Task Each_operation_has_its_own_time_limit()
    {
        var api = new ApiClient(new HttpClient(new HangingHandler()) { Timeout = Timeout.InfiniteTimeSpan }, new FakeTokens(), Endpoints.Public);
        var error = await Assert.ThrowsAsync<WorkbenchException>(() =>
            api.SendAsync(Operations.ReadIncidents with { Patience = TimeSpan.FromMilliseconds(50) }, HttpMethod.Get, "/x", null, default).WaitAsync(TimeSpan.FromSeconds(30)));
        Assert.Contains("did not answer in time", error.Message);

        // Stopping a query is not a time-out.
        using var stop = new CancellationTokenSource(50);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => api.SendAsync(Operations.QueryLogs, HttpMethod.Post, "/x", new JsonObject(), stop.Token).WaitAsync(TimeSpan.FromSeconds(30)));

        // Longer than the service takes to give up, so that its own answer is the one that is shown.
        Assert.True(Operations.QueryLogs.Patience > Operations.QueryLogs.ServerWait);
        Assert.True(Operations.Hunt.Patience > TimeSpan.FromMinutes(3));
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
    public async Task List_that_grows_while_it_is_read_has_nothing_twice()
    {
        // Two items on each page, and one more at the top after the first page was read.
        var items = new List<string> { "a", "b", "c", "d", "e" };
        var http = new FakeHttp(r =>
        {
            var skip = r.Url.Query.Contains("skip=") ? int.Parse(r.Url.Query.Split("skip=")[1]) : 0;
            var page = new JsonObject { ["value"] = new JsonArray([.. items.Skip(skip).Take(2).Select(i => (JsonNode)new JsonObject { ["id"] = i })]) };
            if (skip + 2 < items.Count)
            {
                page["@odata.nextLink"] = $"https://graph.microsoft.com/x?skip={skip + 2}";
            }

            if (skip == 0)
            {
                items.Insert(0, "new");
            }

            return Make.Json(page.ToText());
        });

        var read = new List<string?>();
        await foreach (var item in Make.Api(http).ListAsync(Operations.ReadIncidents, "/x", default))
        {
            read.Add(item.Str("id"));
        }

        Assert.Equal(["a", "b", "c", "d", "e"], read);
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("")]
    [InlineData("""{"value":null}""")]
    [InlineData("""{"id":"a","properties":{}}""")]
    public async Task Answer_without_a_list_is_not_taken_for_an_empty_one(string answer)
    {
        var client = new DefenderClient(Make.Api(new FakeHttp(_ => Make.Json(answer))));
        var error = await Assert.ThrowsAsync<WorkbenchException>(() => client.ListAsync(default));
        Assert.Contains("the answer from graph.microsoft.com has no list in it", error.Message);
        Assert.NotNull(error.Fix);

        // The same on a later page, where the rest would be missing.
        var later = new DefenderClient(Make.Api(new FakeHttp(r => Make.Json(r.Url.Query.Length > 0 ? answer
            : """{"value":[{"id":"a"}],"@odata.nextLink":"https://graph.microsoft.com/v1.0/security/rules/detectionRules?$skiptoken=2"}"""))));
        await Assert.ThrowsAsync<WorkbenchException>(() => later.ListAsync(default));
    }

    [Theory]
    [InlineData(HttpStatusCode.TooManyRequests, "GET", "Wait a few minutes")]
    [InlineData(HttpStatusCode.TooManyRequests, "PATCH", "Wait a few minutes")]
    [InlineData(HttpStatusCode.ServiceUnavailable, "GET", "Try again in a few minutes.")]
    [InlineData(HttpStatusCode.InternalServerError, "PATCH", "The change may have been made")]
    [InlineData(HttpStatusCode.BadRequest, "PATCH", null)]
    public async Task Failure_that_may_pass_says_what_to_do_next(HttpStatusCode status, string method, string? fix)
    {
        var error = await Assert.ThrowsAsync<ApiException>(() => Make.Api(new FakeHttp(_ => Make.Error(status))).SendAsync(Operations.WriteDetections, new HttpMethod(method), "/x", null, default));
        Assert.Contains(fix ?? "", error.Fix ?? "");
        Assert.Equal(fix is null, error.Fix is null);

        // A query changes nothing, although it is sent with POST.
        var query = await Assert.ThrowsAsync<ApiException>(() => Make.Api(new FakeHttp(_ => Make.Error(HttpStatusCode.BadGateway))).SendAsync(Operations.Hunt, HttpMethod.Post, "/x", null, default));
        Assert.Equal("Try again in a few minutes.", query.Fix);
    }

    [Theory]
    [InlineData("nextLink")]
    [InlineData("@odata.nextLink")]
    public async Task Empty_link_to_the_next_page_ends_the_list(string name)
    {
        var http = new FakeHttp(_ => Make.Json($$"""{"value":[{"id":"a"}],"{{name}}":""}"""));
        Assert.Single(await new DefenderClient(Make.Api(http)).ListAsync(default));
        Assert.Single(http.Requests);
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
    public async Task Rules_that_may_not_be_read_name_the_role()
    {
        // The first version is still answered, and the second is not any more.
        var client = new SentinelWorkbench.Sentinel.SentinelClient(Make.Api(new FakeHttp(r => r.Url.Query.Contains("preview") ? Make.Error(HttpStatusCode.Forbidden) : Make.Json("""{"value":[]}"""))), Make.Workspace);
        var warning = (await client.ListAsync(default)).Warning;
        Assert.Contains("Assign the Azure role 'Microsoft Sentinel Reader'", warning);
        Assert.DoesNotContain("Try again", warning);

        // Two roles that each are enough are not one with a long name.
        Assert.Contains("Assign the Azure role 'Microsoft Sentinel Reader' or 'Log Analytics Reader' on", AccessDiagnosis.For(await Fail(Operations.QueryLogs, HttpStatusCode.Forbidden, new { upn = "a@b.c" }))!.Fix);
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
        Assert.Contains("auth setup", diagnosis.Fix);
    }

    [Fact]
    public async Task Graph_403_with_the_right_permission_is_a_defender_role_problem()
    {
        var diagnosis = AccessDiagnosis.For(await Fail(Operations.WriteDetections, HttpStatusCode.Forbidden, new { appid = "app", upn = "a@b.c", scp = "CustomDetection.ReadWrite.All" }))!;

        Assert.Equal(AccessProblem.DefenderRbac, diagnosis.Problem);
        Assert.Contains("Detection tuning (Manage)", diagnosis.Fix);
        Assert.EndsWith("An Azure role alone does not grant this. If the query reads Sentinel tables, the Azure role 'Microsoft Sentinel Contributor' on the workspace is needed as well.", diagnosis.Fix);
    }

    [Fact]
    public async Task Azure_role_is_only_mentioned_where_sentinel_data_can_be_read()
    {
        var user = new { appid = "app", upn = "a@b.c", scp = "ThreatHunting.Read.All SecurityIncident.Read.All" };
        Assert.Contains("the Azure role 'Microsoft Sentinel Reader' on the workspace is needed as well", AccessDiagnosis.For(await Fail(Operations.Hunt, HttpStatusCode.Forbidden, user))!.Fix);
        Assert.EndsWith("Azure roles such as Microsoft Sentinel Contributor do not grant this.", AccessDiagnosis.For(await Fail(Operations.ReadIncidents, HttpStatusCode.Forbidden, user))!.Fix);

        var app = AccessDiagnosis.For(await Fail(Operations.WriteDetections, HttpStatusCode.Forbidden, new { appid = "app", roles = new[] { "CustomDetection.ReadWrite.All" } }))!;
        Assert.Equal(AccessProblem.TenantOrLicence, app.Problem);
        Assert.Contains("the Azure role 'Microsoft Sentinel Contributor' on the workspace is needed as well", app.Fix);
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
    public async Task Doctor_tells_throttling_from_a_network_that_is_down()
    {
        // The time that Microsoft asks for is longer than the doctor waits.
        var http = new FakeHttp(_ =>
        {
            var response = Make.Error(HttpStatusCode.TooManyRequests, "TooManyRequests", "Slow down.");
            response.Headers.RetryAfter = new(TimeSpan.FromSeconds(50));
            return response;
        });
        var doctor = new Doctor(new ApiClient(new HttpClient(http), new FakeTokens(), Endpoints.Public), Config, TimeSpan.FromMilliseconds(300));
        var checks = (await doctor.RunAsync(default).WaitAsync(TimeSpan.FromSeconds(20))).Checks.Where(c => c.Status == CheckStatus.Fail).ToList();

        Assert.NotEmpty(checks);
        Assert.All(checks, c => Assert.Equal("HTTP 429: Slow down.", c.Detail));
        Assert.All(checks, c => Assert.Contains("Wait a few minutes", c.Fix));

        // Whoever stops the program still stops it.
        using var stop = new CancellationTokenSource(300);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => new Doctor(new ApiClient(new HttpClient(http), new FakeTokens(), Endpoints.Public), Config).RunAsync(stop.Token).WaitAsync(TimeSpan.FromSeconds(20)));
    }

    [Theory]
    [InlineData("""{"value":[{"actions":["*/read"]}],"nextLink":"https://management.azure.com/more?page=2"}""", CheckStatus.Pass)]
    [InlineData("""{"value":[{"actions":["*/read"]}]}""", CheckStatus.Warn)]
    [InlineData("{}", CheckStatus.Skip)]
    public async Task Doctor_reads_all_permissions_before_it_says_that_one_is_missing(string first, CheckStatus expected)
    {
        var http = new FakeHttp(r => Make.Json(r.Url.AbsolutePath == "/more" ? """{"value":[{"actions":["Microsoft.SecurityInsights/*"]}]}"""
            : r.Url.AbsolutePath.EndsWith("/permissions", StringComparison.Ordinal) ? first : """{"value":[],"tables":[]}"""));
        var report = await new Doctor(Make.Api(http, Make.Token(new { upn = "a@b.c" })), Config).RunAsync(default);
        Assert.Equal(expected, report.Checks.Single(c => c.Name == "Change analytics rules").Status);
    }

    [Theory]
    [InlineData("""{"tables":[{"rows":[[1]]}]}""", "Sentinel keeps them.")]
    [InlineData("""{"tables":[{"rows":[]}]}""", "Sentinel has kept none in the last 7 days.")]
    [InlineData("""{"tables":[{"rows":[]}],"error":{"message":"Too much data."}}""", "They could not be read, so it is not known whether Sentinel keeps them.")]
    [InlineData("{}", "They could not be read, so it is not known whether Sentinel keeps them.")]
    public async Task Doctor_only_says_that_there_are_no_records_when_it_knows(string answer, string detail)
    {
        var http = new FakeHttp(r => Make.Json(r.Url.AbsolutePath.EndsWith("/query", StringComparison.Ordinal) ? answer : """{"value":[],"properties":{"customerId":"11111111-1111-1111-1111-111111111111"}}"""));
        var report = await new Doctor(Make.Api(http, Make.Token(new { upn = "a@b.c" })), Config).RunAsync(default);
        Assert.Equal(detail, report.Checks.Single(c => c.Name == "Records of rule runs and changes").Detail);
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
}
