using System.Net;
using System.Net.Http.Headers;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using SentinelWorkbench.Auth;
using SentinelWorkbench.Common;

namespace SentinelWorkbench.Http;

public sealed class ApiException(ApiOperation operation, HttpStatusCode status, string? code, string message, string? requestId, TokenClaims? claims, string? fix = null)
    : WorkbenchException($"Could not {operation.Description}: HTTP {(int)status}{(code is null ? "" : " " + code)}: {message}", fix: fix)
{
    public ApiOperation Operation { get; } = operation;

    public HttpStatusCode Status { get; } = status;

    public string? Code { get; } = code;

    public string ApiMessage { get; } = message;

    public string? RequestId { get; } = requestId;

    public TokenClaims? Claims { get; } = claims;

    public bool IsAccessDenied => Status is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden;
}

/// <summary>Sends JSON requests with a bearer token, retries throttling, and turns errors into <see cref="ApiException"/>.</summary>
/// <param name="http">Should have no time limit of its own, because each <see cref="ApiOperation"/> has one.</param>
public sealed class ApiClient(HttpClient http, ITokenSource tokens, Endpoints endpoints, Func<TimeSpan, CancellationToken, Task>? delay = null)
{
    private const int MaxAttempts = 4;
    private const int MaxPages = 200;
    private static readonly TimeSpan MaxRetryDelay = TimeSpan.FromSeconds(60);
    private readonly Func<TimeSpan, CancellationToken, Task> _delay = delay ?? Task.Delay;

    public ITokenSource Tokens => tokens;

    public async Task<JsonObject> SendAsync(ApiOperation operation, HttpMethod method, string path, JsonNode? body, CancellationToken cancellationToken)
    {
        var url = Resolve(operation.Resource, path);
        var content = body?.ToText();
        for (var attempt = 1; ; attempt++)
        {
            var token = await tokens.GetTokenAsync(operation.Resource, cancellationToken);
            HttpResponseMessage response;
            try
            {
                response = await ConnectionRetry.SendAsync(() => SendOnceAsync(operation, method, url, content, token, cancellationToken), method == HttpMethod.Get, _delay, cancellationToken);
            }
            catch (HttpRequestException ex)
            {
                var (reason, fix) = ConnectionFailure.Explain(ex);
                throw new WorkbenchException($"Could not {operation.Description}: could not reach {url.Host}: {reason}.", ex, fix);
            }
            catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
            {
                throw new WorkbenchException($"Could not {operation.Description}: {url.Host} did not answer in time.", ex, TryAgain(operation, method));
            }

            using (response)
            {
                if (attempt < MaxAttempts && ShouldRetry(method, response.StatusCode))
                {
                    try
                    {
                        await _delay(RetryDelay(response, attempt), cancellationToken);
                    }
                    catch (OperationCanceledException ex)
                    {
                        // Whoever ran out of patience can say that there was an answer, and which.
                        throw new OperationCanceledException(ex.Message, Failure(operation, method, response, await response.Content.ReadAsStringAsync(CancellationToken.None), token), cancellationToken);
                    }

                    continue;
                }

                var text = await response.Content.ReadAsStringAsync(cancellationToken);
                if (!response.IsSuccessStatusCode)
                {
                    if (response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
                    {
                        tokens.Refused(operation.Resource);
                    }

                    throw Failure(operation, method, response, text, token);
                }

                return string.IsNullOrWhiteSpace(text) ? [] : JsonNodes.ParseObject(text, $"The response from {url.Host}");
            }
        }
    }

    private async Task<HttpResponseMessage> SendOnceAsync(ApiOperation operation, HttpMethod method, Uri url, string? content, AccessToken token, CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(method, url);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token.Value);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        if (operation.Resource == ApiResource.Graph)
        {
            // Without this, newer enum members such as awaitingAction come back as unknownFutureValue.
            request.Headers.TryAddWithoutValidation("Prefer", "include-unknown-enum-members");
        }

        if (operation.ServerWait is { } wait)
        {
            request.Headers.TryAddWithoutValidation("Prefer", $"wait={wait.TotalSeconds:0}");
        }

        if (content is not null)
        {
            request.Content = new StringContent(content, Encoding.UTF8, "application/json");
        }

        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(operation.Patience);
        return await http.SendAsync(request, limit.Token);
    }

    /// <summary>
    /// Follows nextLink (ARM) and @odata.nextLink (Graph), and refuses to leave the original host. When something is added to a
    /// list while it is being read, the rest moves down and the next page starts with items that were already returned. Those
    /// are left out.
    /// </summary>
    public async IAsyncEnumerable<JsonObject> ListAsync(ApiOperation operation, string path, [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        string? next = path;
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (var page = 0; next is not null; page++)
        {
            if (page == MaxPages)
            {
                throw new WorkbenchException($"Could not {operation.Description}: more than {MaxPages} pages were returned.");
            }

            var body = await SendAsync(operation, HttpMethod.Get, next, null, cancellationToken);
            if (body.Arr("value") is not { } items)
            {
                // Taken for an empty list, it would look as if the tenant had no rules, and a plan would create all of them again.
                throw new WorkbenchException($"Could not {operation.Description}: the answer from {endpoints.For(operation.Resource).Host} has no list in it.",
                    fix: "Try again in a few minutes. If it keeps happening, check whether a proxy changes the answers.");
            }

            foreach (var item in items)
            {
                if (item is JsonObject obj && (obj.Str("id") is not { } id || seen.Add(id)))
                {
                    yield return obj;
                }
            }

            // Some Azure services end a list with an empty link.
            next = new[] { body.Str("nextLink"), body.Str("@odata.nextLink") }.FirstOrDefault(l => !string.IsNullOrEmpty(l));
        }
    }

    private Uri Resolve(ApiResource resource, string path)
    {
        var root = endpoints.For(resource);
        var url = new Uri(root, path);
        if (url.Scheme != root.Scheme || url.Authority != root.Authority)
        {
            throw new WorkbenchException($"Refusing to send a token to unexpected host {url.Authority}.");
        }

        return url;
    }

    // A POST that timed out at a gateway may still have run, so only throttled POST and PATCH calls are repeated.
    private static bool ShouldRetry(HttpMethod method, HttpStatusCode status) =>
        status == HttpStatusCode.TooManyRequests
        || (status is HttpStatusCode.BadGateway or HttpStatusCode.ServiceUnavailable or HttpStatusCode.GatewayTimeout
            && (method == HttpMethod.Get || method == HttpMethod.Put || method == HttpMethod.Delete));

    internal static TimeSpan RetryDelay(HttpResponseMessage response, int attempt)
    {
        // Microsoft counts most requests by the minute, such as 10 new detections. So without a time to wait, the
        // attempts have to stretch over more than one.
        var fallback = TimeSpan.FromSeconds((response.StatusCode == HttpStatusCode.TooManyRequests ? 5 : 1) * Math.Pow(2, attempt));
        var retryAfter = response.Headers.RetryAfter;
        var wait = retryAfter?.Delta ?? (retryAfter?.Date is { } date ? date - DateTimeOffset.UtcNow : fallback);
        return wait < TimeSpan.Zero ? TimeSpan.Zero : wait > MaxRetryDelay ? MaxRetryDelay : wait;
    }

    /// <summary>What to do after an answer that never came, or one that says the service itself has a fault.</summary>
    private static string TryAgain(ApiOperation operation, HttpMethod method) =>
        method == HttpMethod.Get || operation == Operations.QueryLogs || operation == Operations.Hunt
            ? "Try again in a few minutes."
            : "The change may have been made all the same. Check that first, then try again in a few minutes if it is still needed.";

    private static string? Advice(ApiOperation operation, HttpMethod method, HttpStatusCode status) =>
        status == HttpStatusCode.TooManyRequests ? "Microsoft limits how many requests it takes in a short time. Wait a few minutes, then try again."
        : (int)status >= 500 ? TryAgain(operation, method) : null;

    private static ApiException Failure(ApiOperation operation, HttpMethod method, HttpResponseMessage response, string text, AccessToken token)
    {
        string? code = null;
        string? message = null;
        string? requestId = null;
        try
        {
            var error = JsonNode.Parse(text).Obj("error");
            code = error.Str("code");
            message = error.Str("message");
            requestId = error.Str("innerError", "request-id");
            // Log Analytics puts the useful part, such as the KQL syntax error, in nested innererror objects.
            for (var inner = error.Obj("innererror"); inner is not null; inner = inner.Obj("innererror"))
            {
                message = inner.Str("message") is { } detail ? $"{message} {detail}" : message;
            }
        }
        catch (JsonException)
        {
            // Gateways sometimes answer with HTML. The status code is still reported.
        }

        if (requestId is null && response.Headers.TryGetValues("x-ms-request-id", out var ids))
        {
            requestId = ids.FirstOrDefault();
        }

        return new ApiException(operation, response.StatusCode, code, message ?? response.ReasonPhrase ?? "no details returned", requestId, TokenClaims.TryParse(token.Value),
            Advice(operation, method, response.StatusCode));
    }
}
