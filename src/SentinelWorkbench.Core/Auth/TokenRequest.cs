using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using SentinelWorkbench.Common;
using SentinelWorkbench.Http;

namespace SentinelWorkbench.Auth;

/// <summary>
/// Sends a request to a service that hands out tokens, and repeats it while the service is busy. A pipeline signs in once for
/// each API, so without this a short outage would end the whole run. GitHub's own client does the same, and Microsoft says to
/// repeat after temporarily_unavailable: https://learn.microsoft.com/entra/identity-platform/reference-error-codes.
/// </summary>
internal static class TokenRequest
{
    private const int MaxAttempts = 4;

    /// <param name="send">Builds and sends a new request each time.</param>
    /// <param name="repeatable">True when it does no harm if the service already handled the request.</param>
    public static async Task<(HttpStatusCode Status, string Text)> SendAsync(
        string host, Func<Task<HttpResponseMessage>> send, bool repeatable, TimeProvider time, CancellationToken cancellationToken)
    {
        try
        {
            for (var attempt = 1; ; attempt++)
            {
                using var response = await ConnectionRetry.SendAsync(send, repeatable, Wait, cancellationToken);
                var text = await response.Content.ReadAsStringAsync(cancellationToken);
                if (!IsBusy(response.StatusCode, text))
                {
                    return (response.StatusCode, text);
                }

                if (attempt == MaxAttempts)
                {
                    throw new AuthException($"Could not sign in: {host} is not available at the moment (HTTP {(int)response.StatusCode}, {MaxAttempts} attempts). {Read(text).Str("error_description")?.Split('\n', 2)[0]}".Trim(),
                        "This is a fault or a limit at the other end, and not in your settings. Try again in a few minutes.");
                }

                await Wait(ApiClient.RetryDelay(response, attempt), cancellationToken);
            }
        }
        catch (HttpRequestException ex)
        {
            var (reason, fix) = ConnectionFailure.Explain(ex);
            throw new AuthException($"Could not reach {host} to sign in: {reason}.", fix, ex);
        }
        catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            throw new AuthException($"Could not sign in: {host} did not answer in time.", "Check your network and proxy settings, then try again.", ex);
        }

        Task Wait(TimeSpan wait, CancellationToken token) => Task.Delay(wait, time, token);
    }

    private static bool IsBusy(HttpStatusCode status, string text)
    {
        if (status == HttpStatusCode.TooManyRequests || (int)status >= 500)
        {
            return true;
        }

        return status == HttpStatusCode.BadRequest && Read(text).Str("error") == "temporarily_unavailable";
    }

    /// <summary>The answer, or null when it is something else, such as the HTML page of a gateway.</summary>
    private static JsonNode? Read(string text)
    {
        try
        {
            return JsonNode.Parse(text);
        }
        catch (JsonException)
        {
            return null;
        }
    }
}
