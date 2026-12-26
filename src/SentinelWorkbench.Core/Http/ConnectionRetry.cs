using System.Net.Http;

namespace SentinelWorkbench.Http;

/// <summary>
/// Repeats a request after a short network fault, such as one dropped connection. It only does so when repeating is
/// safe: the request never reached the server, or it only reads.
/// </summary>
public static class ConnectionRetry
{
    public const int MaxAttempts = 3;

    /// <param name="send">Builds and sends a new request each time, because a request cannot be sent twice.</param>
    /// <param name="onlyReads">True when it does no harm if the server already handled the request.</param>
    public static async Task<HttpResponseMessage> SendAsync(
        Func<Task<HttpResponseMessage>> send, bool onlyReads, Func<TimeSpan, CancellationToken, Task> delay, CancellationToken cancellationToken)
    {
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                return await send();
            }
            catch (HttpRequestException ex) when (attempt < MaxAttempts && (NeverSent(ex) || (onlyReads && CutOff(ex))))
            {
                // A proxy that limits requests needs longer than a dropped connection does.
                var seconds = ConnectionFailure.ProxyStatus(ex) == 429 ? 5 * attempt : attempt == 1 ? 0.5 : 2;
                await delay(TimeSpan.FromSeconds(seconds), cancellationToken);
            }
        }
    }

    /// <summary>The connection was never made, so nothing can have happened at the other end.</summary>
    private static bool NeverSent(HttpRequestException error) => error.HttpRequestError switch
    {
        HttpRequestError.NameResolutionError or HttpRequestError.ConnectionError => true,

        // An untrusted certificate stays untrusted, and trying again would only delay the explanation.
        HttpRequestError.SecureConnectionError => !ConnectionFailure.IsRejectedCertificate(error),
        HttpRequestError.ProxyTunnelError => ConnectionFailure.ProxyStatus(error) is null or 429 or 502 or 503 or 504,
        _ => false,
    };

    /// <summary>The connection broke part way, so the server may or may not have acted.</summary>
    private static bool CutOff(HttpRequestException error) =>
        error.HttpRequestError is HttpRequestError.ResponseEnded or HttpRequestError.HttpProtocolError
        || (error.HttpRequestError == HttpRequestError.Unknown && error.InnerException is IOException);
}
