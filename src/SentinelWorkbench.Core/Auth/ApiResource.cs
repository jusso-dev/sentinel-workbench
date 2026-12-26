using SentinelWorkbench.Common;

namespace SentinelWorkbench.Auth;

public enum ApiResource
{
    Arm,
    Graph,
    LogAnalytics,
}

/// <summary>The only hosts this tool ever sends a token to.</summary>
public sealed record Endpoints(Uri Arm, Uri Graph, Uri LogAnalytics, Uri Login)
{
    /// <summary>Where GitHub serves repository archives. Nothing secret is ever sent there.</summary>
    public Uri Content { get; init; } = new("https://codeload.github.com");

    public const string TestEndpointVariable = "SENTINEL_WORKBENCH_TEST_ENDPOINT";

    public static readonly Endpoints Public = new(
        new Uri("https://management.azure.com"),
        new Uri("https://graph.microsoft.com"),
        new Uri("https://api.loganalytics.io"),
        new Uri("https://login.microsoftonline.com"));

    public Uri For(ApiResource resource) => resource switch
    {
        ApiResource.Arm => Arm,
        ApiResource.Graph => Graph,
        _ => LogAnalytics,
    };

    /// <summary>The token audience. Fixed to the public cloud values, independent of any test endpoint.</summary>
    public static string Audience(ApiResource resource) => Public.For(resource).GetLeftPart(UriPartial.Authority);

    /// <summary>
    /// Endpoints are deliberately not configurable from sentinel-workbench.yaml: a pull request could otherwise
    /// redirect CI tokens to another host. The test override comes from the environment and must be loopback.
    /// </summary>
    public static Endpoints FromEnvironment(Func<string, string?> env)
    {
        if (env(TestEndpointVariable) is not { Length: > 0 } text)
        {
            return Public;
        }

        if (!Uri.TryCreate(text, UriKind.Absolute, out var uri) || !uri.IsLoopback)
        {
            throw new WorkbenchException($"{TestEndpointVariable} must be a loopback URL such as http://127.0.0.1:5999.");
        }

        return new Endpoints(uri, uri, uri, uri) { Content = uri };
    }
}
