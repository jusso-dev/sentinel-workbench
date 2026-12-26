using System.Net;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace SentinelWorkbench.Cli.Web;

/// <summary>
/// The local web workbench. It can change detections with the user's own rights, so three things guard it:
/// it listens on loopback only, it rejects unexpected Host headers (DNS rebinding), and every API call needs a
/// random key created at start-up and sent in a custom header (other local users, and cross-site requests).
/// </summary>
public sealed class WebServer : IAsyncDisposable
{
    public const string KeyHeader = "X-Workbench-Key";

    private static readonly Dictionary<string, string> ContentTypes = new()
    {
        [".html"] = "text/html; charset=utf-8",
        [".css"] = "text/css; charset=utf-8",
        [".js"] = "text/javascript; charset=utf-8",
        [".svg"] = "image/svg+xml",
    };

    private readonly WebApplication _app;
    private readonly byte[] _key;

    public WebServer(CliHost host, Workbench workbench, int port)
    {
        Key = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
        _key = Encoding.ASCII.GetBytes(Key);

        // The empty builder reads no appsettings files or ASPNETCORE_ variables, so nothing can change the binding.
        var builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions { ContentRootPath = AppContext.BaseDirectory });
        builder.WebHost.UseKestrelCore().ConfigureKestrel(options =>
        {
            options.Listen(IPAddress.Loopback, port);
            options.AddServerHeader = false;
            options.Limits.MaxRequestBodySize = 1024 * 1024;
        });
        builder.Services.AddRoutingCore();
        builder.Services.ConfigureHttpJsonOptions(options => options.SerializerOptions.TypeInfoResolverChain.Insert(0, WebJson.Default));

        _app = builder.Build();
        _app.Use(GuardAsync);
        _app.UseRouting();
        MapAssets();
        _app.MapGet("/healthz", () => Results.Json(new HealthResponse("ok", CliHost.Version), WebJson.Default.HealthResponse));
        WebApi.Map(_app.MapGroup("/api").AddEndpointFilter(WebApi.HandleErrors), host, workbench);
    }

    public string Key { get; }

    public string BaseUrl { get; private set; } = "";

    /// <summary>The key sits in the URL fragment, which browsers never send to a server or in a Referer header.</summary>
    public string SignInUrl => $"{BaseUrl}/#key={Key}";

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        await _app.StartAsync(cancellationToken);
        BaseUrl = _app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First();
    }

    public Task WaitAsync(CancellationToken cancellationToken) => _app.WaitForShutdownAsync(cancellationToken);

    public ValueTask DisposeAsync() => _app.DisposeAsync();

    private async Task GuardAsync(HttpContext context, RequestDelegate next)
    {
        var headers = context.Response.Headers;
        headers.ContentSecurityPolicy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
        headers.XContentTypeOptions = "nosniff";
        headers["Referrer-Policy"] = "no-referrer";
        headers["Cross-Origin-Resource-Policy"] = "same-origin";
        headers.CacheControl = "no-store";

        if (context.Request.Host.Host is not ("127.0.0.1" or "localhost"))
        {
            await RejectAsync(context, StatusCodes.Status421MisdirectedRequest, "Open the workbench at 127.0.0.1 or localhost.");
            return;
        }

        if (context.Request.Path.StartsWithSegments("/api") && !HasKey(context.Request))
        {
            await RejectAsync(context, StatusCodes.Status401Unauthorized, "This page has no valid session key. Open the link printed by 'sentinel-workbench serve'.");
            return;
        }

        await next(context);
    }

    private bool HasKey(HttpRequest request) =>
        CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(request.Headers[KeyHeader].ToString()), _key);

    private static Task RejectAsync(HttpContext context, int status, string message)
    {
        context.Response.StatusCode = status;
        return context.Response.WriteAsJsonAsync(new ErrorResponse(message, null), WebJson.Default.ErrorResponse);
    }

    private void MapAssets()
    {
        foreach (var name in new[] { "index.html", "app.css", "app.js", "icon.svg" })
        {
            var content = EmbeddedFiles.Asset(name) ?? throw new InvalidOperationException($"Asset {name} is missing from the build.");
            var type = ContentTypes[Path.GetExtension(name)];
            _app.MapGet(name == "index.html" ? "/" : "/" + name, () => Results.Bytes(content, type));
        }
    }
}
