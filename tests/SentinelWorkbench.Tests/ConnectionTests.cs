using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using SentinelWorkbench.Auth;
using SentinelWorkbench.Cli;
using SentinelWorkbench.Http;

namespace SentinelWorkbench.Tests;

/// <summary>Real sockets, so the errors are the ones .NET raises on each platform.</summary>
public sealed class ConnectionTests
{
    private static async Task<WorkbenchException> FailAsync(HttpMessageHandler handler, string url)
    {
        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(20) };
        var root = new Uri(url);
        var api = new ApiClient(http, new FakeTokens(), new Endpoints(root, root, root, root), (_, _) => Task.CompletedTask);
        return await Assert.ThrowsAsync<WorkbenchException>(() => api.SendAsync(Operations.ReadAlertRules, HttpMethod.Get, "/", null, default));
    }

    private static X509Certificate2 Certificate(string host, DateTimeOffset expires)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=Example Inspection CA", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(host);
        request.CertificateExtensions.Add(names.Build());
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-30), expires);

        // Windows cannot serve TLS with the in-memory key, so it goes through a PFX.
        return X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pfx), null);
    }

    /// <summary>A busy machine can run out of ports, so a connection the server waits for may never come.</summary>
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(30);

    private static async Task<WorkbenchException> FailTlsAsync(string certificateHost)
    {
        using var certificate = Certificate(certificateHost, DateTimeOffset.UtcNow.AddDays(30));
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var server = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync();
            await using var tls = new SslStream(client.GetStream());
            try
            {
                await tls.AuthenticateAsServerAsync(certificate);
                await tls.ReadAtLeastAsync(new byte[1], 1, throwOnEndOfStream: false);
            }
            catch (Exception ex) when (ex is IOException or System.Security.Authentication.AuthenticationException)
            {
                // The client hangs up when it rejects the certificate, which is the point.
            }
        });

        // The handler the real program uses, so this also proves that untrusted certificates are still refused.
        var handler = (SocketsHttpHandler)CliHost.System().Handler;
        handler.UseProxy = false;
        var error = await FailAsync(handler, $"https://localhost:{((IPEndPoint)listener.LocalEndpoint).Port}");
        await server.WaitAsync(Patience);
        return error;
    }

    [Fact]
    public async Task Untrusted_certificate_names_its_issuer()
    {
        var error = await FailTlsAsync("localhost");
        Assert.Contains("could not reach localhost: its certificate was issued by 'Example Inspection CA', which this computer does not trust.", error.Message);
        Assert.Contains("inspecting HTTPS", error.Fix);
    }

    [Fact]
    public async Task Certificate_for_another_host_is_a_different_error()
    {
        var error = await FailTlsAsync("other.example");
        Assert.Contains("is for another host", error.Message);
    }

    [Theory]
    [InlineData(429, "limiting how many requests", ConnectionRetry.MaxAttempts)]
    [InlineData(403, "refused the connection (HTTP 403)", 1)]
    public async Task Proxy_failure_never_shows_the_proxy_password(int status, string expected, int attempts)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var calls = 0;
        var server = Task.Run(async () =>
        {
            for (; calls < attempts; calls++)
            {
                using var client = await listener.AcceptTcpClientAsync();
                var stream = client.GetStream();
                await stream.ReadAtLeastAsync(new byte[4096], 1, throwOnEndOfStream: false);
                await stream.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 {status} No\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"));
            }
        });
        var proxy = new Uri($"http://alex:s3cret@127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}");

        var error = await FailAsync(new SocketsHttpHandler { Proxy = new FixedProxy(proxy) }, "https://management.example");

        Assert.Contains(expected, error.Message);
        Assert.DoesNotContain("s3cret", error.Message + error.Fix);
        await server.WaitAsync(Patience);
    }

    private static async Task<(int Sent, Exception? Error, List<double> Waits)> TryAsync(HttpMethod method, HttpRequestError fault, int failures, Exception? inner = null)
    {
        var (sent, waits) = (0, new List<double>());
        var http = new FakeHttp(_ => ++sent <= failures ? throw new HttpRequestException(fault, "fault", inner) : Make.Json("{}"));
        var api = new ApiClient(new HttpClient(http), new FakeTokens(), Endpoints.Public, (wait, _) =>
        {
            waits.Add(wait.TotalSeconds);
            return Task.CompletedTask;
        });
        var error = await Record.ExceptionAsync(() => api.SendAsync(Operations.WriteDetections, method, "/v1.0/x", method == HttpMethod.Get ? null : new JsonObject(), default));
        return (sent, error, waits);
    }

    [Theory]
    [InlineData("GET", HttpRequestError.ConnectionError)]
    [InlineData("POST", HttpRequestError.ConnectionError)]
    [InlineData("PATCH", HttpRequestError.NameResolutionError)]
    [InlineData("PUT", HttpRequestError.SecureConnectionError)]
    [InlineData("GET", HttpRequestError.ResponseEnded)]
    public async Task Short_faults_are_ridden_out(string method, HttpRequestError fault)
    {
        var (sent, error, waits) = await TryAsync(new(method), fault, failures: 2);
        Assert.Equal((3, null), (sent, error));
        Assert.Equal([0.5, 2], waits);
    }

    /// <summary>The server may have acted already, so repeating could create a second comment or undo a newer change.</summary>
    [Theory]
    [InlineData("POST", HttpRequestError.ResponseEnded)]
    [InlineData("PATCH", HttpRequestError.HttpProtocolError)]
    [InlineData("PUT", HttpRequestError.ResponseEnded)]
    [InlineData("DELETE", HttpRequestError.Unknown)]
    public async Task Write_that_may_have_arrived_is_never_repeated(string method, HttpRequestError fault)
    {
        var (sent, error, _) = await TryAsync(new(method), fault, failures: 1, new IOException("reset"));
        Assert.Equal(1, sent);
        Assert.IsType<WorkbenchException>(error);
    }

    [Fact]
    public async Task Lasting_faults_still_end_in_a_clear_error()
    {
        var (sent, error, _) = await TryAsync(HttpMethod.Get, HttpRequestError.NameResolutionError, failures: 99);
        Assert.Equal(ConnectionRetry.MaxAttempts, sent);
        Assert.Contains("a host name could not be found", error!.Message);

        (sent, _, _) = await TryAsync(HttpMethod.Get, HttpRequestError.SecureConnectionError, failures: 99, new CertificateRejectedException("untrusted", "fix"));
        Assert.Equal(1, sent);
    }

    /// <summary>Returns the address as it was given, as .NET does for HTTPS_PROXY.</summary>
    private sealed class FixedProxy(Uri address) : IWebProxy
    {
        public ICredentials? Credentials { get; set; }

        public Uri GetProxy(Uri destination) => address;

        public bool IsBypassed(Uri host) => false;
    }

    [Theory]
    [InlineData("cannot connect to http://alex:s3cret@proxy.example:8080/ now", "cannot connect to http://proxy.example:8080/ now")]
    [InlineData("see https://learn.microsoft.com/a@b", "see https://learn.microsoft.com/a@b")]
    [InlineData("no address", "no address")]
    public void Credentials_are_removed_from_addresses(string text, string expected) => Assert.Equal(expected, ConnectionFailure.WithoutCredentials(text));
}
