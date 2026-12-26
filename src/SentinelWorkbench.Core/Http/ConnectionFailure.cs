using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;

namespace SentinelWorkbench.Http;

/// <summary>Raised during the TLS handshake so that the error can name who issued the rejected certificate.</summary>
public sealed class CertificateRejectedException(string reason, string fix) : AuthenticationException(reason)
{
    public string Fix { get; } = fix;

    /// <summary>
    /// The normal platform check. It accepts exactly what .NET accepts by default and only improves the error.
    /// </summary>
    public static bool Validate(object sender, X509Certificate? certificate, X509Chain? chain, SslPolicyErrors errors) =>
        errors == SslPolicyErrors.None ? true : throw For(certificate, chain, errors);

    private static CertificateRejectedException For(X509Certificate? certificate, X509Chain? chain, SslPolicyErrors errors)
    {
        if (certificate is null || errors.HasFlag(SslPolicyErrors.RemoteCertificateNotAvailable))
        {
            return new("the server did not present a certificate", "Check your network and proxy settings.");
        }

        if (errors.HasFlag(SslPolicyErrors.RemoteCertificateNameMismatch))
        {
            return new($"the certificate it presented is for another host ({certificate.Subject})",
                "Something on the network is answering in its place. Check your DNS, VPN and proxy settings.");
        }

        var status = (chain?.ChainStatus ?? []).Aggregate(X509ChainStatusFlags.NoError, (all, s) => all | s.Status);
        if (status == X509ChainStatusFlags.NotTimeValid)
        {
            return new("its certificate has expired or is not valid yet", "Check this computer's date and time.");
        }

        var issuer = certificate is X509Certificate2 full ? full.GetNameInfo(X509NameType.SimpleName, forIssuer: true) : certificate.Issuer;
        return new($"its certificate was issued by '{issuer}', which this computer does not trust", TrustFix);
    }

    private static string TrustFix { get; } =
        "This usually means a proxy or security product is inspecting HTTPS. If you recognise the issuer, add its root certificate to " +
        (OperatingSystem.IsMacOS() ? "the System keychain and mark it as trusted. The Azure CLI can still work without this, because it reads REQUESTS_CA_BUNDLE and this tool uses the keychain."
        : OperatingSystem.IsWindows() ? "the Trusted Root Certification Authorities store. The Azure CLI can still work without this, because it reads REQUESTS_CA_BUNDLE and this tool uses the Windows certificate store."
        : "the system's trusted certificates, or point SSL_CERT_FILE at a bundle that includes it.") +
        " If you do not recognise it, stop and ask your network team.";
}

/// <summary>
/// Explains why a host could not be reached. .NET's own text for a proxy failure includes the proxy address with its
/// user name and password, so that text is never shown as it is.
/// </summary>
public static partial class ConnectionFailure
{
    private const string CheckNetwork = "Check your network and proxy settings.";

    public static (string Reason, string Fix) Explain(HttpRequestException error)
    {
        if (Rejected(error) is { } rejected)
        {
            return (rejected.Message, rejected.Fix);
        }

        if (error.HttpRequestError == HttpRequestError.ProxyTunnelError)
        {
            var status = ProxyStatus(error);
            return status switch
            {
                407 => ("your proxy needs a valid user name and password (HTTP 407)", "Check the credentials in HTTPS_PROXY or your system proxy settings."),
                429 => ("your proxy is limiting how many requests you can send (HTTP 429)", "Wait a minute, then try again."),
                null => ("your proxy did not open a connection", CheckNetwork),
                _ => ($"your proxy refused the connection (HTTP {status})", "Ask whoever runs the proxy to allow this host."),
            };
        }

        return error.HttpRequestError == HttpRequestError.NameResolutionError
            ? ("a host name could not be found", "Check your network, VPN, DNS and proxy settings.")
            : (WithoutCredentials(error.HttpRequestError == HttpRequestError.SecureConnectionError && error.InnerException is { } cause ? cause.Message : error.Message).TrimEnd('.'), CheckNetwork);
    }

    public static bool IsRejectedCertificate(HttpRequestException error) => Rejected(error) is not null;

    /// <summary>The status a proxy answered with when it refused to open a connection, or null.</summary>
    public static int? ProxyStatus(HttpRequestException error) =>
        error.HttpRequestError != HttpRequestError.ProxyTunnelError ? null
        : error.StatusCode is { } code ? (int)code
        : LastStatus().Match(error.Message) is { Success: true } match ? int.Parse(match.Groups[1].ValueSpan, System.Globalization.CultureInfo.InvariantCulture) : null;

    private static CertificateRejectedException? Rejected(Exception error)
    {
        for (Exception? inner = error; inner is not null; inner = inner.InnerException)
        {
            if (inner is CertificateRejectedException rejected)
            {
                return rejected;
            }
        }

        return null;
    }

    /// <summary>Removes "user:password@" from any address in the text.</summary>
    public static string WithoutCredentials(string text) => UserInfo().Replace(text, "://");

    [GeneratedRegex(@"://[^\s/'""]*@")]
    private static partial Regex UserInfo();

    [GeneratedRegex(@"\b([1-5][0-9]{2})\b(?!.*\b[1-5][0-9]{2}\b)", RegexOptions.Singleline)]
    private static partial Regex LastStatus();
}
