using System.Text.Json.Nodes;
using SentinelWorkbench.Common;

namespace SentinelWorkbench.Auth;

/// <summary>Stores one refresh token in a private file (mode 0600 in a 0700 directory on macOS and Linux).</summary>
public sealed class SessionStore(string directory)
{
    public string FilePath { get; } = Path.Combine(directory, "session.json");

    public static SessionStore Default(Func<string, string?> env)
    {
        var root = env("SENTINEL_WORKBENCH_HOME") is { Length: > 0 } home
            ? home
            : OperatingSystem.IsWindows()
                ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "sentinel-workbench")
                : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".config", "sentinel-workbench");
        return new SessionStore(root);
    }

    public string? Read(string tenantId, string clientId)
    {
        if (!File.Exists(FilePath))
        {
            return null;
        }

        JsonObject session;
        try
        {
            session = JsonNodes.ParseObject(File.ReadAllText(FilePath), "The saved session");
        }
        catch (WorkbenchException)
        {
            return null;
        }

        return session.Str("tenantId") == tenantId && session.Str("clientId") == clientId ? session.Str("refreshToken") : null;
    }

    public void Write(string tenantId, string clientId, string refreshToken)
    {
        var options = new FileStreamOptions { Mode = FileMode.Create, Access = FileAccess.Write };
        if (OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(directory);
        }
        else
        {
            Directory.CreateDirectory(directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        // Write to a fresh file and rename, so the token never lands in a file with looser permissions.
        var temporary = $"{FilePath}.{Guid.NewGuid():N}.tmp";
        using (var writer = new StreamWriter(temporary, options))
        {
            writer.Write(new JsonObject
            {
                ["tenantId"] = tenantId,
                ["clientId"] = clientId,
                ["refreshToken"] = refreshToken,
            }.ToText());
        }

        File.Move(temporary, FilePath, overwrite: true);
    }

    public bool Delete()
    {
        if (!File.Exists(FilePath))
        {
            return false;
        }

        File.Delete(FilePath);
        return true;
    }
}
