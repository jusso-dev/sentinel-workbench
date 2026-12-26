using System.ComponentModel;
using System.Diagnostics;

namespace SentinelWorkbench.Cli;

internal static class Browser
{
    /// <summary>Opens a link in the default browser. Returns false if there is none, so the caller can print the link.</summary>
    public static bool Open(string url)
    {
        try
        {
            if (OperatingSystem.IsWindows())
            {
                Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
                return true;
            }

            if (OperatingSystem.IsLinux() && Environment.GetEnvironmentVariable("DISPLAY") is null && Environment.GetEnvironmentVariable("WAYLAND_DISPLAY") is null)
            {
                return false;
            }

            using var process = Process.Start(new ProcessStartInfo(OperatingSystem.IsMacOS() ? "/usr/bin/open" : "xdg-open", [url]) { RedirectStandardError = true });
            return process is not null;
        }
        catch (Exception ex) when (ex is Win32Exception or FileNotFoundException)
        {
            return false;
        }
    }
}
