using System.ComponentModel;
using System.Diagnostics;

namespace SentinelWorkbench.Auth;

public sealed record ProcessResult(int ExitCode, byte[] Output, string Error)
{
    /// <summary>The exit code of a program that was stopped because it took too long. <see cref="Error"/> says so.</summary>
    public const int TimedOut = -1;

    public string OutputText => System.Text.Encoding.UTF8.GetString(Output);
}

public interface IProcessRunner
{
    /// <summary>Runs a program without a shell. Returns null when the program is not installed.</summary>
    Task<ProcessResult?> RunAsync(string program, IReadOnlyList<string> arguments, string? workingDirectory, TimeSpan timeout, CancellationToken cancellationToken);
}

public sealed class ProcessRunner : IProcessRunner
{
    public async Task<ProcessResult?> RunAsync(string program, IReadOnlyList<string> arguments, string? workingDirectory, TimeSpan timeout, CancellationToken cancellationToken)
    {
        if (Resolve(program) is not { } path)
        {
            return null;
        }

        var start = new ProcessStartInfo(path)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = true,
            UseShellExecute = false,
            WorkingDirectory = workingDirectory ?? "",
        };
        foreach (var argument in arguments)
        {
            start.ArgumentList.Add(argument);
        }

        using var process = new Process { StartInfo = start };
        try
        {
            process.Start();
        }
        catch (Win32Exception)
        {
            return null;
        }

        process.StandardInput.Close();
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(timeout);
        try
        {
            using var output = new MemoryStream();
            var copy = process.StandardOutput.BaseStream.CopyToAsync(output, deadline.Token);
            var error = process.StandardError.ReadToEndAsync(deadline.Token);
            await copy;
            var errorText = await error;
            await process.WaitForExitAsync(deadline.Token);
            return new ProcessResult(process.ExitCode, output.ToArray(), errorText);
        }
        catch (OperationCanceledException)
        {
            process.Kill(entireProcessTree: true);
            cancellationToken.ThrowIfCancellationRequested();
            return new ProcessResult(ProcessResult.TimedOut, [], $"{program} did not finish within {timeout.TotalSeconds:0} seconds.");
        }
    }

    /// <summary>Looks on PATH only, never in the current directory, so a repository cannot plant its own "az" or "git".</summary>
    private static string? Resolve(string program)
    {
        string[] extensions = OperatingSystem.IsWindows() ? [".exe", ".cmd"] : [""];
        foreach (var directory in (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator))
        {
            if (!Path.IsPathFullyQualified(directory))
            {
                continue;
            }

            foreach (var extension in extensions)
            {
                var candidate = Path.Combine(directory, program + extension);
                if (File.Exists(candidate))
                {
                    return candidate;
                }
            }
        }

        return null;
    }
}
