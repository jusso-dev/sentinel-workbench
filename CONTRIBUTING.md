# Contributing

Bug reports, fixes and documentation changes are welcome. For a new feature or a large change, please open an issue first so we can agree on the approach before you write the code.

Found a security problem? Follow the [security policy](SECURITY.md) and do not open a public issue with the details.

## Report a bug

[Open an issue](https://github.com/jusso-dev/sentinel-workbench/issues/new) with:

- the version (`sentinel-workbench --version`) and your operating system
- the command you ran and what you expected
- the full error text, including the request ID if there is one

**Remove tenant data first.** That includes tenant, subscription and workspace IDs, user names, IP addresses, incident details and query results. Never include tokens or secrets.

## Set up

You need the [.NET 11 SDK](https://dotnet.microsoft.com/download/dotnet/11.0). You do not need a Microsoft tenant.

```bash
git clone https://github.com/jusso-dev/sentinel-workbench.git
cd sentinel-workbench
dotnet build SentinelWorkbench.slnx
dotnet run --project tests/SentinelWorkbench.Tests
```

To run one group of tests:

```bash
dotnet run --project tests/SentinelWorkbench.Tests -- -class SentinelWorkbench.Tests.KqlTests
```

The web page has tests of its own. They need Node 20 or later and Chrome, and no packages:

```bash
node --test tests/browser/workbench.test.mjs
```

They use the last build of the program. Set `WORKBENCH` to the path of a compiled one to test that instead, and `CHROME` if Chrome is not found.

To try your change by hand, use the [mock tenant](README.md#try-it-without-a-tenant). It holds invented data and keeps any changes you make until you stop it. The README also covers the [Native AOT toolchain](README.md#build-from-source) and the [code layout](README.md#code-layout).

## Rules for changes

These keep the tool small, quick to start and easy to audit:

- **No Azure or Microsoft Graph SDKs.** Use `HttpClient` and `System.Text.Json`. Please raise an issue before adding any other package.
- **No warnings.** The build treats warnings as errors, including trimming and Native AOT warnings.
- **Name the permission.** Every API call uses an entry in [`ApiOperation.cs`](src/SentinelWorkbench.Core/Http/ApiOperation.cs), so that a refusal can be explained.
- **Link the source.** If a change depends on how a Microsoft API behaves, link the Microsoft page in the pull request.
- **Keep unknown fields.** Rules are read, changed and written back as JSON, so properties this tool does not know about must survive.
- **Ask before changing a tenant.** Commands that write must ask first, or need `--yes` when there is no terminal.
- **Show tenant data as text.** Do not insert it into the page as HTML, and use `Text.Printable` before writing it to the terminal.
- **Use invented data.** Tests, examples and screenshots must not contain anything from a real tenant.

## Pull requests

1. Keep each pull request to one change.
2. Add a test that fails without your change.
3. Run the full test suite, and the browser tests if you changed the web page.
4. If you changed a command, the web workbench or JSON handling, also check the compiled program:

   ```bash
   dotnet publish src/SentinelWorkbench.Cli -c Release -r osx-arm64 -o out
   scripts/smoke-test.sh out/sentinel-workbench
   ```

   Use `linux-x64`, `linux-arm64`, `osx-x64` or `win-x64` for other systems.
5. Update the README or `docs/` if behaviour changed.

CI runs the tests on Linux, Windows and macOS, and builds and checks the compiled program on each. The browser tests run on Linux.

Write documentation in plain Australian English. Say what something does, and say what it cannot do.

By contributing, you agree that your work is released under the [MIT licence](LICENSE).
