using SentinelWorkbench.MockTenant;

// Run by hand with: dotnet run --project tests/SentinelWorkbench.MockTenant -- 5999
await using var tenant = await MockServer.StartAsync(args.Length > 0 ? int.Parse(args[0]) : 5999);
Console.WriteLine($"Mock tenant listening on {tenant.Url}");
await tenant.WaitAsync();
