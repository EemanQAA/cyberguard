using CyberGuard.Infrastructure.Persistence;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace CyberGuard.IntegrationTests;

/// <summary>
/// Runs the real API in memory against a real PostgreSQL database. The connection string
/// comes from CYBERGUARD_TEST_DB (CI starts a postgres service container). Tests are
/// skipped when it is not set, so "dotnet test" still works on a laptop without Postgres.
/// </summary>
public sealed class ApiFactory : WebApplicationFactory<Program>
{
    public static readonly string? ConnectionString = Environment.GetEnvironmentVariable("CYBERGUARD_TEST_DB");

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Testing");
        // UseSetting (not ConfigureAppConfiguration) so the values exist while Program.cs
        // registers services with minimal hosting.
        builder.UseSetting("ConnectionStrings:Default", ConnectionString ?? "Host=localhost;Database=unused");
        builder.UseSetting("Jwt:SigningKey", "integration-tests-signing-key-0123456789-abcdef");
        builder.UseSetting("Database:MigrateOnStartup", "true");
        builder.UseSetting("HttpsRedirection", "false");
        builder.UseSetting("RateLimits:AuthPerMinute", "1000"); // every test client shares one IP
    }

    public HttpClient CreateNativeClient()
    {
        var client = CreateClient();
        client.DefaultRequestHeaders.Add("X-Client", "native");
        return client;
    }

    public async Task<T> WithDbAsync<T>(Func<AppDbContext, Task<T>> action)
    {
        using var scope = Services.CreateScope();
        return await action(scope.ServiceProvider.GetRequiredService<AppDbContext>());
    }
}

public sealed class RequiresDatabaseFact : FactAttribute
{
    public RequiresDatabaseFact()
    {
        if (string.IsNullOrEmpty(ApiFactory.ConnectionString)) Skip = "Set CYBERGUARD_TEST_DB to run integration tests.";
    }
}
