using CyberGuard.Application.Abstractions;
using CyberGuard.Application.Features.Ai;
using CyberGuard.Application.Features.Alerts;
using CyberGuard.Application.Features.Dashboard;
using CyberGuard.Application.Features.History;
using CyberGuard.Application.Features.PasswordChecks;
using CyberGuard.Application.Features.PiiScans;
using CyberGuard.Application.Features.Reports;
using CyberGuard.Application.Features.UrlScans;
using CyberGuard.Application.Features.Wordlist;
using CyberGuard.Infrastructure.Ai;
using CyberGuard.Infrastructure.Background;
using CyberGuard.Infrastructure.GeoLocation;
using CyberGuard.Infrastructure.Identity;
using CyberGuard.Infrastructure.MachineLearning;
using CyberGuard.Infrastructure.Network;
using CyberGuard.Infrastructure.Persistence;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Polly;
using Polly.Extensions.Http;

namespace CyberGuard.Infrastructure;

public static class DependencyInjection
{
    public static IServiceCollection AddInfrastructure(this IServiceCollection services, IConfiguration configuration)
    {
        var connectionString = configuration.GetConnectionString("Default");
        if (string.IsNullOrWhiteSpace(connectionString))
        {
            throw new InvalidOperationException("Missing ConnectionStrings:Default. Set it via appsettings, an environment variable, or dotnet user-secrets.");
        }

        // Pooled contexts + a small Npgsql pool keep the API inside the Supabase free-tier connection limit (Section 6.4).
        services.AddDbContextPool<AppDbContext>(options => options.UseNpgsql(connectionString, npgsql => npgsql.EnableRetryOnFailure(3)), poolSize: 64);
        services.AddScoped<IApplicationDbContext>(sp => sp.GetRequiredService<AppDbContext>());

        services.AddIdentityCore<ApplicationUser>(options =>
            {
                options.Password.RequiredLength = 10;
                options.Password.RequireUppercase = true;
                options.Password.RequireLowercase = true;
                options.Password.RequireDigit = true;
                options.Password.RequireNonAlphanumeric = false;
                options.User.RequireUniqueEmail = true;
                options.Lockout.AllowedForNewUsers = true;
                options.Lockout.MaxFailedAccessAttempts = 5;               // US-02
                options.Lockout.DefaultLockoutTimeSpan = TimeSpan.FromMinutes(15);
            })
            .AddRoles<IdentityRole<Guid>>()
            .AddEntityFrameworkStores<AppDbContext>()
            .AddDefaultTokenProviders();

        services.Configure<JwtOptions>(configuration.GetSection(JwtOptions.SectionName));
        services.AddSingleton<IJwtTokenService, JwtTokenService>();
        services.AddScoped<IAuthService, AuthService>();

        services.AddMemoryCache();
        services.AddSingleton<IDnsResolver, CachedDnsResolver>();

        // Geolocation: retry 2x with jitter, circuit breaker (5 failures -> open 30 s), 3 s timeout (NFR-06).
        services.AddHttpClient<IpWhoIsGeoService>(client =>
            {
                client.BaseAddress = new Uri("https://ipwho.is");
                client.Timeout = TimeSpan.FromSeconds(4);
                client.DefaultRequestHeaders.UserAgent.ParseAdd("CyberGuard/1.0 (student project)");
            })
            .AddPolicyHandler(GetRetryPolicy())
            .AddPolicyHandler(GetCircuitBreakerPolicy())
            .AddPolicyHandler(Policy.TimeoutAsync<HttpResponseMessage>(TimeSpan.FromSeconds(3)));

        services.AddScoped<IGeoLocationService>(sp =>
            new CachedGeoLocationService(sp.GetRequiredService<IpWhoIsGeoService>(), sp.GetRequiredService<IMemoryCache>()));

        // ML model: loaded once (singleton). Missing file -> HeuristicOnlyModel (rules only).
        services.Configure<ModelOptions>(configuration.GetSection(ModelOptions.SectionName));
        services.Configure<ScoringOptions>(configuration.GetSection(ScoringOptions.SectionName));
        services.AddSingleton<IPhishingModel>(sp =>
        {
            var options = sp.GetRequiredService<IOptions<ModelOptions>>().Value;
            var logger = sp.GetRequiredService<ILoggerFactory>().CreateLogger("CyberGuard.MachineLearning");
            if (!options.Enabled) return new HeuristicOnlyModel("disabled in configuration");

            var onnx = Path.IsPathRooted(options.OnnxPath) ? options.OnnxPath : Path.Combine(AppContext.BaseDirectory, options.OnnxPath);
            var meta = Path.IsPathRooted(options.MetadataPath) ? options.MetadataPath : Path.Combine(AppContext.BaseDirectory, options.MetadataPath);
            try
            {
                var model = new OnnxPhishingModel(onnx, meta);
                logger.LogInformation("Loaded phishing model {Version} from {Path}", model.Version, onnx);
                return model;
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "Phishing model could not be loaded from {Path}; using rules only", onnx);
                return new HeuristicOnlyModel(ex.Message);
            }
        });

        // AI assistant (optional). Ai:Provider = "Groq" or "Gemini"; when it is empty, Groq is used
        // if Groq:ApiKey is set, otherwise Gemini. Without any key the AI endpoints answer 503 and
        // the UI hides the AI buttons.
        services.Configure<GeminiOptions>(configuration.GetSection(GeminiOptions.SectionName));
        services.Configure<GroqOptions>(configuration.GetSection(GroqOptions.SectionName));
        var transientRetry = HttpPolicyExtensions.HandleTransientHttpError().WaitAndRetryAsync(1, _ => TimeSpan.FromSeconds(1));

        services.AddHttpClient<GeminiAssistant>((sp, client) =>
            {
                var opt = sp.GetRequiredService<IOptions<GeminiOptions>>().Value;
                client.BaseAddress = new Uri(opt.BaseUrl.EndsWith('/') ? opt.BaseUrl : opt.BaseUrl + "/");
                client.Timeout = TimeSpan.FromSeconds(30);
            })
            .AddPolicyHandler(transientRetry);

        services.AddHttpClient<GroqAssistant>((sp, client) =>
            {
                var opt = sp.GetRequiredService<IOptions<GroqOptions>>().Value;
                client.BaseAddress = new Uri(opt.BaseUrl.EndsWith('/') ? opt.BaseUrl : opt.BaseUrl + "/");
                client.Timeout = TimeSpan.FromSeconds(30);
            })
            .AddPolicyHandler(transientRetry);

        var provider = configuration["Ai:Provider"]?.Trim();
        if (string.IsNullOrEmpty(provider))
        {
            provider = string.IsNullOrWhiteSpace(configuration["Groq:ApiKey"]) ? "Gemini" : "Groq";
        }

        if (provider.Equals("Groq", StringComparison.OrdinalIgnoreCase))
        {
            services.AddTransient<IAiAssistant>(sp => sp.GetRequiredService<GroqAssistant>());
        }
        else
        {
            services.AddTransient<IAiAssistant>(sp => sp.GetRequiredService<GeminiAssistant>());
        }

        services.AddScoped<IAlertService, AlertService>();
        services.AddScoped<IPasswordCheckService, PasswordCheckService>();
        services.AddScoped<IUrlScanService, UrlScanService>();
        services.AddScoped<IPiiScanService, PiiScanService>();
        services.AddScoped<ISavedReportService, SavedReportService>();
        services.AddScoped<IWordlistService, WordlistService>();
        services.AddScoped<IHistoryService, HistoryService>();
        services.AddScoped<IDashboardService, DashboardService>();
        services.AddScoped<IAiExplainService, AiExplainService>();

        services.AddHostedService<RefreshTokenCleanupService>();

        return services;
    }

    private static IAsyncPolicy<HttpResponseMessage> GetRetryPolicy() =>
        HttpPolicyExtensions
            .HandleTransientHttpError()
            .WaitAndRetryAsync(2, attempt => TimeSpan.FromMilliseconds(200 * Math.Pow(2, attempt) + Random.Shared.Next(0, 100)));

    private static IAsyncPolicy<HttpResponseMessage> GetCircuitBreakerPolicy() =>
        HttpPolicyExtensions
            .HandleTransientHttpError()
            .CircuitBreakerAsync(5, TimeSpan.FromSeconds(30));
}
