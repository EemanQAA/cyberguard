using Microsoft.Extensions.DependencyInjection;

namespace CyberGuard.UI.Services;

public static class ServiceCollectionExtensions
{
    /// <summary>Registers the client services shared by the web and MAUI hosts.</summary>
    public static IServiceCollection AddCyberGuardUi(this IServiceCollection services, Uri apiBaseAddress,
        Func<HttpMessageHandler>? primaryHandler = null)
    {
        services.AddSingleton<AuthSession>();
        services.AddSingleton<ToastService>();
        services.AddSingleton<PasswordWordlistCache>();
        services.AddTransient<AuthHeaderHandler>();
        services.AddTransient<ClientKindHandler>();

        var auth = services.AddHttpClient(AuthSession.AuthClientName, c => c.BaseAddress = apiBaseAddress)
            .AddHttpMessageHandler<ClientKindHandler>();
        var api = services.AddHttpClient(ApiClient.ClientName, c => c.BaseAddress = apiBaseAddress)
            .AddHttpMessageHandler<ClientKindHandler>()
            .AddHttpMessageHandler<AuthHeaderHandler>();

        if (primaryHandler is not null)
        {
            auth.ConfigurePrimaryHttpMessageHandler(primaryHandler);
            api.ConfigurePrimaryHttpMessageHandler(primaryHandler);
        }

        services.AddSingleton<ApiClient>();
        return services;
    }
}

/// <summary>The user's wordlist, downloaded once per session for the on-device password checker (UC-04 step 1).</summary>
public sealed class PasswordWordlistCache
{
    private readonly ApiClient _api;
    private List<string>? _words;

    public PasswordWordlistCache(ApiClient api) => _api = api;

    public async Task<(IReadOnlyList<string> Words, bool Failed)> GetAsync()
    {
        if (_words is not null) return (_words, false);
        try
        {
            _words = await _api.GetWordlistWordsAsync();
            return (_words, false);
        }
        catch (Exception)
        {
            return (Array.Empty<string>(), true); // 1a: run with the common list only and show a warning
        }
    }

    public void Invalidate() => _words = null;
}
