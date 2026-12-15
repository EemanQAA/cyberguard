using CyberGuard.UI.Services;
using Microsoft.Extensions.Logging;

namespace CyberGuard.Maui;

public static class MauiProgram
{
    /// <summary>
    /// API address used by the app. Windows talks to the API on the same PC; the Android
    /// emulator reaches the PC through 10.0.2.2. Change it (or set it in Preferences under
    /// "ApiBaseUrl") to point at a deployed API.
    /// </summary>
    public static string DefaultApiBaseUrl =>
        DeviceInfo.Platform == DevicePlatform.Android ? "http://10.0.2.2:5042/" : "https://localhost:7291/";

    public static MauiApp CreateMauiApp()
    {
        var builder = MauiApp.CreateBuilder();
        builder
            .UseMauiApp<App>()
            .ConfigureFonts(fonts => fonts.AddFont("OpenSans-Regular.ttf", "OpenSansRegular"));

        builder.Services.AddMauiBlazorWebView();

        var apiBase = Preferences.Default.Get("ApiBaseUrl", DefaultApiBaseUrl);
        builder.Services.AddSingleton(new ClientOptions { HostName = "MAUI" });
        builder.Services.AddSingleton<IRefreshTokenStore, SecureStorageRefreshTokenStore>();
        builder.Services.AddCyberGuardUi(new Uri(apiBase), () =>
        {
            var handler = new HttpClientHandler();
#if DEBUG
            // Accept the ASP.NET Core development certificate on localhost only.
            handler.ServerCertificateCustomValidationCallback = (request, cert, chain, errors) =>
                errors == System.Net.Security.SslPolicyErrors.None || request.RequestUri?.IsLoopback == true;
#endif
            return handler;
        });

#if DEBUG
        builder.Services.AddBlazorWebViewDeveloperTools();
        builder.Logging.AddDebug();
#endif

        return builder.Build();
    }
}

/// <summary>Native host: the refresh token is kept in the OS secure store (Keychain / Keystore / DPAPI) - Table 13.</summary>
public sealed class SecureStorageRefreshTokenStore : IRefreshTokenStore
{
    private const string Key = "cyberguard_refresh_token";

    public bool IsNative => true;

    public async Task<string?> GetAsync()
    {
        try
        {
            return await SecureStorage.Default.GetAsync(Key);
        }
        catch (Exception)
        {
            return null;
        }
    }

    public async Task SetAsync(string? token)
    {
        if (string.IsNullOrEmpty(token))
        {
            SecureStorage.Default.Remove(Key);
            return;
        }

        await SecureStorage.Default.SetAsync(Key, token);
    }
}
