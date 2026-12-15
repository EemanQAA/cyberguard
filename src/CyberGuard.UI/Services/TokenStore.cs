namespace CyberGuard.UI.Services;

/// <summary>
/// Where the refresh token lives on this client (Table 13). The browser host keeps nothing
/// itself: the API stores the refresh token in an HttpOnly cookie that JavaScript cannot
/// read. The MAUI host implements this with SecureStorage.
/// </summary>
public interface IRefreshTokenStore
{
    /// <summary>True for native hosts: they send "X-Client: native" and store the token themselves.</summary>
    bool IsNative { get; }
    Task<string?> GetAsync();
    Task SetAsync(string? token);
}

/// <summary>Browser host: the refresh token is in an HttpOnly cookie, never visible here.</summary>
public sealed class CookieRefreshTokenStore : IRefreshTokenStore
{
    public bool IsNative => false;
    public Task<string?> GetAsync() => Task.FromResult<string?>(null);
    public Task SetAsync(string? token) => Task.CompletedTask;
}

/// <summary>Settings that differ between the web and MAUI hosts.</summary>
public sealed class ClientOptions
{
    public string HostName { get; set; } = "Web";
}
