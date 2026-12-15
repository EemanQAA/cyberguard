using System.Net.Http.Json;
using CyberGuard.UI.Models;

namespace CyberGuard.UI.Services;

/// <summary>
/// Holds the access token in memory only (not localStorage, so an XSS bug cannot read it
/// later) and refreshes it about 60 s before it expires. A SemaphoreSlim makes parallel
/// requests share one refresh instead of each starting their own (single flight, Table 13).
/// </summary>
public sealed class AuthSession
{
    public const string AuthClientName = "CyberGuard.Auth";

    private readonly IHttpClientFactory _factory;
    private readonly IRefreshTokenStore _store;
    private readonly SemaphoreSlim _refreshLock = new(1, 1);
    private string? _accessToken;
    private DateTimeOffset _expiresAt;
    private bool _initialised;

    public AuthSession(IHttpClientFactory factory, IRefreshTokenStore store)
    {
        _factory = factory;
        _store = store;
    }

    public event Action? Changed;

    public UserProfile? User { get; private set; }
    public bool IsAuthenticated => _accessToken is not null && User is not null;

    /// <summary>Called once at start-up: tries a silent refresh so a returning user stays signed in.</summary>
    public async Task InitialiseAsync()
    {
        if (_initialised) return;
        _initialised = true;
        if (await TryRefreshAsync()) await LoadProfileAsync();
    }

    public async Task LoginAsync(string email, string password)
    {
        var response = await Client().PostAsJsonAsync("api/v1/auth/login", new LoginRequest(email, password));
        await ApiClient.EnsureSuccessAsync(response);
        await AcceptAsync((await response.Content.ReadFromJsonAsync<AccessTokenResponse>(ApiClient.Json))!);
        await LoadProfileAsync();
    }

    public async Task RegisterAsync(string email, string password, string? displayName)
    {
        var response = await Client().PostAsJsonAsync("api/v1/auth/register", new RegisterRequest(email, password, displayName));
        await ApiClient.EnsureSuccessAsync(response);
    }

    public async Task LogoutAsync()
    {
        try
        {
            var body = new RefreshRequest(await _store.GetAsync());
            await Client().PostAsJsonAsync("api/v1/auth/logout", body);
        }
        catch (HttpRequestException)
        {
            // offline: still clear the local session
        }

        await ClearAsync();
    }

    public async Task ClearAsync()
    {
        _accessToken = null;
        User = null;
        await _store.SetAsync(null);
        Changed?.Invoke();
    }

    public void SetUser(UserProfile user)
    {
        User = user;
        Changed?.Invoke();
    }

    /// <summary>Returns a valid access token, refreshing it first when it expires within 60 s.</summary>
    public async Task<string?> GetAccessTokenAsync(bool forceRefresh = false)
    {
        if (!forceRefresh && _accessToken is not null && _expiresAt > DateTimeOffset.UtcNow.AddSeconds(60))
        {
            return _accessToken;
        }

        var before = _accessToken;
        await _refreshLock.WaitAsync();
        try
        {
            // Another caller may have refreshed while we waited.
            if (_accessToken is not null && _accessToken != before && _expiresAt > DateTimeOffset.UtcNow.AddSeconds(60))
            {
                return _accessToken;
            }

            return await RefreshCoreAsync() ? _accessToken : null;
        }
        finally
        {
            _refreshLock.Release();
        }
    }

    private async Task<bool> TryRefreshAsync()
    {
        await _refreshLock.WaitAsync();
        try
        {
            return await RefreshCoreAsync();
        }
        finally
        {
            _refreshLock.Release();
        }
    }

    private async Task<bool> RefreshCoreAsync()
    {
        try
        {
            var stored = await _store.GetAsync();
            if (_store.IsNative && string.IsNullOrEmpty(stored)) return false;

            var response = await Client().PostAsJsonAsync("api/v1/auth/refresh", new RefreshRequest(stored));
            if (!response.IsSuccessStatusCode)
            {
                if (_accessToken is not null || User is not null) await ClearAsync();
                return false;
            }

            await AcceptAsync((await response.Content.ReadFromJsonAsync<AccessTokenResponse>(ApiClient.Json))!);
            return true;
        }
        catch (HttpRequestException)
        {
            return false;
        }
    }

    private async Task AcceptAsync(AccessTokenResponse tokens)
    {
        _accessToken = tokens.AccessToken;
        _expiresAt = tokens.AccessTokenExpiresAt;
        if (_store.IsNative) await _store.SetAsync(tokens.RefreshToken);
    }

    private async Task LoadProfileAsync()
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "api/v1/users/me");
        request.Headers.Authorization = new("Bearer", _accessToken);
        var response = await Client().SendAsync(request);
        if (response.IsSuccessStatusCode)
        {
            User = await response.Content.ReadFromJsonAsync<UserProfile>(ApiClient.Json);
        }

        Changed?.Invoke();
    }

    private HttpClient Client() => _factory.CreateClient(AuthClientName);
}

/// <summary>Adds the bearer token to every API request and retries once after a 401 with a fresh token.</summary>
public sealed class AuthHeaderHandler : DelegatingHandler
{
    private readonly AuthSession _session;

    public AuthHeaderHandler(AuthSession session) => _session = session;

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var token = await _session.GetAccessTokenAsync();
        if (token is not null) request.Headers.Authorization = new("Bearer", token);

        var response = await base.SendAsync(request, cancellationToken);
        if (response.StatusCode != System.Net.HttpStatusCode.Unauthorized || request.Content is StreamContent)
        {
            return response;
        }

        // Access token expired during use (UC-02 3a): refresh once, then retry.
        token = await _session.GetAccessTokenAsync(forceRefresh: true);
        if (token is null) return response;

        response.Dispose();
        var retry = await CloneAsync(request);
        retry.Headers.Authorization = new("Bearer", token);
        return await base.SendAsync(retry, cancellationToken);
    }

    private static async Task<HttpRequestMessage> CloneAsync(HttpRequestMessage request)
    {
        var clone = new HttpRequestMessage(request.Method, request.RequestUri);
        if (request.Content is not null)
        {
            var bytes = await request.Content.ReadAsByteArrayAsync();
            clone.Content = new ByteArrayContent(bytes);
            foreach (var h in request.Content.Headers) clone.Content.Headers.TryAddWithoutValidation(h.Key, h.Value);
        }

        foreach (var h in request.Headers) clone.Headers.TryAddWithoutValidation(h.Key, h.Value);
        return clone;
    }
}

/// <summary>Adds "X-Client: native" for the MAUI host so the API returns the refresh token in the body.</summary>
public sealed class ClientKindHandler : DelegatingHandler
{
    private readonly IRefreshTokenStore _store;

    public ClientKindHandler(IRefreshTokenStore store) => _store = store;

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        if (_store.IsNative) request.Headers.TryAddWithoutValidation("X-Client", "native");
        return base.SendAsync(request, cancellationToken);
    }
}
