using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using CyberGuard.UI.Models;

namespace CyberGuard.UI.Services;

/// <summary>Typed client for the CyberGuard REST API (design doc Table 21).</summary>
public sealed class ApiClient
{
    public const string ClientName = "CyberGuard.Api";

    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly IHttpClientFactory _factory;

    public ApiClient(IHttpClientFactory factory) => _factory = factory;

    private HttpClient Http => _factory.CreateClient(ClientName);

    // ---- Users ---------------------------------------------------------------
    public Task<UserProfile> GetProfileAsync() => GetAsync<UserProfile>("api/v1/users/me");
    public Task<UserProfile> UpdateProfileAsync(UpdateProfileRequest r) => SendAsync<UserProfile>(HttpMethod.Put, "api/v1/users/me", r);
    public Task ChangePasswordAsync(ChangePasswordRequest r) => SendAsync(HttpMethod.Post, "api/v1/users/me/password", r);
    public Task DeleteAccountAsync(DeleteAccountRequest r) => SendAsync(HttpMethod.Delete, "api/v1/users/me", r);

    // ---- Dashboard / history ----------------------------------------------------
    public Task<Dashboard> GetDashboardAsync() => GetAsync<Dashboard>("api/v1/dashboard");

    public Task<PagedResult<HistoryItem>> GetHistoryAsync(string? type, DateTime? from, DateTime? to, string? risk, int page) =>
        GetAsync<PagedResult<HistoryItem>>("api/v1/history" + HistoryQuery(type, from, to, risk) + $"&page={page}&pageSize=20");

    public string HistoryExportUrl(string? type, DateTime? from, DateTime? to, string? risk) =>
        "api/v1/history/export" + HistoryQuery(type, from, to, risk);

    public async Task<byte[]> DownloadAsync(string relativeUrl)
    {
        var response = await Http.GetAsync(relativeUrl);
        await EnsureSuccessAsync(response);
        return await response.Content.ReadAsByteArrayAsync();
    }

    private static string HistoryQuery(string? type, DateTime? from, DateTime? to, string? risk)
    {
        var q = new List<string> { "x=1" };
        if (!string.IsNullOrEmpty(type)) q.Add("type=" + type);
        if (!string.IsNullOrEmpty(risk)) q.Add("risk=" + risk);
        if (from is not null) q.Add("from=" + Uri.EscapeDataString(new DateTimeOffset(from.Value.Date, TimeSpan.Zero).ToString("o")));
        if (to is not null) q.Add("to=" + Uri.EscapeDataString(new DateTimeOffset(to.Value.Date.AddDays(1).AddTicks(-1), TimeSpan.Zero).ToString("o")));
        return "?" + string.Join('&', q);
    }

    // ---- Password checks ------------------------------------------------------
    public Task<PasswordCheck> SavePasswordCheckAsync(SavePasswordCheckRequest r) => SendAsync<PasswordCheck>(HttpMethod.Post, "api/v1/password-checks", r);
    public Task<PagedResult<PasswordCheck>> GetPasswordChecksAsync(int page = 1) => GetAsync<PagedResult<PasswordCheck>>($"api/v1/password-checks?page={page}&pageSize=10");
    public Task<PasswordCheck> GetPasswordCheckAsync(Guid id) => GetAsync<PasswordCheck>($"api/v1/password-checks/{id}");
    public Task DeletePasswordCheckAsync(Guid id) => SendAsync(HttpMethod.Delete, $"api/v1/password-checks/{id}");

    // ---- Wordlist ------------------------------------------------------------
    public Task<List<WordlistEntry>> GetWordlistAsync(string? search, string? category) =>
        GetAsync<List<WordlistEntry>>($"api/v1/wordlist?search={Uri.EscapeDataString(search ?? "")}&category={Uri.EscapeDataString(category ?? "")}");
    public Task<List<string>> GetWordlistCategoriesAsync() => GetAsync<List<string>>("api/v1/wordlist/categories");
    public Task<List<string>> GetWordlistWordsAsync() => GetAsync<List<string>>("api/v1/wordlist/words");
    public Task<WordlistEntry> AddWordAsync(WordlistEntryRequest r) => SendAsync<WordlistEntry>(HttpMethod.Post, "api/v1/wordlist", r);
    public Task<WordlistEntry> UpdateWordAsync(Guid id, WordlistEntryRequest r) => SendAsync<WordlistEntry>(HttpMethod.Put, $"api/v1/wordlist/{id}", r);
    public Task DeleteWordAsync(Guid id) => SendAsync(HttpMethod.Delete, $"api/v1/wordlist/{id}");

    // ---- URL scans -----------------------------------------------------------
    public Task<UrlScan> ScanUrlAsync(string url) => SendAsync<UrlScan>(HttpMethod.Post, "api/v1/url-scans", new ScanUrlRequest(url));
    public Task<PagedResult<UrlScanListItem>> GetUrlScansAsync(int page = 1) => GetAsync<PagedResult<UrlScanListItem>>($"api/v1/url-scans?page={page}&pageSize=10");
    public Task<UrlScan> GetUrlScanAsync(Guid id) => GetAsync<UrlScan>($"api/v1/url-scans/{id}");
    public Task SetVerdictAsync(Guid id, string verdict) => SendAsync(HttpMethod.Patch, $"api/v1/url-scans/{id}/verdict", new SetVerdictRequest(verdict));
    public Task DeleteUrlScanAsync(Guid id) => SendAsync(HttpMethod.Delete, $"api/v1/url-scans/{id}");
    public Task<ModelInfo> GetModelInfoAsync() => GetAsync<ModelInfo>("api/v1/model/info");

    // ---- PII scans -----------------------------------------------------------
    public Task<PiiScan> ScanTextAsync(string text, string? label) => SendAsync<PiiScan>(HttpMethod.Post, "api/v1/pii-scans", new ScanTextRequest(text, label));
    public Task<PagedResult<PiiScanListItem>> GetPiiScansAsync(int page = 1) => GetAsync<PagedResult<PiiScanListItem>>($"api/v1/pii-scans?page={page}&pageSize=10");
    public Task<PiiScan> GetPiiScanAsync(Guid id) => GetAsync<PiiScan>($"api/v1/pii-scans/{id}");
    public Task DeletePiiScanAsync(Guid id) => SendAsync(HttpMethod.Delete, $"api/v1/pii-scans/{id}");

    // ---- Saved reports ---------------------------------------------------------
    public Task<List<SavedReport>> GetReportsAsync(string? type, string? search) =>
        GetAsync<List<SavedReport>>($"api/v1/reports?type={Uri.EscapeDataString(type ?? "")}&search={Uri.EscapeDataString(search ?? "")}");
    public Task<SavedReport> SaveReportAsync(BookmarkReportRequest r) => SendAsync<SavedReport>(HttpMethod.Post, "api/v1/reports", r);
    public Task<SavedReport> UpdateReportAsync(Guid id, UpdateReportRequest r) => SendAsync<SavedReport>(HttpMethod.Patch, $"api/v1/reports/{id}", r);
    public Task DeleteReportAsync(Guid id) => SendAsync(HttpMethod.Delete, $"api/v1/reports/{id}");

    // ---- Alerts ----------------------------------------------------------------
    public Task<List<Alert>> GetAlertsAsync(string? status, string? severity) =>
        GetAsync<List<Alert>>($"api/v1/alerts?{(string.IsNullOrEmpty(status) ? "" : "status=" + status)}&{(string.IsNullOrEmpty(severity) ? "" : "severity=" + severity)}");
    public Task<AlertSummary> GetAlertSummaryAsync() => GetAsync<AlertSummary>("api/v1/alerts/summary");
    public Task SetAlertStatusAsync(Guid id, string status) => SendAsync(HttpMethod.Patch, $"api/v1/alerts/{id}/status", new SetAlertStatusRequest(status));
    public Task MarkAllAlertsReadAsync() => SendAsync(HttpMethod.Post, "api/v1/alerts/mark-all-read");
    public Task DeleteAlertAsync(Guid id) => SendAsync(HttpMethod.Delete, $"api/v1/alerts/{id}");

    // ---- AI ------------------------------------------------------------------
    public Task<AiStatus> GetAiStatusAsync() => GetAsync<AiStatus>("api/v1/ai/status");
    public Task<AiAnswer> ExplainAsync(string type, Guid? id) => SendAsync<AiAnswer>(HttpMethod.Post, "api/v1/ai/explain", new ExplainRequest(type, id));
    public Task<AiAnswer> AskAsync(string question) => SendAsync<AiAnswer>(HttpMethod.Post, "api/v1/ai/ask", new AskRequest(question));

    // ---- plumbing ----------------------------------------------------------------
    private async Task<T> GetAsync<T>(string url)
    {
        var response = await Http.GetAsync(url);
        await EnsureSuccessAsync(response);
        return (await response.Content.ReadFromJsonAsync<T>(Json))!;
    }

    private async Task<T> SendAsync<T>(HttpMethod method, string url, object? body = null)
    {
        var response = await SendRawAsync(method, url, body);
        return (await response.Content.ReadFromJsonAsync<T>(Json))!;
    }

    private async Task SendAsync(HttpMethod method, string url, object? body = null) =>
        (await SendRawAsync(method, url, body)).Dispose();

    private async Task<HttpResponseMessage> SendRawAsync(HttpMethod method, string url, object? body)
    {
        using var request = new HttpRequestMessage(method, url);
        if (body is not null) request.Content = JsonContent.Create(body, options: Json);
        var response = await Http.SendAsync(request);
        await EnsureSuccessAsync(response);
        return response;
    }

    public static async Task EnsureSuccessAsync(HttpResponseMessage response)
    {
        if (response.IsSuccessStatusCode) return;

        var status = (int)response.StatusCode;
        string message = response.StatusCode switch
        {
            HttpStatusCode.Unauthorized => "Your session has ended. Please log in again.",
            HttpStatusCode.Forbidden => "You are not allowed to do that.",
            HttpStatusCode.NotFound => "That item no longer exists.",
            HttpStatusCode.TooManyRequests => "Too many requests. Please wait a moment and try again.",
            _ => $"The server returned an error ({status})."
        };
        IReadOnlyDictionary<string, string[]>? errors = null;

        try
        {
            var problem = await response.Content.ReadFromJsonAsync<ProblemDetailsDto>(Json);
            if (!string.IsNullOrWhiteSpace(problem?.Detail)) message = problem.Detail!;
            if (problem?.Errors is { Count: > 0 } e)
            {
                errors = e;
                message = string.Join(" ", e.Values.SelectMany(v => v));
            }
        }
        catch (Exception ex) when (ex is JsonException or NotSupportedException or InvalidOperationException)
        {
            // body was not ProblemDetails
        }

        throw new ApiException(status, message, errors);
    }
}
