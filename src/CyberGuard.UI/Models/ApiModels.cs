using System.Text.Json;

namespace CyberGuard.UI.Models;

// Client-side copies of the API contracts. Enums travel as strings (JsonStringEnumConverter
// on the server), so they are strings here; the UI never references the server projects.

public record PagedResult<T>(List<T> Items, int Page, int PageSize, int TotalCount, int TotalPages);

public record ProblemDetailsDto(string? Title, string? Detail, int? Status, Dictionary<string, string[]>? Errors);

// Auth / users
public record RegisterRequest(string Email, string Password, string? DisplayName);
public record LoginRequest(string Email, string Password);
public record AccessTokenResponse(string AccessToken, DateTimeOffset AccessTokenExpiresAt, string? RefreshToken);
public record RefreshRequest(string? RefreshToken);
public record UserProfile(Guid Id, string Email, string DisplayName, DateTimeOffset CreatedAt);
public record UpdateProfileRequest(string? DisplayName, string? Email, string? CurrentPassword);
public record ChangePasswordRequest(string CurrentPassword, string NewPassword);
public record DeleteAccountRequest(string Password);

// Password checks
public record SavePasswordCheckRequest(
    double EntropyBits, int Score, string Rating, string LengthBucket, bool MatchedCommonOrWordlist,
    bool HasMinLength, bool HasUpperAndLower, bool HasDigit, bool HasSymbol, bool NoRepeatedPatterns);

public record PasswordCheck(
    Guid Id, double EntropyBits, int Score, string Rating, string LengthBucket, bool MatchedCommonOrWordlist,
    bool HasMinLength, bool HasUpperAndLower, bool HasDigit, bool HasSymbol, bool NoRepeatedPatterns, DateTimeOffset CheckedAt);

// Wordlist
public record WordlistEntry(Guid Id, string Word, string? Category, DateTimeOffset AddedAt);
public record WordlistEntryRequest(string Word, string? Category);

// URL scans
public record ScanUrlRequest(string Url);
public record UrlScan(
    Guid Id, string Url, int RiskScore, string RiskLabel, int HeuristicScore, double? MlProbability, bool RulesOnly,
    string ModelVersion, List<string> Reasons, string Verdict, string? Ip, string? Country, string? City,
    double? Latitude, double? Longitude, string? Isp, string? Asn, DateTimeOffset ScannedAt);
public record UrlScanListItem(Guid Id, string Url, int RiskScore, string RiskLabel, string Verdict, string? Country, DateTimeOffset ScannedAt);
public record SetVerdictRequest(string Verdict);
public record ModelInfo(string Version, string Algorithm, bool IsAvailable, double? Threshold, double MlWeight, JsonElement Metrics, string? FileSha256);

// PII scans
public record ScanTextRequest(string Text, string? SourceLabel);
public record PiiFinding(string Type, string Masked, int Line, string Severity);
public record PiiScan(Guid Id, string? SourceLabel, int FindingCount, string RiskLevel, int CharacterCount, List<PiiFinding> Findings, DateTimeOffset ScannedAt);
public record PiiScanListItem(Guid Id, string? SourceLabel, int FindingCount, string RiskLevel, DateTimeOffset ScannedAt);

// Saved reports
public record BookmarkReportRequest(Guid? PasswordCheckId, Guid? UrlScanId, Guid? PiiScanId, string Title, string? Note);
public record UpdateReportRequest(string? Title, string? Note);
public record SavedReport(Guid Id, string Type, Guid SourceId, string Title, string? Note, string Summary, string? RiskLabel, DateTimeOffset CreatedAt, DateTimeOffset UpdatedAt);

// Alerts
public record Alert(Guid Id, string Severity, string Message, string Status, string? SourceType, Guid? SourceId, DateTimeOffset CreatedAt);
public record AlertSummary(int New, int Read, int Reviewed, int OpenHigh, int OpenMedium);
public record SetAlertStatusRequest(string Status);

// History / dashboard
public record HistoryItem(string Type, Guid Id, string Summary, string RiskLabel, int? RiskScore, DateTimeOffset When);
public record ScoreComponent(string Name, double Weight, double? Score, string Detail);
public record Dashboard(
    double? Score, string Label, List<ScoreComponent> Components, int PasswordsChecked, int UrlsScanned, int TextsScanned,
    int HighRiskUrls, int OpenAlerts, int ItemsToFix, List<Alert> RecentAlerts, List<HistoryItem> RecentActivity);

// AI
public record ExplainRequest(string Type, Guid? Id);
public record AskRequest(string Question);
public record AiAnswer(string Answer, string Model, bool Cached);
public record AiStatus(bool Enabled, string Model);

/// <summary>Raised by ApiClient for any non-success response, with the server's message.</summary>
public class ApiException : Exception
{
    public ApiException(int status, string message, IReadOnlyDictionary<string, string[]>? errors = null) : base(message)
    {
        Status = status;
        Errors = errors ?? new Dictionary<string, string[]>();
    }

    public int Status { get; }
    public IReadOnlyDictionary<string, string[]> Errors { get; }
}
