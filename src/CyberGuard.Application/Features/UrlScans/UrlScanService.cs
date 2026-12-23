using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CyberGuard.Application.Abstractions;
using CyberGuard.Application.Common;
using CyberGuard.Application.Features.Alerts;
using CyberGuard.Domain.Engines;
using CyberGuard.Domain.Entities;
using CyberGuard.Domain.Enums;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace CyberGuard.Application.Features.UrlScans;

public record ScanUrlRequest(string Url);

public record UrlScanDto(
    Guid Id,
    string Url,
    int RiskScore,
    string RiskLabel,
    int HeuristicScore,
    double? MlProbability,
    bool RulesOnly,
    string ModelVersion,
    IReadOnlyList<string> Reasons,
    UrlVerdict Verdict,
    string? Ip,
    string? Country,
    string? City,
    double? Latitude,
    double? Longitude,
    string? Isp,
    string? Asn,
    DateTimeOffset ScannedAt);

public record UrlScanListItemDto(Guid Id, string Url, int RiskScore, string RiskLabel, UrlVerdict Verdict, string? Country, DateTimeOffset ScannedAt);

public record ModelInfoDto(string Version, string Algorithm, bool IsAvailable, double? Threshold, double MlWeight, JsonElement Metrics, string? FileSha256);

public interface IUrlScanService
{
    Task<UrlScanDto> ScanAsync(Guid userId, ScanUrlRequest request, CancellationToken ct = default);
    Task<PagedResult<UrlScanListItemDto>> ListAsync(Guid userId, int page, int pageSize, CancellationToken ct = default);
    Task<UrlScanDto?> GetAsync(Guid userId, Guid id, CancellationToken ct = default);
    Task<bool> SetVerdictAsync(Guid userId, Guid id, UrlVerdict verdict, CancellationToken ct = default);
    Task<bool> DeleteAsync(Guid userId, Guid id, CancellationToken ct = default);
    ModelInfoDto GetModelInfo();
}

/// <summary>
/// UC-05 Scan URL for phishing. Heuristic rules (Domain) and the ML model run while DNS and
/// geolocation are looked up in parallel, then the hybrid score is
/// risk = min(100, round(0.6 x 100p + 0.4 x H) + B) (design doc 9.7), where B = 10 when the
/// imitated brand and the hosting country do not match. If the model is unavailable,
/// risk = H and the report says "rules only". The URL itself is never requested.
/// </summary>
public class UrlScanService : IUrlScanService
{
    public const int MaxUrlLength = 2048;

    private readonly IApplicationDbContext _db;
    private readonly IGeoLocationService _geo;
    private readonly IDnsResolver _dns;
    private readonly IPhishingModel _model;
    private readonly IAlertService _alerts;
    private readonly IMemoryCache _cache;
    private readonly ScoringOptions _scoring;
    private readonly ILogger<UrlScanService> _logger;

    public UrlScanService(
        IApplicationDbContext db,
        IGeoLocationService geo,
        IDnsResolver dns,
        IPhishingModel model,
        IAlertService alerts,
        IMemoryCache cache,
        IOptions<ScoringOptions> scoring,
        ILogger<UrlScanService> logger)
    {
        _db = db;
        _geo = geo;
        _dns = dns;
        _model = model;
        _alerts = alerts;
        _cache = cache;
        _scoring = scoring.Value;
        _logger = logger;
    }

    private sealed record Analysis(
        int Heuristic, double? Probability, int Risk, IReadOnlyList<string> Reasons, GeoLocationResult? Geo);

    public async Task<UrlScanDto> ScanAsync(Guid userId, ScanUrlRequest request, CancellationToken ct = default)
    {
        var url = Validate(request.Url);
        var modelVersion = await GetActiveModelVersionAsync(ct);

        // Table 12: analysis cached for 1 h, keyed by SHA-256 of the normalised URL + model version.
        var cacheKey = "url:" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(url.ToLowerInvariant()))) + ":" + modelVersion.Version;
        if (!_cache.TryGetValue(cacheKey, out Analysis? analysis) || analysis is null)
        {
            analysis = await AnalyseAsync(url, ct);
            // A failed location lookup is often a slow network; cache it briefly so a rescan can retry.
            _cache.Set(cacheKey, analysis, analysis.Geo is null ? TimeSpan.FromSeconds(30) : TimeSpan.FromHours(1));
        }

        Guid? geoId = null;
        if (analysis.Geo is not null)
        {
            var existing = await _db.IpGeolocations.FirstOrDefaultAsync(g => g.Ip == analysis.Geo.Ip, ct);
            if (existing is null)
            {
                existing = new IpGeolocation
                {
                    Id = Guid.NewGuid(),
                    Ip = analysis.Geo.Ip,
                    Country = analysis.Geo.Country,
                    City = analysis.Geo.City,
                    Latitude = analysis.Geo.Latitude,
                    Longitude = analysis.Geo.Longitude,
                    Isp = analysis.Geo.Isp,
                    Asn = analysis.Geo.Asn,
                    CachedAt = DateTimeOffset.UtcNow
                };
                _db.IpGeolocations.Add(existing);
            }

            geoId = existing.Id;
        }

        var entity = new UrlScan
        {
            Id = Guid.NewGuid(),
            UserId = userId,
            Url = url,
            RiskScore = analysis.Risk,
            HeuristicScore = analysis.Heuristic,
            MlProbability = analysis.Probability,
            RulesOnly = analysis.Probability is null,
            ReasonsJson = JsonSerializer.Serialize(analysis.Reasons),
            Verdict = UrlVerdict.Unknown,
            ModelVersionId = modelVersion.Id,
            IpGeolocationId = geoId,
            ScannedAt = DateTimeOffset.UtcNow
        };

        _db.UrlScans.Add(entity);
        await _db.SaveChangesAsync(ct);
        _cache.Remove(CacheKeys.Dashboard(userId));
        _logger.LogInformation("URL scan {ScanId} stored with risk {Risk} (model {Model})", entity.Id, entity.RiskScore, modelVersion.Version);

        if (entity.RiskScore >= _scoring.HighRiskAlertThreshold)
        {
            var host = UrlFeatureExtractor.Parse(url).Host;
            await _alerts.RaiseAsync(userId, AlertSeverity.High,
                $"High-risk link detected ({entity.RiskScore}/100): {Truncate(host, 120)}. Do not open it or enter any details.",
                ScanSourceType.UrlScan, entity.Id, ct);
        }

        return ToDto(entity, modelVersion.Version, analysis.Geo);
    }

    private async Task<Analysis> AnalyseAsync(string url, CancellationToken ct)
    {
        var host = new Uri(url).Host;

        // Start DNS + geolocation first; they are the slow part (Section 6.4 time budget).
        var geoTask = LookupLocationAsync(host, ct);

        var rules = UrlRiskEngine.Evaluate(url);
        double? probability = null;
        if (_model.IsAvailable)
        {
            try
            {
                probability = _model.Predict(UrlFeatureExtractor.ExtractForModel(url, _model.Stats));
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Phishing model failed; falling back to rules only");
            }
        }

        var geo = await geoTask;

        var reasons = rules.Reasons.Select(r => r.Message).ToList();
        int risk;
        if (probability is { } p)
        {
            var bonus = 0;
            if (rules.ImpersonatedBrand is { } brand && geo?.Country is { } country &&
                UrlRiskEngine.BrandHomeCountry.TryGetValue(brand, out var home) &&
                !string.Equals(home, country, StringComparison.OrdinalIgnoreCase))
            {
                bonus = _scoring.BrandCountryMismatchBonus;
                reasons.Add($"Imitates {brand} but the server is in {country}, not {home}.");
            }

            var w = Math.Clamp(_scoring.MlWeight, 0, 1);
            risk = (int)Math.Min(100, Math.Round(w * 100 * p + (1 - w) * rules.Score, MidpointRounding.AwayFromZero) + bonus);
            reasons.Add($"ML model ({_model.Version}): {Math.Round(p * 100)}% likely phishing based on the text of the URL.");
        }
        else
        {
            risk = rules.Score;
            reasons.Add("Scored by rules only (the ML model is not loaded).");
        }

        if (rules.Reasons.Count == 0 && risk < 40)
        {
            reasons.Insert(0, "No common phishing signs were found in this link.");
        }

        return new Analysis(rules.Score, probability is null ? null : Math.Round(probability.Value, 4), risk, reasons, geo);
    }

    private async Task<GeoLocationResult?> LookupLocationAsync(string host, CancellationToken ct)
    {
        try
        {
            var ip = System.Net.IPAddress.TryParse(host.Trim('[', ']'), out var literal)
                ? literal.ToString()
                : await _dns.ResolveAsync(host, ct);

            if (ip is null) return null;
            return await _geo.LookupAsync(ip, ct) ?? new GeoLocationResult(ip, null, null, null, null, null, null);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogInformation(ex, "Location lookup failed; scan continues with location unavailable");
            return null;
        }
    }

    public async Task<PagedResult<UrlScanListItemDto>> ListAsync(Guid userId, int page, int pageSize, CancellationToken ct = default)
    {
        (page, pageSize) = Paging.Normalize(page, pageSize);
        var query = _db.UrlScans.AsNoTracking().Where(u => u.UserId == userId);
        var total = await query.CountAsync(ct);

        var rows = await query
            .OrderByDescending(u => u.ScannedAt).ThenByDescending(u => u.Id)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .Select(u => new
            {
                u.Id, u.Url, u.RiskScore, u.Verdict, u.ScannedAt,
                Country = _db.IpGeolocations.Where(g => g.Id == u.IpGeolocationId).Select(g => g.Country).FirstOrDefault()
            })
            .ToListAsync(ct);

        var items = rows.Select(r => new UrlScanListItemDto(r.Id, r.Url, r.RiskScore, RiskLevels.FromScore(r.RiskScore).ToString(), r.Verdict, r.Country, r.ScannedAt)).ToList();
        return new PagedResult<UrlScanListItemDto>(items, page, pageSize, total);
    }

    public async Task<UrlScanDto?> GetAsync(Guid userId, Guid id, CancellationToken ct = default)
    {
        var entity = await _db.UrlScans.AsNoTracking().FirstOrDefaultAsync(u => u.UserId == userId && u.Id == id, ct);
        if (entity is null) return null;

        var version = await _db.ModelVersions.AsNoTracking()
            .Where(m => m.Id == entity.ModelVersionId).Select(m => m.Version).FirstOrDefaultAsync(ct) ?? "unknown";

        GeoLocationResult? geo = null;
        if (entity.IpGeolocationId is not null)
        {
            var g = await _db.IpGeolocations.AsNoTracking().FirstOrDefaultAsync(x => x.Id == entity.IpGeolocationId, ct);
            if (g is not null) geo = new GeoLocationResult(g.Ip, g.Country, g.City, g.Latitude, g.Longitude, g.Isp, g.Asn);
        }

        return ToDto(entity, version, geo); // US-15: report reloads from stored data, no rescan
    }

    public async Task<bool> SetVerdictAsync(Guid userId, Guid id, UrlVerdict verdict, CancellationToken ct = default)
    {
        if (verdict == UrlVerdict.Unknown) throw new ValidationException("verdict", "A verdict must be Safe or Phishing.");

        var entity = await _db.UrlScans.FirstOrDefaultAsync(u => u.UserId == userId && u.Id == id, ct);
        if (entity is null) return false;

        entity.SetVerdict(verdict);
        await _db.SaveChangesAsync(ct);
        return true;
    }

    public async Task<bool> DeleteAsync(Guid userId, Guid id, CancellationToken ct = default)
    {
        var entity = await _db.UrlScans.FirstOrDefaultAsync(u => u.UserId == userId && u.Id == id, ct);
        if (entity is null) return false;

        _db.UrlScans.Remove(entity); // linked saved reports cascade (US-15)
        await _db.SaveChangesAsync(ct);
        _cache.Remove(CacheKeys.Dashboard(userId));
        return true;
    }

    public ModelInfoDto GetModelInfo()
    {
        JsonElement metrics;
        try
        {
            metrics = JsonDocument.Parse(string.IsNullOrWhiteSpace(_model.MetricsJson) ? "{}" : _model.MetricsJson).RootElement.Clone();
        }
        catch (JsonException)
        {
            metrics = JsonDocument.Parse("{}").RootElement.Clone();
        }

        return new ModelInfoDto(_model.Version, _model.Algorithm, _model.IsAvailable, _model.Threshold, _scoring.MlWeight, metrics, _model.FileSha256);
    }

    /// <summary>Gets (or creates) the MODEL_VERSIONS row of the scorer currently in use.</summary>
    private async Task<ModelVersion> GetActiveModelVersionAsync(CancellationToken ct)
    {
        var version = _model.IsAvailable ? _model.Version : "rules-v1";
        var row = await _db.ModelVersions.FirstOrDefaultAsync(m => m.Version == version, ct);
        if (row is not null && row.IsActive) return row;

        var actives = await _db.ModelVersions.Where(m => m.IsActive).ToListAsync(ct);
        foreach (var a in actives) a.IsActive = false;
        if (actives.Count > 0) await _db.SaveChangesAsync(ct);

        if (row is null)
        {
            row = new ModelVersion
            {
                Id = Guid.NewGuid(),
                Version = version,
                Algorithm = _model.IsAvailable ? _model.Algorithm : "Heuristic rules",
                Threshold = _model.IsAvailable ? _model.Threshold : null,
                MetricsJson = _model.IsAvailable ? _model.MetricsJson : "{}",
                FileSha256 = _model.IsAvailable ? _model.FileSha256 : null,
                CreatedAt = DateTimeOffset.UtcNow
            };
            _db.ModelVersions.Add(row);
        }

        row.IsActive = true;
        await _db.SaveChangesAsync(ct);
        return row;
    }

    private static string Validate(string? raw)
    {
        var url = raw?.Trim() ?? "";
        if (url.Length == 0) throw new ValidationException("url", "Enter a URL to scan.");
        if (url.Length > MaxUrlLength) throw new ValidationException("url", $"The URL can be at most {MaxUrlLength} characters.");

        if (!url.Contains("://", StringComparison.Ordinal)) url = "http://" + url; // "example.com" -> http://example.com

        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps) ||
            string.IsNullOrWhiteSpace(uri.Host))
        {
            throw new ValidationException("url", "Enter a valid http or https URL.");
        }

        return url;
    }

    private static string Truncate(string s, int max) => s.Length <= max ? s : s[..max] + "...";

    private static UrlScanDto ToDto(UrlScan u, string version, GeoLocationResult? geo)
    {
        var reasons = JsonSerializer.Deserialize<List<string>>(u.ReasonsJson) ?? new List<string>();
        return new UrlScanDto(
            u.Id, u.Url, u.RiskScore, RiskLevels.FromScore(u.RiskScore).ToString(), u.HeuristicScore,
            u.MlProbability, u.RulesOnly, version, reasons, u.Verdict,
            geo?.Ip, geo?.Country, geo?.City, geo?.Latitude, geo?.Longitude, geo?.Isp, geo?.Asn, u.ScannedAt);
    }
}
