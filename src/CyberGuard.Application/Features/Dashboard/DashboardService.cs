using CyberGuard.Application.Abstractions;
using CyberGuard.Application.Common;
using CyberGuard.Application.Features.Alerts;
using CyberGuard.Application.Features.History;
using CyberGuard.Domain.Enums;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;

namespace CyberGuard.Application.Features.Dashboard;

public record ScoreComponentDto(string Name, double Weight, double? Score, string Detail);

public record DashboardDto(
    double? Score,
    string Label,
    IReadOnlyList<ScoreComponentDto> Components,
    int PasswordsChecked,
    int UrlsScanned,
    int TextsScanned,
    int HighRiskUrls,
    int OpenAlerts,
    int ItemsToFix,
    IReadOnlyList<AlertDto> RecentAlerts,
    IReadOnlyList<HistoryItemDto> RecentActivity);

public interface IDashboardService
{
    Task<DashboardDto> GetAsync(Guid userId, CancellationToken ct = default);
}

/// <summary>
/// UC-10 / US-22. The 0-100 hygiene score is calculated on demand from stored summaries:
///   passwords 40% - average of the last 10 checks (Strong 100, Fair 60, Weak 20)
///   links     30% - average of (100 - risk) over the last 10 URL scans
///   data leaks 30% - average of the last 10 text scans (Low 100, Medium 60, High 20),
///                    minus 10 per open High alert and 5 per open Medium alert
/// A component with no data is skipped and the weights are rescaled; a new user sees
/// "No score yet". Reviewed alerts no longer lower the score (US-24). Cached 60 s per user
/// and cleared on any change for that user (Table 12).
/// </summary>
public class DashboardService : IDashboardService
{
    private readonly IApplicationDbContext _db;
    private readonly IHistoryService _history;
    private readonly IMemoryCache _cache;

    public DashboardService(IApplicationDbContext db, IHistoryService history, IMemoryCache cache)
    {
        _db = db;
        _history = history;
        _cache = cache;
    }

    public async Task<DashboardDto> GetAsync(Guid userId, CancellationToken ct = default)
    {
        if (_cache.TryGetValue(CacheKeys.Dashboard(userId), out DashboardDto? cached) && cached is not null)
        {
            return cached;
        }

        var ratings = await _db.PasswordChecks.AsNoTracking().Where(p => p.UserId == userId)
            .OrderByDescending(p => p.CheckedAt).Take(10).Select(p => p.Rating).ToListAsync(ct);
        var urlRisks = await _db.UrlScans.AsNoTracking().Where(u => u.UserId == userId)
            .OrderByDescending(u => u.ScannedAt).Take(10).Select(u => u.RiskScore).ToListAsync(ct);
        var piiRisks = await _db.PiiScans.AsNoTracking().Where(p => p.UserId == userId)
            .OrderByDescending(p => p.ScannedAt).Take(10).Select(p => p.RiskLevel).ToListAsync(ct);

        var openAlerts = await _db.Alerts.AsNoTracking()
            .Where(a => a.UserId == userId && a.Status != AlertStatus.Reviewed)
            .GroupBy(a => a.Severity).Select(g => new { g.Key, Count = g.Count() }).ToListAsync(ct);
        var openHigh = openAlerts.Where(a => a.Key == AlertSeverity.High).Sum(a => a.Count);
        var openMedium = openAlerts.Where(a => a.Key == AlertSeverity.Medium).Sum(a => a.Count);

        var components = new List<ScoreComponentDto>();

        double? pwScore = ratings.Count == 0 ? null : ratings.Average(r => r switch
        {
            PasswordRating.Strong => 100.0,
            PasswordRating.Fair => 60.0,
            _ => 20.0
        });
        components.Add(new ScoreComponentDto("Passwords", 0.40, Round(pwScore),
            ratings.Count == 0 ? "No password checks yet" : $"Last {ratings.Count} check(s)"));

        double? urlScore = urlRisks.Count == 0 ? null : urlRisks.Average(s => 100.0 - s);
        components.Add(new ScoreComponentDto("Links", 0.30, Round(urlScore),
            urlRisks.Count == 0 ? "No URL scans yet" : $"Last {urlRisks.Count} scan(s)"));

        double? leakScore = null;
        if (piiRisks.Count > 0 || openHigh + openMedium > 0)
        {
            var baseScore = piiRisks.Count == 0 ? 100.0 : piiRisks.Average(r => r switch
            {
                RiskLevel.Low => 100.0,
                RiskLevel.Medium => 60.0,
                _ => 20.0
            });
            leakScore = Math.Max(0, baseScore - 10 * openHigh - 5 * openMedium);
        }

        components.Add(new ScoreComponentDto("Data leaks", 0.30, Round(leakScore),
            leakScore is null ? "No text scans yet" : $"{piiRisks.Count} text scan(s), {openHigh + openMedium} open alert(s)"));

        var present = components.Where(c => c.Score is not null).ToList();
        double? score = present.Count == 0 ? null : Math.Round(present.Sum(c => c.Score!.Value * c.Weight) / present.Sum(c => c.Weight), 1);

        var label = score switch
        {
            null => "No score yet",
            >= 80 => "Excellent",
            >= 60 => "Good",
            >= 40 => "Fair",
            _ => "At risk"
        };

        var recentAlerts = await _db.Alerts.AsNoTracking()
            .Where(a => a.UserId == userId && a.Status != AlertStatus.Reviewed)
            .OrderByDescending(a => a.CreatedAt).Take(5)
            .Select(a => new AlertDto(a.Id, a.Severity, a.Message, a.Status, a.SourceType, a.SourceId, a.CreatedAt))
            .ToListAsync(ct);

        var recent = await _history.GetAsync(userId, new HistoryQuery(null, null, null, null, 1, 6), ct);

        var dto = new DashboardDto(
            score, label, components,
            await _db.PasswordChecks.CountAsync(p => p.UserId == userId, ct),
            await _db.UrlScans.CountAsync(u => u.UserId == userId, ct),
            await _db.PiiScans.CountAsync(p => p.UserId == userId, ct),
            await _db.UrlScans.CountAsync(u => u.UserId == userId && u.RiskScore >= 70, ct),
            openHigh + openMedium + openAlerts.Where(a => a.Key == AlertSeverity.Info).Sum(a => a.Count),
            openHigh + openMedium,
            recentAlerts,
            recent.Items);

        _cache.Set(CacheKeys.Dashboard(userId), dto, TimeSpan.FromSeconds(60));
        return dto;
    }

    private static double? Round(double? v) => v is null ? null : Math.Round(v.Value, 1);
}
