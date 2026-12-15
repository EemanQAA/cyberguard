using System.Globalization;
using System.Text;
using CyberGuard.Application.Abstractions;
using CyberGuard.Application.Common;
using CyberGuard.Domain.Enums;
using Microsoft.EntityFrameworkCore;

namespace CyberGuard.Application.Features.History;

public record HistoryItemDto(string Type, Guid Id, string Summary, string RiskLabel, int? RiskScore, DateTimeOffset When);

/// <param name="Type">password, url or pii (null = all)</param>
/// <param name="Risk">Low, Medium or High (null = all)</param>
public record HistoryQuery(string? Type, DateTimeOffset? From, DateTimeOffset? To, string? Risk, int Page = 1, int PageSize = 20);

public interface IHistoryService
{
    Task<PagedResult<HistoryItemDto>> GetAsync(Guid userId, HistoryQuery query, CancellationToken ct = default);
    Task<string> ExportCsvAsync(Guid userId, HistoryQuery query, CancellationToken ct = default);
}

/// <summary>
/// UC-11 / US-25 / US-26: one read-only, filterable view across the three scan tables,
/// produced by a single UNION ALL query (Concat in LINQ) that the database sorts and pages.
/// Only summarised fields are exposed - never a password, pasted text or unmasked value.
/// </summary>
public class HistoryService : IHistoryService
{
    private readonly IApplicationDbContext _db;

    public HistoryService(IApplicationDbContext db) => _db = db;

    private sealed class Row
    {
        public string Type { get; set; } = "";
        public Guid Id { get; set; }
        public string Summary { get; set; } = "";
        public int RiskRank { get; set; }
        public int? RiskScore { get; set; }
        public DateTimeOffset When { get; set; }
    }

    private IQueryable<Row> BuildQuery(Guid userId, HistoryQuery q)
    {
        var type = q.Type?.Trim().ToLowerInvariant();
        if (type is not (null or "" or "all" or "password" or "url" or "pii"))
            throw new ValidationException("type", "Type must be all, password, url or pii.");

        int? riskRank = q.Risk?.Trim().ToLowerInvariant() switch
        {
            null or "" or "all" => null,
            "low" => 0,
            "medium" => 1,
            "high" => 2,
            _ => throw new ValidationException("risk", "Risk must be Low, Medium or High.")
        };

        var passwords = _db.PasswordChecks.AsNoTracking().Where(p => p.UserId == userId).Select(p => new Row
        {
            Type = "password",
            Id = p.Id,
            Summary = "Password check: " + (p.Rating == PasswordRating.Weak ? "Weak" : p.Rating == PasswordRating.Fair ? "Fair" : "Strong") + ", score " + p.Score,
            RiskRank = p.Rating == PasswordRating.Weak ? 2 : p.Rating == PasswordRating.Fair ? 1 : 0,
            RiskScore = 100 - p.Score,
            When = p.CheckedAt
        });

        var urls = _db.UrlScans.AsNoTracking().Where(u => u.UserId == userId).Select(u => new Row
        {
            Type = "url",
            Id = u.Id,
            Summary = u.Url,
            RiskRank = u.RiskScore >= 70 ? 2 : u.RiskScore >= 40 ? 1 : 0,
            RiskScore = u.RiskScore,
            When = u.ScannedAt
        });

        var piis = _db.PiiScans.AsNoTracking().Where(p => p.UserId == userId).Select(p => new Row
        {
            Type = "pii",
            Id = p.Id,
            Summary = (p.SourceLabel ?? "Text scan") + ": " + p.FindingCount + " finding(s)",
            RiskRank = p.RiskLevel == RiskLevel.High ? 2 : p.RiskLevel == RiskLevel.Medium ? 1 : 0,
            RiskScore = null,
            When = p.ScannedAt
        });

        IQueryable<Row>? all = null;
        if (type is null or "" or "all" or "password") all = passwords;
        if (type is null or "" or "all" or "url") all = all is null ? urls : all.Concat(urls);
        if (type is null or "" or "all" or "pii") all = all is null ? piis : all.Concat(piis);

        var result = all!;
        if (q.From is not null) result = result.Where(r => r.When >= q.From);
        if (q.To is not null) result = result.Where(r => r.When <= q.To);
        if (riskRank is not null) result = result.Where(r => r.RiskRank == riskRank);
        return result;
    }

    public async Task<PagedResult<HistoryItemDto>> GetAsync(Guid userId, HistoryQuery query, CancellationToken ct = default)
    {
        var (page, pageSize) = Paging.Normalize(query.Page, query.PageSize);
        var q = BuildQuery(userId, query);
        var total = await q.CountAsync(ct);
        var rows = await q.OrderByDescending(r => r.When).ThenBy(r => r.Id)
            .Skip((page - 1) * pageSize).Take(pageSize).ToListAsync(ct);

        return new PagedResult<HistoryItemDto>(rows.Select(ToDto).ToList(), page, pageSize, total);
    }

    public async Task<string> ExportCsvAsync(Guid userId, HistoryQuery query, CancellationToken ct = default)
    {
        var rows = await BuildQuery(userId, query).OrderByDescending(r => r.When).Take(10_000).ToListAsync(ct);
        var sb = new StringBuilder("type,id,summary,risk_level,risk_score,date_utc\n");
        foreach (var r in rows.Select(ToDto))
        {
            sb.Append(r.Type).Append(',').Append(r.Id).Append(',').Append(Csv(r.Summary)).Append(',')
              .Append(r.RiskLabel).Append(',').Append(r.RiskScore?.ToString(CultureInfo.InvariantCulture) ?? "").Append(',')
              .Append(r.When.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture)).Append('\n');
        }

        return sb.ToString();
    }

    private static HistoryItemDto ToDto(Row r) =>
        new(r.Type, r.Id, r.Summary, r.RiskRank switch { 2 => "High", 1 => "Medium", _ => "Low" }, r.RiskScore, r.When);

    /// <summary>Quotes a CSV cell and neutralises spreadsheet formula injection (=, +, -, @).</summary>
    private static string Csv(string value)
    {
        if (value.Length > 0 && "=+-@\t\r".Contains(value[0])) value = "'" + value;
        return "\"" + value.Replace("\"", "\"\"") + "\"";
    }
}
