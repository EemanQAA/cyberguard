using CyberGuard.Application.Abstractions;
using CyberGuard.Application.Common;
using CyberGuard.Domain.Entities;
using CyberGuard.Domain.Enums;
using Microsoft.EntityFrameworkCore;

namespace CyberGuard.Application.Features.Reports;

public record BookmarkReportRequest(Guid? PasswordCheckId, Guid? UrlScanId, Guid? PiiScanId, string Title, string? Note);
public record UpdateReportRequest(string? Title, string? Note);
public record SavedReportDto(
    Guid Id, string Type, Guid SourceId, string Title, string? Note, string Summary, string? RiskLabel,
    DateTimeOffset CreatedAt, DateTimeOffset UpdatedAt);

public interface ISavedReportService
{
    Task<SavedReportDto> BookmarkAsync(Guid userId, BookmarkReportRequest request, CancellationToken ct = default);
    Task<IReadOnlyList<SavedReportDto>> ListAsync(Guid userId, string? type, string? search, CancellationToken ct = default);
    Task<SavedReportDto?> GetAsync(Guid userId, Guid id, CancellationToken ct = default);
    Task<SavedReportDto?> UpdateAsync(Guid userId, Guid id, UpdateReportRequest request, CancellationToken ct = default);
    Task<bool> DeleteAsync(Guid userId, Guid id, CancellationToken ct = default);
}

/// <summary>Saved reports (UC-08, US-20, US-21): a bookmark of exactly one of the user's own scans.</summary>
public class SavedReportService : ISavedReportService
{
    private readonly IApplicationDbContext _db;

    public SavedReportService(IApplicationDbContext db) => _db = db;

    public async Task<SavedReportDto> BookmarkAsync(Guid userId, BookmarkReportRequest request, CancellationToken ct = default)
    {
        var title = Guard.Text(request.Title, "title", 3, 100);
        var note = Guard.Text(request.Note, "note", 0, 1000, required: false);

        var entity = new SavedReport
        {
            Id = Guid.NewGuid(),
            UserId = userId,
            PasswordCheckId = request.PasswordCheckId,
            UrlScanId = request.UrlScanId,
            PiiScanId = request.PiiScanId,
            Title = title,
            Note = note.Length == 0 ? null : note,
            CreatedAt = DateTimeOffset.UtcNow,
            UpdatedAt = DateTimeOffset.UtcNow
        };

        if (entity.ReferencedScanCount != 1)
        {
            throw new ValidationException("source", "A report must reference exactly one scan (password check, URL scan or PII scan).");
        }

        // The source scan must exist and belong to the caller (UC-08 extension 2a, NFR-03).
        var owned = entity.Type switch
        {
            "password" => await _db.PasswordChecks.AnyAsync(p => p.UserId == userId && p.Id == entity.PasswordCheckId, ct),
            "url" => await _db.UrlScans.AnyAsync(u => u.UserId == userId && u.Id == entity.UrlScanId, ct),
            _ => await _db.PiiScans.AnyAsync(p => p.UserId == userId && p.Id == entity.PiiScanId, ct)
        };
        if (!owned) throw new NotFoundException("The scan you tried to save no longer exists.");

        _db.SavedReports.Add(entity);
        await _db.SaveChangesAsync(ct);
        return (await GetAsync(userId, entity.Id, ct))!;
    }

    public async Task<IReadOnlyList<SavedReportDto>> ListAsync(Guid userId, string? type, string? search, CancellationToken ct = default)
    {
        var query = _db.SavedReports.AsNoTracking().Where(r => r.UserId == userId);

        query = type?.ToLowerInvariant() switch
        {
            "password" => query.Where(r => r.PasswordCheckId != null),
            "url" => query.Where(r => r.UrlScanId != null),
            "pii" => query.Where(r => r.PiiScanId != null),
            null or "" or "all" => query,
            _ => throw new ValidationException("type", "Type must be all, password, url or pii.")
        };

        if (!string.IsNullOrWhiteSpace(search))
        {
            var s = search.Trim().ToLower();
            query = query.Where(r => r.Title.ToLower().Contains(s) || (r.Note != null && r.Note.ToLower().Contains(s)));
        }

        return await Project(query.OrderByDescending(r => r.UpdatedAt)).Take(500).ToListAsync(ct);
    }

    public async Task<SavedReportDto?> GetAsync(Guid userId, Guid id, CancellationToken ct = default) =>
        await Project(_db.SavedReports.AsNoTracking().Where(r => r.UserId == userId && r.Id == id)).FirstOrDefaultAsync(ct);

    public async Task<SavedReportDto?> UpdateAsync(Guid userId, Guid id, UpdateReportRequest request, CancellationToken ct = default)
    {
        var entity = await _db.SavedReports.FirstOrDefaultAsync(r => r.UserId == userId && r.Id == id, ct);
        if (entity is null) return null;

        var title = request.Title is null ? entity.Title : Guard.Text(request.Title, "title", 3, 100);
        var note = Guard.Text(request.Note, "note", 0, 1000, required: false);
        entity.Edit(title, note.Length == 0 ? null : note);

        await _db.SaveChangesAsync(ct);
        return await GetAsync(userId, id, ct);
    }

    public async Task<bool> DeleteAsync(Guid userId, Guid id, CancellationToken ct = default)
    {
        var entity = await _db.SavedReports.FirstOrDefaultAsync(r => r.UserId == userId && r.Id == id, ct);
        if (entity is null) return false;

        _db.SavedReports.Remove(entity);
        await _db.SaveChangesAsync(ct);
        return true;
    }

    private IQueryable<SavedReportDto> Project(IQueryable<SavedReport> query) =>
        from r in query
        let pw = _db.PasswordChecks.FirstOrDefault(p => p.Id == r.PasswordCheckId)
        let url = _db.UrlScans.FirstOrDefault(u => u.Id == r.UrlScanId)
        let pii = _db.PiiScans.FirstOrDefault(p => p.Id == r.PiiScanId)
        select new SavedReportDto(
            r.Id,
            r.PasswordCheckId != null ? "password" : r.UrlScanId != null ? "url" : "pii",
            (r.PasswordCheckId ?? r.UrlScanId ?? r.PiiScanId)!.Value,
            r.Title,
            r.Note,
            r.PasswordCheckId != null ? (pw != null ? "Password check: " + pw.Rating + ", score " + pw.Score : "Password check")
                : r.UrlScanId != null ? (url != null ? url.Url : "URL scan")
                : (pii != null ? "Text scan: " + pii.FindingCount + " finding(s)" : "PII scan"),
            r.PasswordCheckId != null ? (pw != null ? (pw.Rating == PasswordRating.Weak ? "High" : pw.Rating == PasswordRating.Fair ? "Medium" : "Low") : null)
                : r.UrlScanId != null ? (url != null ? (url.RiskScore >= 70 ? "High" : url.RiskScore >= 40 ? "Medium" : "Low") : null)
                : (pii != null ? (pii.RiskLevel == RiskLevel.High ? "High" : pii.RiskLevel == RiskLevel.Medium ? "Medium" : "Low") : null),
            r.CreatedAt,
            r.UpdatedAt);
}
