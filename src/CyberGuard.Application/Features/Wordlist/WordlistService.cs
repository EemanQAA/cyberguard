using System.Security.Cryptography;
using System.Text;
using CyberGuard.Application.Abstractions;
using CyberGuard.Application.Common;
using CyberGuard.Domain.Entities;
using Microsoft.EntityFrameworkCore;

namespace CyberGuard.Application.Features.Wordlist;

public record AddWordlistEntryRequest(string Word, string? Category);
public record UpdateWordlistEntryRequest(string Word, string? Category);
public record WordlistEntryDto(Guid Id, string Word, string? Category, DateTimeOffset AddedAt);
public record WordlistWordsDto(IReadOnlyList<string> Words, string ETag);

public interface IWordlistService
{
    Task<WordlistEntryDto> AddAsync(Guid userId, AddWordlistEntryRequest request, CancellationToken ct = default);
    Task<IReadOnlyList<WordlistEntryDto>> ListAsync(Guid userId, string? search, string? category, CancellationToken ct = default);
    Task<WordlistEntryDto?> UpdateAsync(Guid userId, Guid id, UpdateWordlistEntryRequest request, CancellationToken ct = default);
    Task<bool> DeleteAsync(Guid userId, Guid id, CancellationToken ct = default);

    /// <summary>The user's words for the client-side password checker, with an ETag (Table 12).</summary>
    Task<WordlistWordsDto> GetWordsAsync(Guid userId, CancellationToken ct = default);
}

/// <summary>Custom wordlist CRUD (UC-07, US-09, US-10).</summary>
public class WordlistService : IWordlistService
{
    private readonly IApplicationDbContext _db;

    public WordlistService(IApplicationDbContext db) => _db = db;

    public async Task<WordlistEntryDto> AddAsync(Guid userId, AddWordlistEntryRequest request, CancellationToken ct = default)
    {
        var (word, category) = Validate(request.Word, request.Category);
        await EnsureUniqueAsync(userId, word, null, ct);

        var entity = new WordlistEntry
        {
            Id = Guid.NewGuid(),
            UserId = userId,
            Word = word,
            Category = category,
            AddedAt = DateTimeOffset.UtcNow
        };

        _db.WordlistEntries.Add(entity);
        await _db.SaveChangesAsync(ct);
        return ToDto(entity);
    }

    public async Task<IReadOnlyList<WordlistEntryDto>> ListAsync(Guid userId, string? search, string? category, CancellationToken ct = default)
    {
        var query = _db.WordlistEntries.AsNoTracking().Where(w => w.UserId == userId);

        if (!string.IsNullOrWhiteSpace(search))
        {
            var prefix = search.Trim().ToLower();
            query = query.Where(w => w.Word.ToLower().StartsWith(prefix)); // US-10: search by prefix
        }

        if (!string.IsNullOrWhiteSpace(category))
        {
            query = query.Where(w => w.Category == category);
        }

        return await query.OrderBy(w => w.Word)
            .Select(w => new WordlistEntryDto(w.Id, w.Word, w.Category, w.AddedAt))
            .ToListAsync(ct);
    }

    public async Task<WordlistEntryDto?> UpdateAsync(Guid userId, Guid id, UpdateWordlistEntryRequest request, CancellationToken ct = default)
    {
        var entity = await _db.WordlistEntries.FirstOrDefaultAsync(w => w.UserId == userId && w.Id == id, ct);
        if (entity is null) return null;

        var (word, category) = Validate(request.Word, request.Category);
        await EnsureUniqueAsync(userId, word, id, ct);

        entity.Word = word;
        entity.Category = category;
        await _db.SaveChangesAsync(ct);
        return ToDto(entity);
    }

    public async Task<bool> DeleteAsync(Guid userId, Guid id, CancellationToken ct = default)
    {
        var entity = await _db.WordlistEntries.FirstOrDefaultAsync(w => w.UserId == userId && w.Id == id, ct);
        if (entity is null) return false;

        _db.WordlistEntries.Remove(entity);
        await _db.SaveChangesAsync(ct);
        return true;
    }

    public async Task<WordlistWordsDto> GetWordsAsync(Guid userId, CancellationToken ct = default)
    {
        var words = await _db.WordlistEntries.AsNoTracking()
            .Where(w => w.UserId == userId)
            .OrderBy(w => w.Word)
            .Select(w => w.Word)
            .ToListAsync(ct);

        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(string.Join('\n', words)));
        return new WordlistWordsDto(words, "\"" + Convert.ToHexString(hash)[..16] + "\"");
    }

    private static (string Word, string? Category) Validate(string? word, string? category)
    {
        var w = Guard.Text(word, "word", 3, 64);
        if (w.Any(char.IsWhiteSpace)) throw new ValidationException("word", "A word cannot contain spaces.");

        string? c = string.IsNullOrWhiteSpace(category) ? "Other" : category.Trim();
        var match = WordlistEntry.Categories.FirstOrDefault(x => string.Equals(x, c, StringComparison.OrdinalIgnoreCase));
        if (match is null)
        {
            throw new ValidationException("category", $"Category must be one of: {string.Join(", ", WordlistEntry.Categories)}.");
        }

        return (w, match);
    }

    private async Task EnsureUniqueAsync(Guid userId, string word, Guid? exceptId, CancellationToken ct)
    {
        var lower = word.ToLower();
        var exists = await _db.WordlistEntries.AnyAsync(
            x => x.UserId == userId && x.Word.ToLower() == lower && (exceptId == null || x.Id != exceptId), ct);

        if (exists) throw new ConflictException($"\"{word}\" is already in your wordlist.");
    }

    private static WordlistEntryDto ToDto(WordlistEntry w) => new(w.Id, w.Word, w.Category, w.AddedAt);
}
