namespace CyberGuard.Application.Common;

/// <summary>Input failed validation. The API maps it to 400 ProblemDetails with an errors map.</summary>
public class ValidationException : Exception
{
    public ValidationException(string field, string message)
        : this(new Dictionary<string, string[]> { [field] = new[] { message } })
    {
    }

    public ValidationException(IDictionary<string, string[]> errors)
        : base("One or more validation errors occurred.")
    {
        Errors = new Dictionary<string, string[]>(errors);
    }

    public IReadOnlyDictionary<string, string[]> Errors { get; }
}

/// <summary>The record does not exist or belongs to another user (mapped to 404, NFR-03).</summary>
public class NotFoundException : Exception
{
    public NotFoundException(string message = "The requested item was not found.") : base(message)
    {
    }
}

/// <summary>The request conflicts with existing data, e.g. a duplicate word (mapped to 409).</summary>
public class ConflictException : Exception
{
    public ConflictException(string message) : base(message)
    {
    }
}

/// <summary>An optional external service (e.g. Gemini) is not configured or not reachable (503).</summary>
public class ServiceUnavailableException : Exception
{
    public ServiceUnavailableException(string message) : base(message)
    {
    }
}

public static class Guard
{
    public static string Text(string? value, string field, int min, int max, bool required = true)
    {
        var trimmed = value?.Trim() ?? "";
        if (trimmed.Length == 0 && !required) return "";
        if (trimmed.Length < min || trimmed.Length > max)
        {
            throw new ValidationException(field, $"{field} must be between {min} and {max} characters.");
        }

        return trimmed;
    }
}

public record PagedResult<T>(IReadOnlyList<T> Items, int Page, int PageSize, int TotalCount)
{
    public int TotalPages => PageSize == 0 ? 0 : (int)Math.Ceiling(TotalCount / (double)PageSize);
}

public static class Paging
{
    public const int DefaultPageSize = 20;
    public const int MaxPageSize = 50;

    public static (int Page, int PageSize) Normalize(int page, int pageSize) =>
        (Math.Max(1, page), Math.Clamp(pageSize <= 0 ? DefaultPageSize : pageSize, 1, MaxPageSize));
}

public static class CacheKeys
{
    public static string Dashboard(Guid userId) => $"dashboard:{userId}";
}
