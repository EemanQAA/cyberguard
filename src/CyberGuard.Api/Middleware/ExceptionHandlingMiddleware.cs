using CyberGuard.Application.Common;
using Microsoft.AspNetCore.Mvc;

namespace CyberGuard.Api.Middleware;

/// <summary>
/// Maps exceptions to RFC 7807 ProblemDetails. Messages of unexpected errors are never
/// returned to the client (they could contain user data); they are logged with the trace id.
/// </summary>
public sealed class ExceptionHandlingMiddleware
{
    private readonly RequestDelegate _next;
    private readonly ILogger<ExceptionHandlingMiddleware> _logger;

    public ExceptionHandlingMiddleware(RequestDelegate next, ILogger<ExceptionHandlingMiddleware> logger)
    {
        _next = next;
        _logger = logger;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        try
        {
            await _next(context);
        }
        catch (OperationCanceledException) when (context.RequestAborted.IsCancellationRequested)
        {
            context.Response.StatusCode = 499; // client closed the request
        }
        catch (Exception ex)
        {
            if (context.Response.HasStarted) throw;

            var (status, title, detail) = ex switch
            {
                ValidationException => (StatusCodes.Status400BadRequest, "Validation failed", ex.Message),
                NotFoundException => (StatusCodes.Status404NotFound, "Not found", ex.Message),
                ConflictException => (StatusCodes.Status409Conflict, "Conflict", ex.Message),
                ServiceUnavailableException => (StatusCodes.Status503ServiceUnavailable, "Service unavailable", ex.Message),
                UnauthorizedAccessException => (StatusCodes.Status401Unauthorized, "Unauthorized", "Please log in again."),
                BadHttpRequestException bad => (bad.StatusCode, "Bad request", "The request could not be read."),
                _ => (StatusCodes.Status500InternalServerError, "An unexpected error occurred.", "Something went wrong. Please try again.")
            };

            if (status >= 500 && ex is not ServiceUnavailableException)
            {
                _logger.LogError(ex, "Unhandled exception for {Method} {Path}", context.Request.Method, context.Request.Path);
            }

            var problem = new ValidationProblemDetails
            {
                Status = status,
                Title = title,
                Detail = detail,
                Instance = context.Request.Path
            };
            problem.Extensions["traceId"] = context.TraceIdentifier;
            if (ex is ValidationException v)
            {
                foreach (var (key, value) in v.Errors) problem.Errors[key] = value;
            }

            context.Response.Clear();
            context.Response.StatusCode = status;
            context.Response.ContentType = "application/problem+json";
            await context.Response.WriteAsJsonAsync(problem, options: null, contentType: "application/problem+json");
        }
    }
}

/// <summary>Adds an X-Correlation-ID to every request/response and to the log scope (NFR-13).</summary>
public sealed class CorrelationIdMiddleware
{
    private const string Header = "X-Correlation-ID";
    private readonly RequestDelegate _next;

    public CorrelationIdMiddleware(RequestDelegate next) => _next = next;

    public async Task InvokeAsync(HttpContext context, ILogger<CorrelationIdMiddleware> logger)
    {
        var id = context.Request.Headers.TryGetValue(Header, out var incoming) && incoming.ToString().Length is > 0 and <= 64
            ? incoming.ToString()
            : context.TraceIdentifier;

        context.TraceIdentifier = id;
        context.Response.Headers[Header] = id;
        using (logger.BeginScope(new Dictionary<string, object> { ["CorrelationId"] = id }))
        {
            await _next(context);
        }
    }
}

/// <summary>
/// Private API responses must never be stored by a proxy or a shared browser cache (Table 12),
/// plus a few standard security headers.
/// </summary>
public sealed class SecurityHeadersMiddleware
{
    private readonly RequestDelegate _next;

    public SecurityHeadersMiddleware(RequestDelegate next) => _next = next;

    public Task InvokeAsync(HttpContext context)
    {
        context.Response.OnStarting(() =>
        {
            var headers = context.Response.Headers;
            if (context.Request.Path.StartsWithSegments("/api") && !headers.ContainsKey("ETag"))
            {
                headers.CacheControl = "private, no-store";
            }

            headers["X-Content-Type-Options"] = "nosniff";
            headers["Referrer-Policy"] = "strict-origin-when-cross-origin";
            headers["X-Frame-Options"] = "DENY";
            return Task.CompletedTask;
        });

        return _next(context);
    }
}
