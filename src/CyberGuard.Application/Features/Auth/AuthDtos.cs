namespace CyberGuard.Application.Features.Auth;

public record RegisterRequest(string Email, string Password, string? DisplayName);

public record LoginRequest(string Email, string Password);

/// <summary>Used by native clients (MAUI) that keep the refresh token in SecureStorage instead of a cookie.</summary>
public record RefreshRequest(string? RefreshToken);

public record AuthTokensResponse(string AccessToken, DateTimeOffset AccessTokenExpiresAt, string RefreshToken);

public record UserProfileDto(Guid Id, string Email, string DisplayName, DateTimeOffset CreatedAt);

/// <summary>US-04: display name 2-50 characters; changing the email requires the current password.</summary>
public record UpdateProfileRequest(string? DisplayName, string? Email, string? CurrentPassword);

/// <summary>US-05: deleting the account requires the password.</summary>
public record DeleteAccountRequest(string Password);

public record ChangePasswordRequest(string CurrentPassword, string NewPassword);

/// <summary>
/// Simple success/failure wrapper so the Api layer can map to the right HTTP status
/// without the Application layer throwing exceptions for expected failures
/// (e.g. "email already registered", "invalid credentials").
/// </summary>
public class AuthResult<T>
{
    public bool Succeeded { get; }
    public T? Value { get; }
    public IReadOnlyList<string> Errors { get; }
    public bool LockedOut { get; private init; }

    private AuthResult(bool succeeded, T? value, IReadOnlyList<string> errors)
    {
        Succeeded = succeeded;
        Value = value;
        Errors = errors;
    }

    public static AuthResult<T> Success(T value) => new(true, value, Array.Empty<string>());

    public static AuthResult<T> Failure(params string[] errors) => new(false, default, errors);

    public static AuthResult<T> Locked(string error) => new(false, default, new[] { error }) { LockedOut = true };
}
