using System.Net.Mail;
using CyberGuard.Application.Abstractions;
using CyberGuard.Application.Features.Alerts;
using CyberGuard.Application.Features.Auth;
using CyberGuard.Domain.Entities;
using CyberGuard.Domain.Enums;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace CyberGuard.Infrastructure.Identity;

/// <summary>
/// Users and authentication (UC-01 to UC-03, US-01 to US-05). Passwords are hashed by
/// ASP.NET Core Identity (PBKDF2). 5 failed logins lock the account for 15 minutes.
/// Refresh tokens rotate on every use and are stored only as SHA-256 hashes; reuse of an
/// old token revokes the whole token family (Table 13).
/// </summary>
public class AuthService : IAuthService
{
    private const string GenericLoginError = "Invalid email or password.";

    private readonly UserManager<ApplicationUser> _userManager;
    private readonly IApplicationDbContext _db;
    private readonly IJwtTokenService _tokens;
    private readonly IAlertService _alerts;
    private readonly JwtOptions _jwtOptions;
    private readonly ILogger<AuthService> _logger;

    public AuthService(
        UserManager<ApplicationUser> userManager,
        IApplicationDbContext db,
        IJwtTokenService tokens,
        IAlertService alerts,
        IOptions<JwtOptions> jwtOptions,
        ILogger<AuthService> logger)
    {
        _userManager = userManager;
        _db = db;
        _tokens = tokens;
        _alerts = alerts;
        _jwtOptions = jwtOptions.Value;
        _logger = logger;
    }

    public async Task<AuthResult<UserProfileDto>> RegisterAsync(RegisterRequest request, CancellationToken ct = default)
    {
        var email = request.Email?.Trim() ?? "";
        if (!IsValidEmail(email)) return AuthResult<UserProfileDto>.Failure("Enter a valid email address.");

        var displayName = string.IsNullOrWhiteSpace(request.DisplayName) ? email.Split('@')[0] : request.DisplayName.Trim();
        if (displayName.Length is < 2 or > 50) return AuthResult<UserProfileDto>.Failure("Display name must be 2-50 characters.");

        var passwordError = CheckPasswordPolicy(request.Password);
        if (passwordError is not null) return AuthResult<UserProfileDto>.Failure(passwordError);

        if (await _userManager.FindByEmailAsync(email) is not null)
        {
            // UC-01 3b: generic message, does not confirm which emails are registered.
            return AuthResult<UserProfileDto>.Failure("Cannot register with these details. If you already have an account, log in instead.");
        }

        var user = new ApplicationUser
        {
            Id = Guid.NewGuid(),
            UserName = email,
            Email = email,
            DisplayName = displayName,
            CreatedAt = DateTimeOffset.UtcNow,
            LockoutEnabled = true
        };

        var result = await _userManager.CreateAsync(user, request.Password!);
        if (!result.Succeeded)
        {
            return AuthResult<UserProfileDto>.Failure(result.Errors.Select(e => e.Description).ToArray());
        }

        await _alerts.RaiseAsync(user.Id, AlertSeverity.Info,
            $"Welcome to CyberGuard, {displayName}! Start by checking a password or scanning a suspicious link.", null, null, ct);

        _logger.LogInformation("User {UserId} registered", user.Id);
        return AuthResult<UserProfileDto>.Success(ToDto(user));
    }

    public async Task<AuthResult<AuthTokensResponse>> LoginAsync(LoginRequest request, CancellationToken ct = default)
    {
        var user = await _userManager.FindByEmailAsync(request.Email?.Trim() ?? "");
        if (user is null) return AuthResult<AuthTokensResponse>.Failure(GenericLoginError);

        if (await _userManager.IsLockedOutAsync(user))
        {
            return AuthResult<AuthTokensResponse>.Locked(LockedMessage(user));
        }

        if (!await _userManager.CheckPasswordAsync(user, request.Password ?? ""))
        {
            await _userManager.AccessFailedAsync(user); // 5 failures -> 15 minute lockout
            _logger.LogWarning("Failed login for user {UserId}", user.Id);
            return await _userManager.IsLockedOutAsync(user)
                ? AuthResult<AuthTokensResponse>.Locked(LockedMessage(user))
                : AuthResult<AuthTokensResponse>.Failure(GenericLoginError);
        }

        await _userManager.ResetAccessFailedCountAsync(user);
        var tokens = await IssueTokenPairAsync(user, familyId: Guid.NewGuid(), ct);
        return AuthResult<AuthTokensResponse>.Success(tokens);
    }

    public async Task<AuthResult<AuthTokensResponse>> RefreshAsync(string refreshToken, CancellationToken ct = default)
    {
        var hash = _tokens.HashRefreshToken(refreshToken);
        var stored = await _db.RefreshTokens.FirstOrDefaultAsync(r => r.TokenHash == hash, ct);

        if (stored is null) return AuthResult<AuthTokensResponse>.Failure("Invalid refresh token.");

        if (stored.RevokedAt is not null)
        {
            // Reuse of an already-rotated token: likely theft - revoke the whole family.
            await RevokeFamilyAsync(stored.FamilyId, ct);
            _logger.LogWarning("Refresh token reuse detected for user {UserId}; family revoked", stored.UserId);
            return AuthResult<AuthTokensResponse>.Failure("This session was ended for your security. Please log in again.");
        }

        // 7-day sliding window, 30-day absolute maximum per family (Table 13).
        var familyStart = await _db.RefreshTokens.Where(r => r.FamilyId == stored.FamilyId).MinAsync(r => r.CreatedAt, ct);
        if (stored.ExpiresAt < DateTimeOffset.UtcNow || familyStart.AddDays(30) < DateTimeOffset.UtcNow)
        {
            return AuthResult<AuthTokensResponse>.Failure("Your session has expired. Please log in again.");
        }

        var user = await _userManager.FindByIdAsync(stored.UserId.ToString());
        if (user is null) return AuthResult<AuthTokensResponse>.Failure("Account no longer exists.");

        var newTokens = await IssueTokenPairAsync(user, stored.FamilyId, ct, replaces: stored);
        return AuthResult<AuthTokensResponse>.Success(newTokens);
    }

    public async Task LogoutAsync(string refreshToken, CancellationToken ct = default)
    {
        var hash = _tokens.HashRefreshToken(refreshToken);
        var stored = await _db.RefreshTokens.FirstOrDefaultAsync(r => r.TokenHash == hash, ct);
        if (stored is null) return;

        await RevokeFamilyAsync(stored.FamilyId, ct); // US-03: the old refresh token is rejected afterwards
    }

    public async Task<UserProfileDto?> GetProfileAsync(Guid userId, CancellationToken ct = default)
    {
        var user = await _userManager.FindByIdAsync(userId.ToString());
        return user is null ? null : ToDto(user);
    }

    public async Task<AuthResult<UserProfileDto>> UpdateProfileAsync(Guid userId, UpdateProfileRequest request, CancellationToken ct = default)
    {
        var user = await _userManager.FindByIdAsync(userId.ToString());
        if (user is null) return AuthResult<UserProfileDto>.Failure("Account not found.");

        if (request.DisplayName is not null)
        {
            var name = request.DisplayName.Trim();
            if (name.Length is < 2 or > 50) return AuthResult<UserProfileDto>.Failure("Display name must be 2-50 characters.");
            user.DisplayName = name;
        }

        var newEmail = request.Email?.Trim();
        if (!string.IsNullOrEmpty(newEmail) && !string.Equals(newEmail, user.Email, StringComparison.OrdinalIgnoreCase))
        {
            if (!IsValidEmail(newEmail)) return AuthResult<UserProfileDto>.Failure("Enter a valid email address.");
            if (!await _userManager.CheckPasswordAsync(user, request.CurrentPassword ?? ""))
            {
                return AuthResult<UserProfileDto>.Failure("Your current password is required to change the email address.");
            }

            if (await _userManager.FindByEmailAsync(newEmail) is not null)
            {
                return AuthResult<UserProfileDto>.Failure("That email address cannot be used.");
            }

            user.Email = newEmail;
            user.UserName = newEmail;
        }

        var update = await _userManager.UpdateAsync(user);
        return update.Succeeded
            ? AuthResult<UserProfileDto>.Success(ToDto(user))
            : AuthResult<UserProfileDto>.Failure(update.Errors.Select(e => e.Description).ToArray());
    }

    public async Task<AuthResult<bool>> ChangePasswordAsync(Guid userId, ChangePasswordRequest request, CancellationToken ct = default)
    {
        var user = await _userManager.FindByIdAsync(userId.ToString());
        if (user is null) return AuthResult<bool>.Failure("Account not found.");

        var policy = CheckPasswordPolicy(request.NewPassword);
        if (policy is not null) return AuthResult<bool>.Failure(policy);

        var result = await _userManager.ChangePasswordAsync(user, request.CurrentPassword ?? "", request.NewPassword);
        if (!result.Succeeded) return AuthResult<bool>.Failure("Your current password is not correct.");

        await RevokeAllAsync(userId, ct); // log out other devices
        return AuthResult<bool>.Success(true);
    }

    public async Task<AuthResult<bool>> DeleteAccountAsync(Guid userId, DeleteAccountRequest request, CancellationToken ct = default)
    {
        var user = await _userManager.FindByIdAsync(userId.ToString());
        if (user is null) return AuthResult<bool>.Failure("Account not found.");

        if (!await _userManager.CheckPasswordAsync(user, request.Password ?? ""))
        {
            return AuthResult<bool>.Failure("Password is not correct.");
        }

        await RevokeAllAsync(userId, ct);

        // All owned rows (scans, reports, alerts, wordlist, refresh tokens) cascade-delete
        // at the database level (ON DELETE CASCADE) - one operation by design (US-05).
        var result = await _userManager.DeleteAsync(user);
        _logger.LogInformation("User {UserId} deleted their account", userId);
        return result.Succeeded ? AuthResult<bool>.Success(true) : AuthResult<bool>.Failure("The account could not be deleted.");
    }

    /// <summary>US-01: at least 10 characters with upper case, lower case and a digit.</summary>
    public static string? CheckPasswordPolicy(string? password)
    {
        if (string.IsNullOrEmpty(password) || password.Length < 10 || !password.Any(char.IsUpper) ||
            !password.Any(char.IsLower) || !password.Any(char.IsDigit))
        {
            return "Password needs at least 10 characters with an upper-case letter, a lower-case letter and a digit.";
        }

        return null;
    }

    private static bool IsValidEmail(string email)
    {
        if (email.Length is < 5 or > 256) return false;
        try
        {
            var address = new MailAddress(email);
            return address.Address == email && email.Contains('.', StringComparison.Ordinal);
        }
        catch (FormatException)
        {
            return false;
        }
    }

    private static string LockedMessage(ApplicationUser user)
    {
        var minutes = user.LockoutEnd is { } end ? Math.Max(1, (int)Math.Ceiling((end - DateTimeOffset.UtcNow).TotalMinutes)) : 15;
        return $"Too many failed attempts. The account is locked for {minutes} more minute(s).";
    }

    private async Task RevokeFamilyAsync(Guid familyId, CancellationToken ct)
    {
        var family = await _db.RefreshTokens.Where(r => r.FamilyId == familyId && r.RevokedAt == null).ToListAsync(ct);
        foreach (var t in family) t.RevokedAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync(ct);
    }

    private async Task RevokeAllAsync(Guid userId, CancellationToken ct)
    {
        var tokens = await _db.RefreshTokens.Where(r => r.UserId == userId && r.RevokedAt == null).ToListAsync(ct);
        foreach (var t in tokens) t.RevokedAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync(ct);
    }

    private async Task<AuthTokensResponse> IssueTokenPairAsync(ApplicationUser user, Guid familyId, CancellationToken ct, RefreshToken? replaces = null)
    {
        var access = _tokens.GenerateAccessToken(user.Id, user.Email!);
        var rawRefresh = _tokens.GenerateRefreshTokenRaw();

        var entity = new RefreshToken
        {
            Id = Guid.NewGuid(),
            UserId = user.Id,
            TokenHash = _tokens.HashRefreshToken(rawRefresh),
            FamilyId = familyId,
            ExpiresAt = DateTimeOffset.UtcNow.AddDays(_jwtOptions.RefreshTokenLifetimeDays),
            CreatedAt = DateTimeOffset.UtcNow
        };

        _db.RefreshTokens.Add(entity);

        if (replaces is not null)
        {
            replaces.RevokedAt = DateTimeOffset.UtcNow;
            replaces.ReplacedById = entity.Id;
        }

        await _db.SaveChangesAsync(ct);
        return new AuthTokensResponse(access.Token, access.ExpiresAt, rawRefresh);
    }

    private static UserProfileDto ToDto(ApplicationUser u) =>
        new(u.Id, u.Email!, string.IsNullOrEmpty(u.DisplayName) ? u.Email!.Split('@')[0] : u.DisplayName, u.CreatedAt);
}
