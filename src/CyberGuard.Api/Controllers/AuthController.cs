using CyberGuard.Application.Abstractions;
using CyberGuard.Application.Features.Auth;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;

namespace CyberGuard.Api.Controllers;

public record AccessTokenResponse(string AccessToken, DateTimeOffset AccessTokenExpiresAt, string? RefreshToken = null);

/// <summary>
/// Register, log in, refresh, log out (UC-01, UC-02). Browsers get the refresh token in an
/// HttpOnly, Secure, SameSite=Strict cookie limited to /api/v1/auth, so JavaScript never sees
/// it. Native clients (the MAUI app) send "X-Client: native" and receive it in the body so
/// they can keep it in SecureStorage (Table 13).
/// </summary>
[ApiController]
[Route("api/v1/auth")]
public class AuthController : ControllerBase
{
    public const string RefreshCookie = "cg_refresh";
    private readonly IAuthService _auth;

    public AuthController(IAuthService auth) => _auth = auth;

    private bool IsNativeClient => string.Equals(Request.Headers["X-Client"], "native", StringComparison.OrdinalIgnoreCase);

    [HttpPost("register")]
    [AllowAnonymous]
    [EnableRateLimiting("auth")]
    public async Task<IActionResult> Register(RegisterRequest request, CancellationToken ct)
    {
        var result = await _auth.RegisterAsync(request, ct);
        if (!result.Succeeded)
        {
            return Problem(detail: string.Join(" ", result.Errors), statusCode: StatusCodes.Status400BadRequest, title: "Registration failed");
        }

        return StatusCode(StatusCodes.Status201Created, result.Value);
    }

    [HttpPost("login")]
    [AllowAnonymous]
    [EnableRateLimiting("auth")]
    public async Task<IActionResult> Login(LoginRequest request, CancellationToken ct)
    {
        var result = await _auth.LoginAsync(request, ct);
        if (!result.Succeeded)
        {
            return Problem(detail: string.Join(" ", result.Errors),
                statusCode: result.LockedOut ? StatusCodes.Status423Locked : StatusCodes.Status401Unauthorized,
                title: result.LockedOut ? "Account locked" : "Login failed");
        }

        return TokenResponse(result.Value!);
    }

    [HttpPost("refresh")]
    [AllowAnonymous]
    public async Task<IActionResult> Refresh([FromBody] RefreshRequest? body, CancellationToken ct)
    {
        var refreshToken = IsNativeClient ? body?.RefreshToken : Request.Cookies[RefreshCookie];
        if (string.IsNullOrEmpty(refreshToken))
        {
            return Problem(detail: "No refresh token present.", statusCode: StatusCodes.Status401Unauthorized, title: "Not signed in");
        }

        var result = await _auth.RefreshAsync(refreshToken, ct);
        if (!result.Succeeded)
        {
            DeleteCookie();
            return Problem(detail: string.Join(" ", result.Errors), statusCode: StatusCodes.Status401Unauthorized, title: "Session expired");
        }

        return TokenResponse(result.Value!);
    }

    [HttpPost("logout")]
    [AllowAnonymous]
    public async Task<IActionResult> Logout([FromBody] RefreshRequest? body, CancellationToken ct)
    {
        var refreshToken = IsNativeClient ? body?.RefreshToken : Request.Cookies[RefreshCookie];
        if (!string.IsNullOrEmpty(refreshToken))
        {
            await _auth.LogoutAsync(refreshToken, ct);
        }

        DeleteCookie();
        return NoContent();
    }

    private IActionResult TokenResponse(AuthTokensResponse tokens)
    {
        if (IsNativeClient)
        {
            return Ok(new AccessTokenResponse(tokens.AccessToken, tokens.AccessTokenExpiresAt, tokens.RefreshToken));
        }

        Response.Cookies.Append(RefreshCookie, tokens.RefreshToken, new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Strict,
            Path = "/api/v1/auth",
            Expires = DateTimeOffset.UtcNow.AddDays(7),
            IsEssential = true
        });

        return Ok(new AccessTokenResponse(tokens.AccessToken, tokens.AccessTokenExpiresAt));
    }

    private void DeleteCookie() =>
        Response.Cookies.Delete(RefreshCookie, new CookieOptions { Path = "/api/v1/auth", Secure = true, SameSite = SameSiteMode.Strict });
}
