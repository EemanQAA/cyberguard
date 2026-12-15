using CyberGuard.Application.Abstractions;
using CyberGuard.Application.Features.Auth;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace CyberGuard.Api.Controllers;

/// <summary>View, update and delete the caller's own account (UC-03, US-04, US-05).</summary>
[ApiController]
[Authorize]
[Route("api/v1/users")]
public class UsersController : ControllerBase
{
    private readonly IAuthService _auth;
    private readonly ICurrentUserService _currentUser;

    public UsersController(IAuthService auth, ICurrentUserService currentUser)
    {
        _auth = auth;
        _currentUser = currentUser;
    }

    [HttpGet("me")]
    public async Task<IActionResult> GetMe(CancellationToken ct)
    {
        var profile = await _auth.GetProfileAsync(_currentUser.UserId, ct);
        return profile is null ? NotFound() : Ok(profile);
    }

    [HttpPut("me")]
    public async Task<IActionResult> UpdateMe(UpdateProfileRequest request, CancellationToken ct)
    {
        var result = await _auth.UpdateProfileAsync(_currentUser.UserId, request, ct);
        return result.Succeeded
            ? Ok(result.Value)
            : Problem(detail: string.Join(" ", result.Errors), statusCode: StatusCodes.Status400BadRequest, title: "Profile not updated");
    }

    [HttpPost("me/password")]
    public async Task<IActionResult> ChangePassword(ChangePasswordRequest request, CancellationToken ct)
    {
        var result = await _auth.ChangePasswordAsync(_currentUser.UserId, request, ct);
        return result.Succeeded
            ? NoContent()
            : Problem(detail: string.Join(" ", result.Errors), statusCode: StatusCodes.Status400BadRequest, title: "Password not changed");
    }

    /// <summary>Deletes the account and all owned data (cascade). The password is required in the body.</summary>
    [HttpDelete("me")]
    public async Task<IActionResult> DeleteMe([FromBody] DeleteAccountRequest request, CancellationToken ct)
    {
        var result = await _auth.DeleteAccountAsync(_currentUser.UserId, request, ct);
        if (!result.Succeeded)
        {
            return Problem(detail: string.Join(" ", result.Errors), statusCode: StatusCodes.Status400BadRequest, title: "Account not deleted");
        }

        Response.Cookies.Delete(AuthController.RefreshCookie, new CookieOptions { Path = "/api/v1/auth", Secure = true, SameSite = SameSiteMode.Strict });
        return NoContent();
    }
}
