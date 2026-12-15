using System.Security.Claims;
using CyberGuard.Application.Abstractions;

namespace CyberGuard.Api.Services;

public class CurrentUserService : ICurrentUserService
{
    private readonly IHttpContextAccessor _httpContextAccessor;

    public CurrentUserService(IHttpContextAccessor httpContextAccessor) => _httpContextAccessor = httpContextAccessor;

    /// <summary>The user id from the validated JWT. Every query is filtered by it (NFR-03).</summary>
    public Guid UserId
    {
        get
        {
            var user = _httpContextAccessor.HttpContext?.User;
            var raw = user?.FindFirstValue(ClaimTypes.NameIdentifier) ?? user?.FindFirstValue("sub");

            if (raw is null || !Guid.TryParse(raw, out var id))
            {
                throw new UnauthorizedAccessException("No authenticated user on this request.");
            }

            return id;
        }
    }
}
