using CyberGuard.Application.Abstractions;
using CyberGuard.Application.Features.Ai;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;

namespace CyberGuard.Api.Controllers;

/// <summary>AI security assistant powered by Gemini: explains stored results and answers hygiene questions.</summary>
[ApiController]
[Authorize]
[Route("api/v1/ai")]
public class AiController : ControllerBase
{
    private readonly IAiExplainService _service;
    private readonly ICurrentUserService _currentUser;

    public AiController(IAiExplainService service, ICurrentUserService currentUser)
    {
        _service = service;
        _currentUser = currentUser;
    }

    [HttpGet("status")]
    public IActionResult Status() => Ok(_service.Status());

    [HttpPost("explain")]
    [EnableRateLimiting("ai")]
    public async Task<IActionResult> Explain(ExplainRequest request, CancellationToken ct) =>
        Ok(await _service.ExplainAsync(_currentUser.UserId, request, ct));

    [HttpPost("ask")]
    [EnableRateLimiting("ai")]
    public async Task<IActionResult> Ask(AskRequest request, CancellationToken ct) =>
        Ok(await _service.AskAsync(_currentUser.UserId, request, ct));
}
