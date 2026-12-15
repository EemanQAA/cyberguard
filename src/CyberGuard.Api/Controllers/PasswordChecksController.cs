using CyberGuard.Application.Abstractions;
using CyberGuard.Application.Features.PasswordChecks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace CyberGuard.Api.Controllers;

/// <summary>Saved password-check summaries (UC-04, US-07, US-08). The password itself is never accepted.</summary>
[ApiController]
[Authorize]
[Route("api/v1/password-checks")]
public class PasswordChecksController : ControllerBase
{
    private readonly IPasswordCheckService _service;
    private readonly ICurrentUserService _currentUser;

    public PasswordChecksController(IPasswordCheckService service, ICurrentUserService currentUser)
    {
        _service = service;
        _currentUser = currentUser;
    }

    [HttpGet]
    public async Task<IActionResult> List([FromQuery] int page = 1, [FromQuery] int pageSize = 20, CancellationToken ct = default) =>
        Ok(await _service.ListAsync(_currentUser.UserId, page, pageSize, ct));

    [HttpPost]
    public async Task<IActionResult> Save(SavePasswordCheckRequest request, CancellationToken ct)
    {
        var result = await _service.SaveAsync(_currentUser.UserId, request, ct);
        return CreatedAtAction(nameof(Get), new { id = result.Id }, result);
    }

    [HttpGet("{id:guid}")]
    public async Task<IActionResult> Get(Guid id, CancellationToken ct)
    {
        var result = await _service.GetAsync(_currentUser.UserId, id, ct);
        return result is null ? NotFound() : Ok(result);
    }

    [HttpDelete("{id:guid}")]
    public async Task<IActionResult> Delete(Guid id, CancellationToken ct) =>
        await _service.DeleteAsync(_currentUser.UserId, id, ct) ? NoContent() : NotFound();
}
