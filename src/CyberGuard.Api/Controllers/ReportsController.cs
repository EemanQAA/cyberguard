using CyberGuard.Application.Abstractions;
using CyberGuard.Application.Features.Reports;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace CyberGuard.Api.Controllers;

/// <summary>Saved reports (UC-08, US-20, US-21).</summary>
[ApiController]
[Authorize]
[Route("api/v1/reports")]
public class ReportsController : ControllerBase
{
    private readonly ISavedReportService _service;
    private readonly ICurrentUserService _currentUser;

    public ReportsController(ISavedReportService service, ICurrentUserService currentUser)
    {
        _service = service;
        _currentUser = currentUser;
    }

    [HttpGet]
    public async Task<IActionResult> List([FromQuery] string? type, [FromQuery] string? search, CancellationToken ct) =>
        Ok(await _service.ListAsync(_currentUser.UserId, type, search, ct));

    [HttpGet("{id:guid}")]
    public async Task<IActionResult> Get(Guid id, CancellationToken ct)
    {
        var result = await _service.GetAsync(_currentUser.UserId, id, ct);
        return result is null ? NotFound() : Ok(result);
    }

    [HttpPost]
    public async Task<IActionResult> Bookmark(BookmarkReportRequest request, CancellationToken ct)
    {
        var result = await _service.BookmarkAsync(_currentUser.UserId, request, ct);
        return CreatedAtAction(nameof(Get), new { id = result.Id }, result);
    }

    [HttpPatch("{id:guid}")]
    public async Task<IActionResult> Update(Guid id, UpdateReportRequest request, CancellationToken ct)
    {
        var result = await _service.UpdateAsync(_currentUser.UserId, id, request, ct);
        return result is null ? NotFound() : Ok(result);
    }

    [HttpDelete("{id:guid}")]
    public async Task<IActionResult> Delete(Guid id, CancellationToken ct) =>
        await _service.DeleteAsync(_currentUser.UserId, id, ct) ? NoContent() : NotFound();
}
