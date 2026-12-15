using System.Text;
using CyberGuard.Application.Abstractions;
using CyberGuard.Application.Features.History;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace CyberGuard.Api.Controllers;

/// <summary>Unified, filterable scan history and CSV export (UC-11, US-25, US-26).</summary>
[ApiController]
[Authorize]
[Route("api/v1/history")]
public class HistoryController : ControllerBase
{
    private readonly IHistoryService _service;
    private readonly ICurrentUserService _currentUser;

    public HistoryController(IHistoryService service, ICurrentUserService currentUser)
    {
        _service = service;
        _currentUser = currentUser;
    }

    [HttpGet]
    public async Task<IActionResult> Get(
        [FromQuery] string? type, [FromQuery] DateTimeOffset? from, [FromQuery] DateTimeOffset? to,
        [FromQuery] string? risk, [FromQuery] int page = 1, [FromQuery] int pageSize = 20, CancellationToken ct = default) =>
        Ok(await _service.GetAsync(_currentUser.UserId, new HistoryQuery(type, from, to, risk, page, pageSize), ct));

    [HttpGet("export")]
    public async Task<IActionResult> Export(
        [FromQuery] string? type, [FromQuery] DateTimeOffset? from, [FromQuery] DateTimeOffset? to,
        [FromQuery] string? risk, CancellationToken ct = default)
    {
        var csv = await _service.ExportCsvAsync(_currentUser.UserId, new HistoryQuery(type, from, to, risk), ct);
        return File(Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(csv)).ToArray(), "text/csv",
            $"cyberguard-history-{DateTime.UtcNow:yyyyMMdd}.csv");
    }
}
