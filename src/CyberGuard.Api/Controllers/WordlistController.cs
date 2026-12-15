using CyberGuard.Application.Abstractions;
using CyberGuard.Application.Features.Wordlist;
using CyberGuard.Domain.Entities;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace CyberGuard.Api.Controllers;

/// <summary>Custom wordlist CRUD (UC-07, US-09, US-10).</summary>
[ApiController]
[Authorize]
[Route("api/v1/wordlist")]
public class WordlistController : ControllerBase
{
    private readonly IWordlistService _service;
    private readonly ICurrentUserService _currentUser;

    public WordlistController(IWordlistService service, ICurrentUserService currentUser)
    {
        _service = service;
        _currentUser = currentUser;
    }

    [HttpGet]
    public async Task<IActionResult> List([FromQuery] string? search, [FromQuery] string? category, CancellationToken ct) =>
        Ok(await _service.ListAsync(_currentUser.UserId, search, category, ct));

    [HttpGet("categories")]
    public IActionResult Categories() => Ok(WordlistEntry.Categories);

    /// <summary>The user's words for the on-device password checker. Answers 304 when the ETag matches (Table 12).</summary>
    [HttpGet("words")]
    public async Task<IActionResult> Words(CancellationToken ct)
    {
        var words = await _service.GetWordsAsync(_currentUser.UserId, ct);
        Response.Headers.ETag = words.ETag;
        Response.Headers.CacheControl = "private, no-cache";
        if (Request.Headers.IfNoneMatch.Contains(words.ETag))
        {
            return StatusCode(StatusCodes.Status304NotModified);
        }

        return Ok(words.Words);
    }

    [HttpPost]
    public async Task<IActionResult> Add(AddWordlistEntryRequest request, CancellationToken ct)
    {
        var result = await _service.AddAsync(_currentUser.UserId, request, ct);
        return StatusCode(StatusCodes.Status201Created, result);
    }

    [HttpPut("{id:guid}")]
    public async Task<IActionResult> Update(Guid id, UpdateWordlistEntryRequest request, CancellationToken ct)
    {
        var result = await _service.UpdateAsync(_currentUser.UserId, id, request, ct);
        return result is null ? NotFound() : Ok(result);
    }

    [HttpDelete("{id:guid}")]
    public async Task<IActionResult> Delete(Guid id, CancellationToken ct) =>
        await _service.DeleteAsync(_currentUser.UserId, id, ct) ? NoContent() : NotFound();
}
