using CyberGuard.Application.Abstractions;
using CyberGuard.Infrastructure.Persistence;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace CyberGuard.Api.Controllers;

/// <summary>Public health check: database and ML model (NFR-13). Also served at /health.</summary>
[ApiController]
[AllowAnonymous]
public class HealthController : ControllerBase
{
    private readonly AppDbContext _db;
    private readonly IPhishingModel _model;

    public HealthController(AppDbContext db, IPhishingModel model)
    {
        _db = db;
        _model = model;
    }

    [HttpGet("api/v1/health")]
    [HttpGet("health")]
    [HttpGet("health/ready")]
    public async Task<IActionResult> Get(CancellationToken ct)
    {
        bool canConnect;
        try
        {
            canConnect = await _db.Database.CanConnectAsync(ct);
        }
        catch (Exception)
        {
            canConnect = false;
        }

        var body = new
        {
            status = canConnect ? (_model.IsAvailable ? "healthy" : "degraded") : "unhealthy",
            database = canConnect,
            model = new { loaded = _model.IsAvailable, version = _model.Version }
        };

        return canConnect ? Ok(body) : StatusCode(StatusCodes.Status503ServiceUnavailable, body);
    }
}
