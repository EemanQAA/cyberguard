using System.Net.Http.Json;
using CyberGuard.Application.Abstractions;
using Polly.CircuitBreaker;

namespace CyberGuard.Infrastructure.GeoLocation;

/// <summary>
/// Calls the free ipwho.is API (no key, no billing). The typed HttpClient is registered
/// with Polly retry, circuit-breaker and timeout policies in DependencyInjection.cs.
/// Any failure returns null so the scan continues with "location unavailable" (NFR-06).
/// </summary>
public class IpWhoIsGeoService : IGeoLocationService
{
    private readonly HttpClient _http;

    public IpWhoIsGeoService(HttpClient http) => _http = http;

    public async Task<GeoLocationResult?> LookupAsync(string ipAddress, CancellationToken ct = default)
    {
        try
        {
            var response = await _http.GetFromJsonAsync<IpWhoIsResponse>($"/{Uri.EscapeDataString(ipAddress)}", ct);
            if (response is null || !response.success)
            {
                return null;
            }

            return new GeoLocationResult(
                ipAddress,
                response.country,
                response.city,
                response.latitude,
                response.longitude,
                response.connection?.isp ?? response.connection?.org,
                response.connection?.asn is { } asn ? "AS" + asn : null);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is HttpRequestException or BrokenCircuitException or OperationCanceledException
                                       or System.Text.Json.JsonException or Polly.Timeout.TimeoutRejectedException or NotSupportedException)
        {
            return null;
        }
    }

    private record IpWhoIsResponse(
        bool success, string? country, string? city, double? latitude, double? longitude, IpWhoIsConnection? connection);

    private record IpWhoIsConnection(string? isp, string? org, long? asn);
}
