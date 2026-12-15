namespace CyberGuard.Application.Abstractions;

public record GeoLocationResult(string Ip, string? Country, string? City, double? Latitude, double? Longitude, string? Isp, string? Asn);

/// <summary>
/// Port for the free ipwho.is geolocation lookup (Table 12). Implemented in
/// Infrastructure as CachedGeoLocationService wrapping IpWhoIsGeoService (decorator pattern),
/// so callers never know whether a result came from cache or the network.
/// </summary>
public interface IGeoLocationService
{
    Task<GeoLocationResult?> LookupAsync(string ipAddress, CancellationToken ct = default);
}

/// <summary>Resolves a host name to an IPv4 address (cached, 2 s budget). Never opens the URL.</summary>
public interface IDnsResolver
{
    Task<string?> ResolveAsync(string host, CancellationToken ct = default);
}
