using System.Net;
using System.Net.Sockets;
using CyberGuard.Application.Abstractions;
using Microsoft.Extensions.Caching.Memory;

namespace CyberGuard.Infrastructure.Network;

/// <summary>DNS A-record lookup with a 5 s budget and a 5 minute cache per host (Table 12). Never connects to the host.</summary>
public sealed class CachedDnsResolver : IDnsResolver
{
    private readonly IMemoryCache _cache;

    public CachedDnsResolver(IMemoryCache cache) => _cache = cache;

    public async Task<string?> ResolveAsync(string host, CancellationToken ct = default)
    {
        var key = "dns:" + host.ToLowerInvariant();
        if (_cache.TryGetValue(key, out string? cached)) return cached;

        string? ip = null;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(5));
        try
        {
            var addresses = await Dns.GetHostAddressesAsync(host, timeout.Token);
            ip = (addresses.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork)
                  ?? addresses.FirstOrDefault())?.ToString();
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is SocketException or OperationCanceledException or ArgumentException)
        {
            ip = null;
        }

        _cache.Set(key, ip, ip is null ? TimeSpan.FromSeconds(30) : TimeSpan.FromMinutes(5));
        return ip;
    }
}
