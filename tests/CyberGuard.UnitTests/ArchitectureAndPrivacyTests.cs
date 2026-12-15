using System.Reflection;
using CyberGuard.Application.Features.PasswordChecks;
using CyberGuard.Domain.Entities;

namespace CyberGuard.UnitTests;

/// <summary>Clean Architecture dependency rule (NFR-10) and the password privacy guarantee (NFR-01).</summary>
public class ArchitectureAndPrivacyTests
{
    private static IEnumerable<string> References(Assembly a) => a.GetReferencedAssemblies().Select(r => r.Name!);

    [Fact]
    public void Domain_DependsOnNothingFromTheSolutionOrFrameworks()
    {
        var refs = References(typeof(UrlScan).Assembly).ToList();
        Assert.DoesNotContain(refs, r => r.StartsWith("CyberGuard."));
        Assert.DoesNotContain(refs, r => r.StartsWith("Microsoft.EntityFrameworkCore"));
        Assert.DoesNotContain(refs, r => r.StartsWith("Microsoft.AspNetCore"));
    }

    [Fact]
    public void Application_DoesNotDependOnInfrastructureOrApi()
    {
        var refs = References(typeof(IPasswordCheckService).Assembly).ToList();
        Assert.DoesNotContain("CyberGuard.Infrastructure", refs);
        Assert.DoesNotContain("CyberGuard.Api", refs);
        Assert.DoesNotContain(refs, r => r.StartsWith("Npgsql"));
    }

    [Fact]
    public void Shared_PasswordEngine_HasNoDependencies()
    {
        var refs = References(typeof(CyberGuard.Shared.PasswordAnalysis.PasswordAnalyzer).Assembly);
        Assert.DoesNotContain(refs, r => r.StartsWith("CyberGuard."));
    }

    [Fact]
    public void PasswordCheck_ContractAndEntity_CannotCarryAPassword()
    {
        // Only numbers, enums, booleans and the length bucket may be sent or stored.
        foreach (var type in new[] { typeof(SavePasswordCheckRequest), typeof(PasswordCheck) })
        {
            var strings = type.GetProperties().Where(p => p.PropertyType == typeof(string)).Select(p => p.Name).ToList();
            Assert.Equal(new[] { "LengthBucket" }, strings);
            Assert.DoesNotContain(type.GetProperties(), p => p.Name.Contains("Password", StringComparison.OrdinalIgnoreCase));
        }
    }

    [Fact]
    public void PiiScan_Entity_HasNoFieldForTheRawText()
    {
        Assert.DoesNotContain(typeof(PiiScan).GetProperties(), p => p.Name is "Text" or "RawText" or "Content");
    }
}
