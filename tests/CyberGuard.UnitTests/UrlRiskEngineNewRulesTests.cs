using CyberGuard.Domain.Engines;

namespace CyberGuard.UnitTests;

public class UrlRiskEngineNewRulesTests
{
    [Theory]
    [InlineData("https://bit.ly/3abcd", "shortener")]
    [InlineData("https://caseid1008934.firebaseapp.com/", "free-hosting")]
    [InlineData("https://secure-login-account-update.com/", "many-hyphens")]
    [InlineData("http://example.org:8081/", "non-standard-port")]
    [InlineData("https://hbl-verify-online.com/", "brand-in-domain")]
    public void Evaluate_FlagsNewRule(string url, string code)
    {
        Assert.Contains(UrlRiskEngine.Evaluate(url).Reasons, r => r.Code == code);
    }

    [Fact]
    public void Evaluate_RealPakistaniBank_IsNotFlaggedAsImpersonation()
    {
        var result = UrlRiskEngine.Evaluate("https://www.hbl.com/personal");
        Assert.DoesNotContain(result.Reasons, r => r.Code is "brand-in-domain" or "typosquat" or "brand-impersonation");
        Assert.Null(result.ImpersonatedBrand);
    }

    [Fact]
    public void Evaluate_Typosquat_ReportsImitatedBrand()
    {
        Assert.Equal("paypal", UrlRiskEngine.Evaluate("https://paypa1.com/login").ImpersonatedBrand);
    }
}
