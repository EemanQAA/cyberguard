using CyberGuard.Domain.Engines;
using CyberGuard.Domain.Enums;

namespace CyberGuard.UnitTests;

public class PiiDetectorTests
{
    private const string Sample =
        "contact: ali.khan@example.com\n" +
        "cnic = 35202-1234567-1\n" +
        "phone: +92 300 1234567\n" +
        "AWS_KEY=AKIAIOSFODNN7EXAMPLE\n" +
        "card: 4111 1111 1111 1111\n" +
        "# nothing sensitive on this line";

    [Fact]
    public void Scan_FindsEveryKindInTheMockup_WithLineNumbers()
    {
        var findings = PiiDetector.Scan(Sample);

        Assert.Contains(findings, f => f.Type == "Email address" && f.Line == 1);
        Assert.Contains(findings, f => f.Type == "CNIC" && f.Line == 2);
        Assert.Contains(findings, f => f.Type == "Phone number" && f.Line == 3);
        Assert.Contains(findings, f => f.Type == "AWS access key" && f.Line == 4);
        Assert.Contains(findings, f => f.Type == "Card number (Luhn valid)" && f.Line == 5);
        Assert.DoesNotContain(findings, f => f.Line == 6);
    }

    [Fact]
    public void Scan_MasksValues_NeverReturnsTheOriginal()
    {
        var findings = PiiDetector.Scan(Sample);

        Assert.Equal("4111 **** **** 1111", findings.Single(f => f.Type.StartsWith("Card")).Masked);
        Assert.DoesNotContain(findings, f => f.Masked.Contains("35202-1234567-1"));
        Assert.DoesNotContain(findings, f => f.Masked.Contains("AKIAIOSFODNN7EXAMPLE"));
        Assert.DoesNotContain(findings, f => f.Masked.Contains("ali.khan@example.com"));
    }

    [Fact]
    public void Scan_CardThatFailsLuhn_IsNotReported()
    {
        Assert.DoesNotContain(PiiDetector.Scan("order 4111 1111 1111 1112"), f => f.Type.StartsWith("Card"));
    }

    [Theory]
    [InlineData("-----BEGIN RSA PRIVATE KEY-----", "Private key")]
    [InlineData("token: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.abcdefghijk", "JWT")]
    [InlineData("db_password = Sup3rSecret!", "Password in text")]
    [InlineData("ghp_abcdefghijklmnopqrstuvwxyz0123456789", "GitHub token")]
    public void Scan_DetectsSecrets(string text, string type)
    {
        var finding = Assert.Single(PiiDetector.Scan(text), f => f.Type == type);
        Assert.Equal(PiiSeverity.High, finding.Severity);
    }

    [Fact]
    public void RiskOf_IsHighWhenAnyHighSeverityFinding()
    {
        Assert.Equal(RiskLevel.High, PiiDetector.RiskOf(PiiDetector.Scan(Sample)));
        Assert.Equal(RiskLevel.Low, PiiDetector.RiskOf(PiiDetector.Scan("hello world")));
        Assert.Equal(RiskLevel.Medium, PiiDetector.RiskOf(PiiDetector.Scan("mail me at a.b@example.org")));
    }
}
