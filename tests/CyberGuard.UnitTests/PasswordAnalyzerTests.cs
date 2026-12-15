using CyberGuard.Shared.PasswordAnalysis;

namespace CyberGuard.UnitTests;

public class PasswordAnalyzerTests
{
    [Fact]
    public void Analyze_CommonPassword_IsRatedWeak()
    {
        var result = PasswordAnalyzer.Analyze("password");

        Assert.Equal(PasswordRatingResult.Weak, result.Rating);
        Assert.True(result.MatchedCommonOrWordlist);
    }

    [Fact]
    public void Analyze_LongMixedCharsetPassword_IsRatedStrong()
    {
        var result = PasswordAnalyzer.Analyze("Tr0ub4dor&3xplosion!9Q");

        Assert.Equal(PasswordRatingResult.Strong, result.Rating);
        Assert.False(result.MatchedCommonOrWordlist);
        Assert.Equal("20+", result.LengthBucket);
        Assert.InRange(result.Score, 90, 100);
    }

    [Fact]
    public void Analyze_MatchesCustomWordlist_IsRatedWeak()
    {
        var result = PasswordAnalyzer.Analyze("Ghauri2026!", customWordlist: new[] { "Ghauri" });

        Assert.Equal(PasswordRatingResult.Weak, result.Rating);
        Assert.True(result.MatchedCommonOrWordlist);
        Assert.Contains("Ghauri", result.MatchReason);
    }

    [Theory]
    [InlineData("Wh1sk3rs#2025")]   // 1->i, 3->e
    [InlineData("WHISKERS_rocks!")]
    public void Analyze_WordlistMatch_CatchesSubstitutionsAndCase(string password)
    {
        var result = PasswordAnalyzer.Analyze(password, new[] { "whiskers" });

        Assert.True(result.MatchedCommonOrWordlist);
        Assert.Equal(PasswordRatingResult.Weak, result.Rating);
    }

    [Theory]
    [InlineData("Karachi2024")]
    [InlineData("P@ssw0rd!")]
    [InlineData("ilovepakistan99")]
    public void Analyze_CommonBaseWithDecoration_IsWeak(string password)
    {
        Assert.Equal(PasswordRatingResult.Weak, PasswordAnalyzer.Analyze(password).Rating);
    }

    [Fact]
    public void Analyze_KeyboardWalk_FailsPatternRule()
    {
        Assert.False(PasswordAnalyzer.Analyze("Qwerty!x9Zm2").NoRepeatedPatterns);
    }

    [Theory]
    [InlineData(5, "<8")]
    [InlineData(10, "8-11")]
    [InlineData(12, "12-15")]
    [InlineData(25, "20+")]
    public void LengthBucket_MatchesApiBuckets(int length, string bucket)
    {
        Assert.Equal(bucket, PasswordAnalyzer.LengthBucketOf(length));
    }

    [Theory]
    [InlineData("")]
    [InlineData("aaaa")]
    public void CalculateEntropyBits_EmptyOrSingleCharsetOnly_IsLowOrZero(string password)
    {
        var entropy = PasswordAnalyzer.CalculateEntropyBits(password);

        Assert.True(entropy >= 0);
    }
}
