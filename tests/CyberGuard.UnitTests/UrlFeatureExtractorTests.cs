using CyberGuard.Domain.Engines;

namespace CyberGuard.UnitTests;

public class UrlFeatureExtractorTests
{
    private static float F(IReadOnlyDictionary<string, float> f, string name) => f[name];

    [Fact]
    public void Extract_AlwaysReturns24FeaturesInSpecOrder()
    {
        var values = UrlFeatureExtractor.Extract("https://www.example.com/");

        Assert.Equal(24, UrlFeatureExtractor.FeatureNames.Count);
        Assert.Equal(24, values.Length);
        Assert.Equal("url_length", UrlFeatureExtractor.FeatureNames[0]);
        Assert.Equal("char_prob", UrlFeatureExtractor.FeatureNames[23]);
    }

    [Fact]
    public void Extract_NormalHttpsUrl_ComputesStructuralFeatures()
    {
        const string url = "https://www.example.com/a/b?x=1&y=2";

        var f = UrlFeatureExtractor.ExtractNamed(url);

        Assert.Equal(url.Length, F(f, "url_length"));
        Assert.Equal("www.example.com".Length, F(f, "host_length"));
        Assert.Equal(4f, F(f, "path_length"));     // "/a/b"
        Assert.Equal(7f, F(f, "query_length"));    // "x=1&y=2"
        Assert.Equal(1f, F(f, "is_https"));
        Assert.Equal(1f, F(f, "num_subdomains"));  // "www"
        Assert.Equal(2f, F(f, "path_segments"));
        Assert.Equal(0f, F(f, "has_at"));
        Assert.Equal(0f, F(f, "has_ip_host"));
    }

    [Fact]
    public void Extract_IpHostWithLoginKeyword_SetsFlags()
    {
        var f = UrlFeatureExtractor.ExtractNamed("http://192.168.0.1:8080/login");

        Assert.Equal(0f, F(f, "is_https"));
        Assert.Equal(1f, F(f, "has_ip_host"));
        Assert.Equal(1f, F(f, "has_port"));
        Assert.Equal(0f, F(f, "num_subdomains")); // an IP has dots but no subdomains
        Assert.Equal(1f, F(f, "keyword_hits"));
        Assert.Equal(10f, F(f, "brand_edit_distance"));
    }

    [Fact]
    public void Extract_AtSymbolAndPunycode_SetsFlags()
    {
        var f = UrlFeatureExtractor.ExtractNamed("https://paypal.com@xn--pple-43d.com/");

        Assert.Equal(1f, F(f, "has_at"));
        Assert.Equal(1f, F(f, "is_punycode"));
    }

    [Fact]
    public void Extract_BrandTyposquat_HasSmallEditDistance()
    {
        var f = UrlFeatureExtractor.ExtractNamed("http://paypa1.com/");

        Assert.Equal(1f, F(f, "brand_edit_distance"));
    }

    [Theory]
    [InlineData("login.paypal.com.evil.co.uk", "evil.co.uk")]
    [InlineData("www.hbl.com.pk", "hbl.com.pk")]
    [InlineData("docs.microsoft.com", "microsoft.com")]
    [InlineData("10.0.0.1", "10.0.0.1")]
    public void RegisteredDomain_UsesMultiPartSuffixes(string host, string expected)
    {
        Assert.Equal(expected, UrlFeatureExtractor.RegisteredDomain(host));
    }

    [Theory]
    [InlineData("HTTPS://www.Example.com/a/b?x=1#top", "example.com/a/b?x=1")]
    [InlineData("https://www.github.com/", "github.com")]
    [InlineData("abreurealty.com/", "abreurealty.com")]
    [InlineData("http://paypa1.xyz:8080/login", "paypa1.xyz:8080/login")]
    public void ModelInput_DropsSchemeWwwFragmentAndLoneSlash(string raw, string expected)
    {
        Assert.Equal(expected, UrlFeatureExtractor.ModelInput(raw));
    }

    [Fact]
    public void Extract_UnseenTld_UsesThePrior()
    {
        var stats = new UrlFeatureStats { TldPrior = 0.25, TldRates = new() { ["com"] = 0.1 } };

        Assert.Equal(0.1f, UrlFeatureExtractor.ExtractNamed("https://a.com", stats)["tld_phish_rate"]);
        Assert.Equal(0.25f, UrlFeatureExtractor.ExtractNamed("https://a.zzz", stats)["tld_phish_rate"]);
    }

    [Fact]
    public void Extract_Null_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => UrlFeatureExtractor.Extract(null!));
    }
}
