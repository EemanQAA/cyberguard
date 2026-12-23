using System.Text.RegularExpressions;

namespace CyberGuard.Domain.Engines;

/// <summary>Training-fold statistics loaded from metadata.json (design doc 9.3 "fold-safe statistics").</summary>
public sealed class UrlFeatureStats
{
    public Dictionary<string, double> TldRates { get; init; } = new();
    public double TldPrior { get; init; } = 0.5;
    public Dictionary<string, double> CharProbs { get; init; } = new();
    public double CharFloor { get; init; } = 1e-6;

    public static UrlFeatureStats Empty { get; } = new();
}

/// <summary>
/// Turns a raw URL into the 24 URL-only features of the ML phishing model (design doc
/// Table 17). Pure, framework-free and deterministic: the server never fetches the URL.
///
/// IMPORTANT: this is the C# half of a shared specification - ml/features.py is the Python
/// half used for training. Both use the same hand-written URL parser and ASCII-only
/// character classes so they give identical values. FeatureParityTests checks 1,000 URLs
/// exported by the training script; change both files together or that test fails.
/// </summary>
public static class UrlFeatureExtractor
{
    /// <summary>Stable feature order. The ONNX model expects the values in exactly this order.</summary>
    public static readonly IReadOnlyList<string> FeatureNames = new[]
    {
        "url_length", "host_length", "path_length", "query_length", "num_subdomains",
        "num_dots", "num_hyphens", "digit_ratio", "letter_ratio", "special_chars",
        "has_at", "has_ip_host", "is_https", "has_port", "is_punycode",
        "double_slash_in_path", "path_segments", "host_entropy", "longest_token",
        "keyword_hits", "brand_edit_distance", "char_continuation", "tld_phish_rate",
        "char_prob"
    };

    public static readonly IReadOnlyList<string> Keywords = new[]
    {
        "login", "signin", "verify", "secure", "account", "update", "bank", "confirm",
        "password", "webscr", "ebayisapi", "lucky", "bonus", "free", "wallet", "support"
    };

    public static readonly IReadOnlyList<string> Brands = new[]
    {
        "paypal", "google", "microsoft", "apple", "amazon", "facebook", "instagram", "netflix",
        "whatsapp", "linkedin", "twitter", "outlook", "office", "live", "yahoo", "dropbox",
        "adobe", "github", "steam", "binance", "coinbase", "blockchain", "ebay", "walmart",
        "chase", "wellsfargo", "bankofamerica", "citibank", "hsbc", "barclays", "santander",
        "americanexpress", "visa", "mastercard", "dhl", "fedex", "ups", "usps", "alibaba",
        "aliexpress", "spotify", "tiktok", "telegram", "zoom", "docusign", "icloud", "irs",
        "hbl", "ubl", "meezanbank", "bankalfalah", "mcb", "allied", "easypaisa", "jazzcash",
        "jazz", "telenor", "zong", "ufone", "daraz", "nadra", "fbr", "sadapay", "nayapay"
    };

    private static readonly HashSet<string> MultiPartSuffixes = new(StringComparer.Ordinal)
    {
        "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk",
        "com.pk", "org.pk", "edu.pk", "gov.pk", "net.pk", "web.pk",
        "com.au", "net.au", "org.au", "edu.au", "gov.au",
        "co.in", "net.in", "org.in", "gov.in", "ac.in",
        "co.jp", "ne.jp", "or.jp", "com.br", "net.br", "org.br", "gov.br",
        "com.cn", "net.cn", "org.cn", "com.tr", "org.tr", "gov.tr",
        "co.za", "org.za", "com.mx", "org.mx", "co.nz", "org.nz",
        "com.sg", "com.my", "co.kr", "or.kr", "com.ar", "com.ng", "co.id",
        "com.hk", "com.tw", "com.sa", "com.eg", "com.vn", "com.ph", "com.ua",
        "co.il", "com.co", "com.pe", "com.bd", "com.np", "com.lk"
    };

    private static readonly Regex Ipv4 = new(@"^[0-9]{1,3}(\.[0-9]{1,3}){3}$", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    private static readonly char[] TrimChars = { ' ', '\t', '\r', '\n' };
    private const string Special = "@~%=&_";

    public sealed record ParsedUrl(string Scheme, string Host, string Port, string Path, string Query);

    public static ParsedUrl Parse(string raw)
    {
        var s = raw.Trim(TrimChars);
        string scheme, rest;
        var idx = s.IndexOf("://", StringComparison.Ordinal);
        if (idx >= 0)
        {
            scheme = AsciiLower(s[..idx]);
            rest = s[(idx + 3)..];
        }
        else
        {
            scheme = "";
            rest = s;
        }

        var cut = rest.Length;
        foreach (var ch in "/?#")
        {
            var p = rest.IndexOf(ch);
            if (p >= 0 && p < cut) cut = p;
        }

        var authority = rest[..cut];
        var remainder = rest[cut..];

        var at = authority.LastIndexOf('@');
        var hostport = at >= 0 ? authority[(at + 1)..] : authority;

        var port = "";
        string host;
        if (hostport.StartsWith('['))
        {
            var end = hostport.IndexOf(']');
            if (end >= 0)
            {
                host = hostport[1..end];
                var after = hostport[(end + 1)..];
                if (after.StartsWith(':')) port = after[1..];
            }
            else
            {
                host = hostport[1..];
            }
        }
        else
        {
            var colon = hostport.LastIndexOf(':');
            if (colon >= 0)
            {
                host = hostport[..colon];
                port = hostport[(colon + 1)..];
            }
            else
            {
                host = hostport;
            }
        }

        host = AsciiLower(host).TrimEnd('.');

        var hash = remainder.IndexOf('#');
        if (hash >= 0) remainder = remainder[..hash];
        var q = remainder.IndexOf('?');
        var path = q >= 0 ? remainder[..q] : remainder;
        var query = q >= 0 ? remainder[(q + 1)..] : "";
        return new ParsedUrl(scheme, host, port, path, query);
    }

    public static bool IsIpHost(string host) => Ipv4.IsMatch(host) || host.Contains(':');

    private static string[] Labels(string host) => host.Split('.', StringSplitOptions.RemoveEmptyEntries);

    public static string RegisteredDomain(string host)
    {
        if (host.Length == 0 || IsIpHost(host)) return host;
        var labels = Labels(host);
        if (labels.Length <= 2) return string.Join('.', labels);
        var lastTwo = labels[^2] + "." + labels[^1];
        var keep = MultiPartSuffixes.Contains(lastTwo) ? 3 : 2;
        return string.Join('.', labels[^keep..]);
    }

    public static string TldOf(string host)
    {
        if (host.Length == 0 || IsIpHost(host)) return "<ip>";
        var labels = Labels(host);
        return labels.Length > 0 ? labels[^1] : "";
    }

    public static int Levenshtein(string a, string b)
    {
        if (a == b) return 0;
        var prev = new int[b.Length + 1];
        var cur = new int[b.Length + 1];
        for (var j = 0; j <= b.Length; j++) prev[j] = j;
        for (var i = 1; i <= a.Length; i++)
        {
            cur[0] = i;
            for (var j = 1; j <= b.Length; j++)
            {
                var cost = a[i - 1] == b[j - 1] ? 0 : 1;
                cur[j] = Math.Min(Math.Min(prev[j] + 1, cur[j - 1] + 1), prev[j - 1] + cost);
            }

            (prev, cur) = (cur, prev);
        }

        return prev[b.Length];
    }

    public static double ShannonEntropy(string text)
    {
        if (text.Length == 0) return 0;
        var counts = new SortedDictionary<char, int>();
        foreach (var c in text) counts[c] = counts.TryGetValue(c, out var k) ? k + 1 : 1;
        double total = 0;
        foreach (var count in counts.Values)
        {
            var p = (double)count / text.Length;
            total -= p * Math.Log2(p);
        }

        return total;
    }

    /// <summary>Extracts the 24 features in <see cref="FeatureNames"/> order.</summary>
    public static float[] Extract(string rawUrl, UrlFeatureStats? stats = null)
    {
        ArgumentNullException.ThrowIfNull(rawUrl);
        stats ??= UrlFeatureStats.Empty;

        var s = rawUrl.Trim(TrimChars);
        var p = Parse(s);
        var host = p.Host;
        var n = s.Length;
        var ip = IsIpHost(host);

        var reg = RegisteredDomain(host);
        var numSub = host.Length == 0 || ip ? 0 : Math.Max(0, Labels(host).Length - reg.Split('.').Length);

        int digits = 0, letters = 0, special = 0, hyphens = 0;
        foreach (var c in s)
        {
            if (IsDigit(c)) digits++;
            else if (IsLetter(c)) letters++;
            if (Special.IndexOf(c) >= 0) special++;
            if (c == '-') hyphens++;
        }

        var defaultPort = p.Scheme switch { "http" => "80", "https" => "443", _ => "" };
        var hasPort = p.Port.Length > 0 && p.Port != defaultPort;

        int longestToken = 0, run = 0;
        foreach (var c in s)
        {
            if (IsDigit(c) || IsLetter(c))
            {
                run++;
                longestToken = Math.Max(longestToken, run);
            }
            else
            {
                run = 0;
            }
        }

        var lower = AsciiLower(s);
        var keywordHits = Keywords.Count(k => lower.Contains(k, StringComparison.Ordinal));

        int brandDist;
        if (host.Length == 0 || ip)
        {
            brandDist = 10;
        }
        else
        {
            var name = reg.Split('.')[0];
            brandDist = Math.Min(10, Brands.Min(b => Levenshtein(name, b)));
        }

        int longestRun = 0;
        run = 0;
        var prevClass = -1;
        foreach (var c in s)
        {
            var cls = IsLetter(c) ? 0 : IsDigit(c) ? 1 : 2;
            run = cls == prevClass ? run + 1 : 1;
            prevClass = cls;
            longestRun = Math.Max(longestRun, run);
        }

        var tldRate = stats.TldRates.TryGetValue(TldOf(host), out var r) ? r : stats.TldPrior;

        double charProb = 0;
        if (n > 0)
        {
            double sum = 0;
            foreach (var c in lower) sum += stats.CharProbs.TryGetValue(c.ToString(), out var cp) ? cp : stats.CharFloor;
            charProb = sum / n;
        }

        var values = new double[]
        {
            n,
            host.Length,
            p.Path.Length,
            p.Query.Length,
            numSub,
            host.Count(c => c == '.'),
            hyphens,
            n > 0 ? (double)digits / n : 0,
            n > 0 ? (double)letters / n : 0,
            special,
            s.Contains('@') ? 1 : 0,
            ip ? 1 : 0,
            p.Scheme == "https" ? 1 : 0,
            hasPort ? 1 : 0,
            host.Contains("xn--", StringComparison.Ordinal) ? 1 : 0,
            p.Path.Contains("//", StringComparison.Ordinal) ? 1 : 0,
            p.Path.Split('/', StringSplitOptions.RemoveEmptyEntries).Length,
            ShannonEntropy(host),
            longestToken,
            keywordHits,
            brandDist,
            n > 0 ? (double)longestRun / n : 0,
            tldRate,
            charProb
        };

        return values.Select(v => (float)v).ToArray();
    }

    /// <summary>
    /// Canonical form of a URL that the model scores (design doc 9.3, shortcut removal): the
    /// scheme and a leading "www." are removed, the host is lower-cased, the fragment is
    /// dropped and a lone trailing "/" is removed. "HTTPS://www.Example.com/a?x=1#top" becomes
    /// "example.com/a?x=1". Must match model_input() in ml/features.py exactly. The scheme is
    /// judged by the heuristic rules instead.
    /// </summary>
    public static string ModelInput(string rawUrl)
    {
        var s = rawUrl.Trim(TrimChars);
        var idx = s.IndexOf("://", StringComparison.Ordinal);
        if (idx >= 0) s = s[(idx + 3)..];

        var cut = s.Length;
        foreach (var ch in "/?#")
        {
            var p = s.IndexOf(ch);
            if (p >= 0 && p < cut) cut = p;
        }

        var host = AsciiLower(s[..cut]);
        var rest = s[cut..];
        if (host.StartsWith("www.", StringComparison.Ordinal)) host = host[4..];
        var hash = rest.IndexOf('#');
        if (hash >= 0) rest = rest[..hash];
        if (rest == "/") rest = "";
        return host + rest;
    }

    /// <summary>The 24 features the ONNX model receives for <paramref name="rawUrl"/>.</summary>
    public static float[] ExtractForModel(string rawUrl, UrlFeatureStats? stats = null) =>
        Extract(ModelInput(rawUrl), stats);

    /// <summary>Convenience view used by tests and the API's debug output.</summary>
    public static IReadOnlyDictionary<string, float> ExtractNamed(string rawUrl, UrlFeatureStats? stats = null)
    {
        var values = Extract(rawUrl, stats);
        return FeatureNames.Select((name, i) => (name, i)).ToDictionary(x => x.name, x => values[x.i]);
    }

    private static bool IsDigit(char c) => c is >= '0' and <= '9';
    private static bool IsLetter(char c) => c is >= 'a' and <= 'z' or >= 'A' and <= 'Z';

    private static string AsciiLower(string s) =>
        string.Create(s.Length, s, (span, src) =>
        {
            for (var i = 0; i < src.Length; i++)
            {
                var c = src[i];
                span[i] = c is >= 'A' and <= 'Z' ? (char)(c + 32) : c;
            }
        });
}
