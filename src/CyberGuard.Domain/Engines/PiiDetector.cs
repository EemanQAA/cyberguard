using System.Text.RegularExpressions;

namespace CyberGuard.Domain.Engines;

public enum PiiSeverity
{
    Low,
    Medium,
    High
}

/// <summary>One masked finding. The original value is never kept - only Masked.</summary>
public record PiiFinding(string Type, string Masked, int Line, PiiSeverity Severity);

/// <summary>Strategy interface: one detector per kind of sensitive value (design doc Section 5).</summary>
public interface IPiiDetector
{
    string Type { get; }
    PiiSeverity Severity { get; }
    IEnumerable<string> Find(string line);
    string Mask(string value);
}

/// <summary>A detector defined by one regular expression and an optional validator.</summary>
public sealed class RegexPiiDetector : IPiiDetector
{
    private readonly Regex _regex;
    private readonly Func<string, bool>? _validate;
    private readonly Func<string, string> _mask;

    public RegexPiiDetector(string type, PiiSeverity severity, string pattern,
        Func<string, string> mask, Func<string, bool>? validate = null)
    {
        Type = type;
        Severity = severity;
        _regex = new Regex(pattern, RegexOptions.Compiled | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(250));
        _mask = mask;
        _validate = validate;
    }

    public string Type { get; }
    public PiiSeverity Severity { get; }

    public IEnumerable<string> Find(string line)
    {
        foreach (Match m in _regex.Matches(line))
        {
            var value = m.Groups["v"].Success ? m.Groups["v"].Value : m.Value;
            if (_validate is null || _validate(value))
            {
                yield return value;
            }
        }
    }

    public string Mask(string value) => _mask(value);
}

/// <summary>
/// PII / secret scanner (UC-06, US-17, US-18). Runs every detector line by line over the
/// in-memory text and returns masked findings with line numbers. The caller discards the
/// raw text immediately afterwards; nothing here stores or logs it.
/// New detectors are added to <see cref="Detectors"/> without touching the engine (Open/Closed).
/// </summary>
public static class PiiDetector
{
    public const int MaxTextLength = 100 * 1024;

    public static readonly IReadOnlyList<IPiiDetector> Detectors = new IPiiDetector[]
    {
        new RegexPiiDetector("Private key", PiiSeverity.High,
            @"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----",
            _ => "-----BEGIN PRIVATE KEY----- [redacted]"),
        new RegexPiiDetector("AWS access key", PiiSeverity.High, @"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", v => MaskKeepEnds(v, 4, 4)),
        new RegexPiiDetector("Google API key", PiiSeverity.High, @"\bAIza[0-9A-Za-z_\-]{35}\b", v => MaskKeepEnds(v, 4, 4)),
        new RegexPiiDetector("GitHub token", PiiSeverity.High, @"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b", v => MaskKeepEnds(v, 4, 4)),
        new RegexPiiDetector("Slack token", PiiSeverity.High, @"\bxox[baprs]-[A-Za-z0-9-]{10,}\b", v => MaskKeepEnds(v, 5, 4)),
        new RegexPiiDetector("Stripe secret key", PiiSeverity.High, @"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b", v => MaskKeepEnds(v, 8, 4)),
        new RegexPiiDetector("OpenAI-style API key", PiiSeverity.High, @"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b", v => MaskKeepEnds(v, 3, 4)),
        new RegexPiiDetector("JWT", PiiSeverity.High, @"\beyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b", v => MaskKeepEnds(v, 6, 4)),
        new RegexPiiDetector("Password in text", PiiSeverity.High,
            @"(?i)(?<![A-Za-z])(?:password|passwd|pwd|secret|api[_-]?key)\s*[:=]\s*[""']?(?<v>[^\s""',;]{4,})",
            v => new string('*', Math.Min(v.Length, 8))),
        new RegexPiiDetector("Card number (Luhn valid)", PiiSeverity.High, @"\b(?:\d[ -]?){12,18}\d\b", MaskCard, IsCard),
        new RegexPiiDetector("CNIC", PiiSeverity.Medium, @"\b\d{5}-\d{7}-\d\b", v => v[..2] + "***-*******-" + v[^1..]),
        new RegexPiiDetector("IBAN", PiiSeverity.Medium, @"\bPK\d{2}[A-Z]{4}\d{16}\b", v => MaskKeepEnds(v, 4, 4)),
        new RegexPiiDetector("Phone number", PiiSeverity.Low, @"(?<![\d+])(?:\+92|0092|0)[\s-]?3\d{2}[\s-]?\d{7}\b", v => MaskKeepEnds(Digits(v), 2, 2)),
        new RegexPiiDetector("Email address", PiiSeverity.Low, @"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", MaskEmail),
    };

    public static IReadOnlyList<PiiFinding> Scan(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var findings = new List<PiiFinding>();
        var lines = text.Replace("\r\n", "\n").Split('\n');

        for (var i = 0; i < lines.Length; i++)
        {
            var line = lines[i];
            var seen = new HashSet<string>();
            foreach (var detector in Detectors)
            {
                IEnumerable<string> matches;
                try
                {
                    matches = detector.Find(line).ToList();
                }
                catch (RegexMatchTimeoutException)
                {
                    continue;
                }

                foreach (var value in matches)
                {
                    // A JWT also looks like other tokens; report each value once per line.
                    if (!seen.Add(value)) continue;
                    findings.Add(new PiiFinding(detector.Type, detector.Mask(value), i + 1, detector.Severity));
                }
            }
        }

        return findings;
    }

    public static Enums.RiskLevel RiskOf(IReadOnlyList<PiiFinding> findings) =>
        findings.Any(f => f.Severity == PiiSeverity.High) ? Enums.RiskLevel.High
        : findings.Any(f => f.Severity == PiiSeverity.Medium) ? Enums.RiskLevel.Medium
        : findings.Count > 0 ? Enums.RiskLevel.Medium
        : Enums.RiskLevel.Low;

    public static bool IsLuhnValid(string digits)
    {
        var sum = 0;
        var alternate = false;
        for (var i = digits.Length - 1; i >= 0; i--)
        {
            var n = digits[i] - '0';
            if (alternate)
            {
                n *= 2;
                if (n > 9) n -= 9;
            }

            sum += n;
            alternate = !alternate;
        }

        return sum % 10 == 0;
    }

    private static bool IsCard(string value)
    {
        var d = Digits(value);
        return d.Length is >= 13 and <= 19 && d.Distinct().Count() > 1 && IsLuhnValid(d);
    }

    private static string Digits(string value) => new(value.Where(char.IsAsciiDigit).ToArray());

    /// <summary>4111111111111111 -> "4111 **** **** 1111" (US-18 example).</summary>
    private static string MaskCard(string value)
    {
        var d = Digits(value);
        var middle = string.Join(" ", Enumerable.Repeat("****", Math.Max(1, (d.Length - 8 + 3) / 4)));
        return $"{d[..4]} {middle} {d[^4..]}";
    }

    private static string MaskKeepEnds(string value, int head, int tail) =>
        value.Length <= head + tail ? new string('*', value.Length)
            : value[..head] + new string('*', Math.Min(12, value.Length - head - tail)) + value[^tail..];

    private static string MaskEmail(string email)
    {
        var at = email.IndexOf('@');
        if (at <= 1) return "***" + email[at..];
        return email[0] + new string('*', Math.Max(1, at - 2)) + email[(at - 1)..];
    }
}
