namespace CyberGuard.Shared.PasswordAnalysis;

public enum PasswordRatingResult
{
    Weak,
    Fair,
    Strong
}

public record PasswordAnalysisResult(
    double EntropyBits,
    int Score,
    PasswordRatingResult Rating,
    string LengthBucket,
    bool MatchedCommonOrWordlist,
    string? MatchReason,
    bool HasMinLength,
    bool HasUpperAndLower,
    bool HasDigit,
    bool HasSymbol,
    bool NoRepeatedPatterns,
    IReadOnlyList<string> Suggestions);

/// <summary>
/// Shared password-strength engine (UC-04, US-06). It runs entirely on the client (Blazor
/// WebAssembly in the browser, or the MAUI app) so the raw password never reaches the API -
/// only the summary returned by <see cref="Analyze"/> is sent when the user saves a result
/// (NFR-01). Rating: Weak below 40 bits or any list match, Fair 40-59, Strong 60+.
/// </summary>
public static class PasswordAnalyzer
{
    public const int MinLength = 12;

    /// <summary>Most common leaked passwords (subset of public breach top lists).</summary>
    public static readonly HashSet<string> CommonPasswords = new(StringComparer.OrdinalIgnoreCase)
    {
        "password", "password1", "password12", "password123", "passw0rd", "p@ssw0rd", "p@ssword",
        "123456", "1234567", "12345678", "123456789", "1234567890", "12345", "1234", "123123",
        "111111", "000000", "654321", "666666", "121212", "112233", "123321", "987654321",
        "qwerty", "qwerty123", "qwertyuiop", "asdfgh", "asdfghjkl", "zxcvbnm", "1q2w3e4r", "1qaz2wsx",
        "abc123", "abcd1234", "letmein", "welcome", "welcome1", "welcome123", "iloveyou", "admin",
        "admin123", "administrator", "root", "toor", "login", "master", "monkey", "dragon", "shadow",
        "sunshine", "princess", "football", "baseball", "cricket", "superman", "batman", "trustno1",
        "starwars", "whatever", "freedom", "hello", "hello123", "secret", "charlie", "michael",
        "jordan", "jennifer", "hunter", "hunter2", "pakistan", "pakistan123", "pakistan1947", "lahore",
        "karachi", "islamabad", "allah", "bismillah", "786786", "786", "khan123", "changeme",
        "default", "guest", "test", "test123", "qazwsx", "zaq12wsx", "computer", "internet",
        "google", "facebook", "samsung", "iphone", "mustang", "ferrari", "liverpool", "chelsea",
        "arsenal", "barcelona", "realmadrid", "summer", "winter", "spring", "autumn", "love",
        "lovely", "angel", "flower", "baby", "family", "friends", "money", "killer", "pepper"
    };

    private static readonly string[] KeyboardRows = { "qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890" };

    private static readonly Dictionary<char, char> Substitutions = new()
    {
        ['@'] = 'a', ['4'] = 'a', ['0'] = 'o', ['3'] = 'e', ['1'] = 'i', ['!'] = 'i',
        ['$'] = 's', ['5'] = 's', ['7'] = 't', ['+'] = 't', ['8'] = 'b', ['9'] = 'g'
    };

    public static PasswordAnalysisResult Analyze(string password, IEnumerable<string>? customWordlist = null)
    {
        ArgumentNullException.ThrowIfNull(password);

        var hasLower = password.Any(char.IsLower);
        var hasUpper = password.Any(char.IsUpper);
        var hasDigit = password.Any(char.IsDigit);
        var hasSymbol = password.Any(c => !char.IsLetterOrDigit(c));
        var hasMinLength = password.Length >= MinLength;
        var noRepeated = !HasRepeatedPattern(password) && !HasKeyboardWalk(password);

        var matchReason = FindListMatch(password, customWordlist);
        var matched = matchReason is not null;

        var entropy = CalculateEntropyBits(password);
        if (!noRepeated) entropy *= 0.75; // patterns are easier to guess than random characters

        var rating = matched || entropy < 40
            ? PasswordRatingResult.Weak
            : entropy < 60 ? PasswordRatingResult.Fair : PasswordRatingResult.Strong;

        var score = (int)Math.Round(Math.Clamp(entropy / 80.0 * 100.0, 0, 100));
        if (matched) score = Math.Min(score, 20);

        var suggestions = new List<string>();
        if (!hasMinLength) suggestions.Add($"Use at least {MinLength} characters.");
        if (!(hasUpper && hasLower)) suggestions.Add("Mix upper- and lower-case letters.");
        if (!hasDigit) suggestions.Add("Add a number.");
        if (!hasSymbol) suggestions.Add("Add a symbol such as ! # or %.");
        if (!noRepeated) suggestions.Add("Avoid repeated characters and keyboard patterns.");
        if (matched) suggestions.Add("Avoid common passwords and personal words.");

        return new PasswordAnalysisResult(
            Math.Round(entropy, 1), score, rating, LengthBucketOf(password.Length), matched, matchReason,
            hasMinLength, hasUpper && hasLower, hasDigit, hasSymbol, noRepeated, suggestions);
    }

    public static string LengthBucketOf(int length) => length switch
    {
        < 8 => "<8",
        < 12 => "8-11",
        < 16 => "12-15",
        < 20 => "16-19",
        _ => "20+"
    };

    public static double CalculateEntropyBits(string password)
    {
        if (string.IsNullOrEmpty(password)) return 0;

        var poolSize = 0;
        if (password.Any(char.IsLower)) poolSize += 26;
        if (password.Any(char.IsUpper)) poolSize += 26;
        if (password.Any(char.IsDigit)) poolSize += 10;
        if (password.Any(c => !char.IsLetterOrDigit(c))) poolSize += 32;

        return poolSize == 0 ? 0 : password.Length * Math.Log2(poolSize);
    }

    /// <summary>Lower-cases and undoes common substitutions (a-@, o-0, e-3 ...) - US-09.</summary>
    public static string Normalize(string value)
    {
        var chars = value.ToLowerInvariant().Select(c => Substitutions.TryGetValue(c, out var r) ? r : c);
        return new string(chars.ToArray());
    }

    private static string? FindListMatch(string password, IEnumerable<string>? customWordlist)
    {
        var lower = password.ToLowerInvariant();
        var normalized = Normalize(password);

        // "Karachi2024!" -> "karachi": common base words with digits/symbols added at either end.
        var core = lower.Trim("0123456789!@#$%^&*()_-+=.?~ ".ToCharArray());
        var candidates = new[] { lower, normalized, core, Normalize(core) };
        if (candidates.Any(c => c.Length > 0 && CommonPasswords.Contains(c)))
        {
            return "Based on a commonly leaked password.";
        }

        // Longer common words hidden inside the password ("mypassword99", "ilovepakistan").
        var hidden = CommonPasswords.FirstOrDefault(c => c.Length >= 8 && c.All(char.IsLetter) &&
                                                         (lower.Contains(c) || normalized.Contains(c)));
        if (hidden is not null)
        {
            return $"Contains the common word \"{hidden}\".";
        }

        if (customWordlist is null) return null;
        foreach (var word in customWordlist)
        {
            if (string.IsNullOrWhiteSpace(word) || word.Trim().Length < 3) continue;
            var plain = word.Trim().ToLowerInvariant();
            if (lower.Contains(plain) || normalized.Contains(Normalize(plain)))
            {
                return $"Contains a word from your wordlist (\"{word.Trim()}\").";
            }
        }

        return null;
    }

    private static bool HasRepeatedPattern(string password)
    {
        for (var i = 0; i + 3 < password.Length; i++)
        {
            if (password[i] == password[i + 1] && password[i + 1] == password[i + 2] && password[i + 2] == password[i + 3])
            {
                return true;
            }
        }

        for (var len = 2; len <= password.Length / 2; len++)
        {
            for (var i = 0; i + 2 * len <= password.Length; i++)
            {
                if (string.CompareOrdinal(password, i, password, i + len, len) == 0 && len * 2 >= password.Length / 2)
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool HasKeyboardWalk(string password)
    {
        var lower = password.ToLowerInvariant();
        foreach (var row in KeyboardRows)
        {
            for (var i = 0; i + 4 <= row.Length; i++)
            {
                var walk = row.Substring(i, 4);
                if (lower.Contains(walk) || lower.Contains(new string(walk.Reverse().ToArray()))) return true;
            }
        }

        return false;
    }
}
