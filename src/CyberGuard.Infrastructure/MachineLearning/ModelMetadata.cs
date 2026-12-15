using System.Text.Json;
using System.Text.Json.Serialization;
using CyberGuard.Domain.Engines;

namespace CyberGuard.Infrastructure.MachineLearning;

/// <summary>metadata.json written by ml/train.py: version, threshold, calibration table, fold statistics, metrics.</summary>
public sealed class ModelMetadata
{
    [JsonPropertyName("version")] public string Version { get; init; } = "";
    [JsonPropertyName("algorithm")] public string Algorithm { get; init; } = "";
    [JsonPropertyName("feature_names")] public List<string> FeatureNames { get; init; } = new();
    [JsonPropertyName("model_input")] public string ModelInput { get; init; } = "registered_domain";
    [JsonPropertyName("threshold")] public double Threshold { get; init; }
    [JsonPropertyName("calibration")] public CalibrationTable Calibration { get; init; } = new();
    [JsonPropertyName("stats")] public StatsJson Stats { get; init; } = new();
    [JsonPropertyName("metrics")] public JsonElement Metrics { get; init; }
    [JsonPropertyName("onnx_sha256")] public string? OnnxSha256 { get; init; }

    public sealed class StatsJson
    {
        [JsonPropertyName("tld_rates")] public Dictionary<string, double> TldRates { get; init; } = new();
        [JsonPropertyName("tld_prior")] public double TldPrior { get; init; } = 0.5;
        [JsonPropertyName("char_probs")] public Dictionary<string, double> CharProbs { get; init; } = new();
        [JsonPropertyName("char_floor")] public double CharFloor { get; init; } = 1e-6;

        public UrlFeatureStats ToStats() => new()
        {
            TldRates = TldRates,
            TldPrior = TldPrior,
            CharProbs = CharProbs,
            CharFloor = CharFloor
        };
    }

    public static ModelMetadata Load(string path) =>
        JsonSerializer.Deserialize<ModelMetadata>(File.ReadAllText(path))
        ?? throw new InvalidDataException($"Could not read model metadata from {path}.");
}

/// <summary>
/// Isotonic calibration exported as a step table (x thresholds -> y values). Applied by
/// binary search and linear interpolation, matching sklearn's IsotonicRegression.predict.
/// </summary>
public sealed class CalibrationTable
{
    [JsonPropertyName("x")] public double[] X { get; init; } = Array.Empty<double>();
    [JsonPropertyName("y")] public double[] Y { get; init; } = Array.Empty<double>();

    public double Apply(double raw)
    {
        if (X.Length == 0) return raw;
        if (raw <= X[0]) return Y[0];
        if (raw >= X[^1]) return Y[^1];

        var hi = Array.BinarySearch(X, raw);
        if (hi >= 0) return Y[hi];
        hi = ~hi;
        var lo = hi - 1;
        var t = (raw - X[lo]) / (X[hi] - X[lo]);
        return Y[lo] + t * (Y[hi] - Y[lo]);
    }
}
