using System.Text.Json;
using CyberGuard.Domain.Engines;
using CyberGuard.Infrastructure.MachineLearning;

namespace CyberGuard.UnitTests;

/// <summary>
/// Parity gate (design doc 9.7): 1,000 URLs exported by ml/train.py with the feature values
/// computed by ml/features.py must give the same values from the C# extractor, otherwise
/// the model would see different inputs in production than in training.
/// </summary>
public class FeatureParityTests
{
    private sealed record Vector(string url, float[] features);

    private static string FindFile(params string[] parts)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var candidate = Path.Combine(new[] { dir.FullName }.Concat(parts).ToArray());
            if (File.Exists(candidate)) return candidate;
            dir = dir.Parent;
        }

        throw new FileNotFoundException(string.Join('/', parts));
    }

    [Fact]
    public void CSharpExtractor_MatchesPythonFeatures_On1000Urls()
    {
        var vectors = JsonSerializer.Deserialize<List<Vector>>(File.ReadAllText(FindFile("TestData", "parity_vectors.json")))!;
        var meta = ModelMetadata.Load(FindFile("src", "CyberGuard.Infrastructure", "MachineLearning", "models", "metadata.json"));
        var stats = meta.Stats.ToStats();

        Assert.Equal(1000, vectors.Count);
        var mismatches = new List<string>();
        foreach (var v in vectors)
        {
            var actual = UrlFeatureExtractor.ExtractForModel(v.url, stats);
            for (var i = 0; i < actual.Length; i++)
            {
                var tolerance = 1e-4 * Math.Max(1, Math.Abs(v.features[i]));
                if (Math.Abs(actual[i] - v.features[i]) > tolerance)
                {
                    mismatches.Add($"{UrlFeatureExtractor.FeatureNames[i]}: C# {actual[i]} vs Python {v.features[i]} for {v.url}");
                }
            }
        }

        Assert.True(mismatches.Count == 0, string.Join(Environment.NewLine, mismatches.Take(20)));
    }

    [Fact]
    public void Metadata_FeatureList_MatchesExtractor()
    {
        var meta = ModelMetadata.Load(FindFile("src", "CyberGuard.Infrastructure", "MachineLearning", "models", "metadata.json"));
        Assert.Equal(UrlFeatureExtractor.FeatureNames, meta.FeatureNames);
    }

    [Fact]
    public void OnnxModel_LoadsAndScoresPhishingHigherThanLegitimate()
    {
        using var model = new OnnxPhishingModel(
            FindFile("src", "CyberGuard.Infrastructure", "MachineLearning", "models", "phishing_v1.onnx"),
            FindFile("src", "CyberGuard.Infrastructure", "MachineLearning", "models", "metadata.json"));

        var phishing = model.Predict(UrlFeatureExtractor.ExtractForModel("http://paypa1-secure-login.xyz/verify", model.Stats));
        var legit = model.Predict(UrlFeatureExtractor.ExtractForModel("https://en.wikipedia.org/wiki/Phishing", model.Stats));

        Assert.InRange(phishing, 0, 1);
        Assert.InRange(legit, 0, 1);
        Assert.True(phishing > legit, $"phishing {phishing} should be above legit {legit}");
        Assert.Equal("lgbm-v1", model.Version);
    }
}
