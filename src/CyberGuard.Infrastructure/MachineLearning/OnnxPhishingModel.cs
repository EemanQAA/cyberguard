using System.Security.Cryptography;
using CyberGuard.Application.Abstractions;
using CyberGuard.Domain.Engines;
using Microsoft.ML.OnnxRuntime;
using Microsoft.ML.OnnxRuntime.Tensors;

namespace CyberGuard.Infrastructure.MachineLearning;

/// <summary>
/// LightGBM phishing model exported to ONNX (design doc 9.7). One InferenceSession is
/// created at start-up and shared (Run is thread-safe); graph optimisation is ORT_ENABLE_ALL.
/// The raw probability is calibrated with the isotonic table from metadata.json.
/// </summary>
public sealed class OnnxPhishingModel : IPhishingModel, IDisposable
{
    private readonly InferenceSession _session;
    private readonly ModelMetadata _meta;
    private readonly string _inputName;

    public OnnxPhishingModel(string onnxPath, string metadataPath)
    {
        _meta = ModelMetadata.Load(metadataPath);
        if (_meta.FeatureNames.Count != UrlFeatureExtractor.FeatureNames.Count ||
            !_meta.FeatureNames.SequenceEqual(UrlFeatureExtractor.FeatureNames))
        {
            throw new InvalidDataException("metadata.json feature list does not match UrlFeatureExtractor.FeatureNames.");
        }

        var bytes = File.ReadAllBytes(onnxPath);
        FileSha256 = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
        if (_meta.OnnxSha256 is { Length: > 0 } expected && !string.Equals(expected, FileSha256, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException("The ONNX file does not match the SHA-256 recorded in metadata.json.");
        }

        var options = new SessionOptions { GraphOptimizationLevel = GraphOptimizationLevel.ORT_ENABLE_ALL };
        _session = new InferenceSession(bytes, options);
        _inputName = _session.InputMetadata.Keys.First();
        Stats = _meta.Stats.ToStats();
        MetricsJson = _meta.Metrics.ValueKind == System.Text.Json.JsonValueKind.Undefined ? "{}" : _meta.Metrics.GetRawText();
    }

    public string Version => _meta.Version;
    public string Algorithm => _meta.Algorithm;
    public bool IsAvailable => true;
    public double? Threshold => _meta.Threshold;
    public string MetricsJson { get; }
    public string? FileSha256 { get; }
    public UrlFeatureStats Stats { get; }

    public double Predict(float[] features)
    {
        var input = new DenseTensor<float>(features, new[] { 1, features.Length });
        using var results = _session.Run(new[] { NamedOnnxValue.CreateFromTensor(_inputName, input) });
        var probabilities = results.First(r => r.Name == "probabilities").AsTensor<float>();
        return _meta.Calibration.Apply(probabilities[0, 1]);
    }

    public void Dispose() => _session.Dispose();
}

/// <summary>Null object used when the model file is missing or fails to load (US-12 fallback).</summary>
public sealed class HeuristicOnlyModel : IPhishingModel
{
    public HeuristicOnlyModel(string reason) => Reason = reason;

    public string Reason { get; }
    public string Version => "rules-v1";
    public string Algorithm => "Heuristic rules only";
    public bool IsAvailable => false;
    public double? Threshold => null;
    public string MetricsJson => "{}";
    public string? FileSha256 => null;
    public UrlFeatureStats Stats => UrlFeatureStats.Empty;
    public double Predict(float[] features) => throw new InvalidOperationException("No ML model is loaded.");
}
