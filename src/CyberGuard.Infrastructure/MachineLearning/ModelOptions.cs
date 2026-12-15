namespace CyberGuard.Infrastructure.MachineLearning;

/// <summary>
/// Where the active model lives. Activating a new model version is a configuration change
/// (MachineLearning__OnnxPath / MetadataPath), not a code change (US-16).
/// Relative paths are resolved against the application's base directory.
/// </summary>
public class ModelOptions
{
    public const string SectionName = "MachineLearning";

    public bool Enabled { get; set; } = true;
    public string OnnxPath { get; set; } = "MachineLearning/models/phishing_v1.onnx";
    public string MetadataPath { get; set; } = "MachineLearning/models/metadata.json";
}
