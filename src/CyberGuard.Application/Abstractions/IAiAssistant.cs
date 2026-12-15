namespace CyberGuard.Application.Abstractions;

/// <summary>
/// Port for the LLM that explains results in plain language (Gemini in Infrastructure).
/// Only summarised or masked data is ever passed in - never a password, pasted text or an
/// unmasked finding (NFR-01, NFR-02).
/// </summary>
public interface IAiAssistant
{
    bool IsConfigured { get; }
    string ModelName { get; }
    Task<string> GenerateAsync(string systemInstruction, string prompt, CancellationToken ct = default);
}
