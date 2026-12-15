using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using CyberGuard.Application.Abstractions;
using CyberGuard.Application.Common;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace CyberGuard.Infrastructure.Ai;

public class GeminiOptions
{
    public const string SectionName = "Gemini";

    /// <summary>Free key from Google AI Studio. Keep it in user-secrets or an environment variable.</summary>
    public string? ApiKey { get; set; }

    /// <summary>Any Gemini model that supports generateContent, e.g. gemini-2.5-flash.</summary>
    public string Model { get; set; } = "gemini-2.5-flash";

    public string BaseUrl { get; set; } = "https://generativelanguage.googleapis.com/v1beta/";
    public int MaxOutputTokens { get; set; } = 600;
}

/// <summary>
/// Gemini generateContent client (REST). The key is sent in the x-goog-api-key header and
/// never reaches the browser. Retries and timeouts come from the Polly pipeline in DI.
/// </summary>
public sealed class GeminiAssistant : IAiAssistant
{
    private readonly HttpClient _http;
    private readonly GeminiOptions _options;
    private readonly ILogger<GeminiAssistant> _logger;

    public GeminiAssistant(HttpClient http, IOptions<GeminiOptions> options, ILogger<GeminiAssistant> logger)
    {
        _http = http;
        _options = options.Value;
        _logger = logger;
    }

    public bool IsConfigured => !string.IsNullOrWhiteSpace(_options.ApiKey);
    public string ModelName => _options.Model;

    public async Task<string> GenerateAsync(string systemInstruction, string prompt, CancellationToken ct = default)
    {
        if (!IsConfigured) throw new ServiceUnavailableException("The AI assistant is not configured.");

        var body = new
        {
            systemInstruction = new { parts = new[] { new { text = systemInstruction } } },
            contents = new[] { new { role = "user", parts = new[] { new { text = prompt } } } },
            generationConfig = new { temperature = 0.3, maxOutputTokens = _options.MaxOutputTokens }
        };

        using var request = new HttpRequestMessage(HttpMethod.Post, $"models/{Uri.EscapeDataString(_options.Model)}:generateContent")
        {
            Content = JsonContent.Create(body)
        };
        request.Headers.Add("x-goog-api-key", _options.ApiKey);

        HttpResponseMessage response;
        try
        {
            response = await _http.SendAsync(request, ct);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException && !ct.IsCancellationRequested)
        {
            _logger.LogWarning(ex, "Gemini request failed");
            throw new ServiceUnavailableException("The AI assistant is not reachable right now. Please try again later.");
        }

        using (response)
        {
            if (!response.IsSuccessStatusCode)
            {
                _logger.LogWarning("Gemini returned {Status}", (int)response.StatusCode);
                throw new ServiceUnavailableException((int)response.StatusCode == 429
                    ? "The AI assistant's free quota is used up for now. Please try again in a minute."
                    : $"The AI assistant returned an error ({(int)response.StatusCode}). Check Gemini:ApiKey and Gemini:Model.");
            }

            var result = await response.Content.ReadFromJsonAsync<GeminiResponse>(cancellationToken: ct);
            var text = string.Concat(result?.Candidates?.FirstOrDefault()?.Content?.Parts?.Select(p => p.Text) ?? Array.Empty<string?>());
            return string.IsNullOrWhiteSpace(text) ? "The AI assistant did not return an answer. Please try again." : text.Trim();
        }
    }

    private sealed class GeminiResponse
    {
        [JsonPropertyName("candidates")] public List<Candidate>? Candidates { get; set; }
    }

    private sealed class Candidate
    {
        [JsonPropertyName("content")] public Content? Content { get; set; }
    }

    private sealed class Content
    {
        [JsonPropertyName("parts")] public List<Part>? Parts { get; set; }
    }

    private sealed class Part
    {
        [JsonPropertyName("text")] public string? Text { get; set; }
    }
}
