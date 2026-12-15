using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json.Serialization;
using CyberGuard.Application.Abstractions;
using CyberGuard.Application.Common;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace CyberGuard.Infrastructure.Ai;

public class GroqOptions
{
    public const string SectionName = "Groq";

    /// <summary>Free key from https://console.groq.com/keys (starts with gsk_). Keep it out of git.</summary>
    public string? ApiKey { get; set; }

    /// <summary>Any chat model listed at https://console.groq.com/docs/models.</summary>
    public string Model { get; set; } = "openai/gpt-oss-20b";

    public string BaseUrl { get; set; } = "https://api.groq.com/openai/v1/";
    public int MaxTokens { get; set; } = 1500;
}

/// <summary>
/// Groq chat-completions client (OpenAI-compatible REST API). Same contract as
/// GeminiAssistant, so switching provider is a configuration change (Ai:Provider).
/// The key is sent as a Bearer header and never reaches the browser.
/// </summary>
public sealed class GroqAssistant : IAiAssistant
{
    private readonly HttpClient _http;
    private readonly GroqOptions _options;
    private readonly ILogger<GroqAssistant> _logger;

    public GroqAssistant(HttpClient http, IOptions<GroqOptions> options, ILogger<GroqAssistant> logger)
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

        var isReasoningModel = _options.Model.StartsWith("openai/gpt-oss", StringComparison.OrdinalIgnoreCase);
        var body = new Dictionary<string, object>
        {
            ["model"] = _options.Model,
            ["messages"] = new object[]
            {
                new { role = "system", content = systemInstruction },
                new { role = "user", content = prompt }
            },
            ["temperature"] = 0.3,
            ["max_completion_tokens"] = _options.MaxTokens
        };
        if (isReasoningModel) body["reasoning_effort"] = "low"; // keeps answers fast and inside the token budget

        using var request = new HttpRequestMessage(HttpMethod.Post, "chat/completions") { Content = JsonContent.Create(body) };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _options.ApiKey);

        HttpResponseMessage response;
        try
        {
            response = await _http.SendAsync(request, ct);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException && !ct.IsCancellationRequested)
        {
            _logger.LogWarning(ex, "Groq request failed");
            throw new ServiceUnavailableException("The AI assistant is not reachable right now. Please try again later.");
        }

        using (response)
        {
            if (!response.IsSuccessStatusCode)
            {
                _logger.LogWarning("Groq returned {Status}", (int)response.StatusCode);
                throw new ServiceUnavailableException((int)response.StatusCode == 429
                    ? "The AI assistant's free quota is used up for now. Please try again in a minute."
                    : $"The AI assistant returned an error ({(int)response.StatusCode}). Check Groq:ApiKey and Groq:Model.");
            }

            var result = await response.Content.ReadFromJsonAsync<ChatResponse>(cancellationToken: ct);
            var text = result?.Choices?.FirstOrDefault()?.Message?.Content;
            return string.IsNullOrWhiteSpace(text) ? "The AI assistant did not return an answer. Please try again." : text.Trim();
        }
    }

    private sealed class ChatResponse
    {
        [JsonPropertyName("choices")] public List<Choice>? Choices { get; set; }
    }

    private sealed class Choice
    {
        [JsonPropertyName("message")] public Message? Message { get; set; }
    }

    private sealed class Message
    {
        [JsonPropertyName("content")] public string? Content { get; set; }
    }
}
