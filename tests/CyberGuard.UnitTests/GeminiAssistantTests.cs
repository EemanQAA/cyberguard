using System.Net;
using System.Text;
using CyberGuard.Application.Common;
using CyberGuard.Infrastructure.Ai;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace CyberGuard.UnitTests;

public class GeminiAssistantTests
{
    private sealed class FakeHandler : HttpMessageHandler
    {
        private readonly HttpStatusCode _status;
        private readonly string _body;

        public FakeHandler(HttpStatusCode status, string body)
        {
            _status = status;
            _body = body;
        }

        public HttpRequestMessage? Request { get; private set; }
        public string? RequestBody { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Request = request;
            RequestBody = request.Content is null ? null : await request.Content.ReadAsStringAsync(ct);
            return new HttpResponseMessage(_status) { Content = new StringContent(_body, Encoding.UTF8, "application/json") };
        }
    }

    private static (GeminiAssistant, FakeHandler) Create(HttpStatusCode status, string body, string? key = "test-key")
    {
        var handler = new FakeHandler(status, body);
        var http = new HttpClient(handler) { BaseAddress = new Uri("https://generativelanguage.googleapis.com/v1beta/") };
        var options = Options.Create(new GeminiOptions { ApiKey = key, Model = "gemini-2.5-flash" });
        return (new GeminiAssistant(http, options, NullLogger<GeminiAssistant>.Instance), handler);
    }

    [Fact]
    public async Task GenerateAsync_SendsKeyInHeader_AndReadsCandidateText()
    {
        var (ai, handler) = Create(HttpStatusCode.OK,
            """{"candidates":[{"content":{"parts":[{"text":"This link is risky."},{"text":" Do not open it."}]}}]}""");

        var answer = await ai.GenerateAsync("system", "explain");

        Assert.Equal("This link is risky. Do not open it.", answer);
        Assert.Equal("test-key", handler.Request!.Headers.GetValues("x-goog-api-key").Single());
        Assert.EndsWith("models/gemini-2.5-flash:generateContent", handler.Request.RequestUri!.AbsolutePath);
        Assert.DoesNotContain("test-key", handler.Request.RequestUri.Query); // key never in the URL
        Assert.Contains("systemInstruction", handler.RequestBody);
    }

    [Fact]
    public async Task GenerateAsync_QuotaExceeded_ThrowsServiceUnavailable()
    {
        var (ai, _) = Create(HttpStatusCode.TooManyRequests, "{}");
        var ex = await Assert.ThrowsAsync<ServiceUnavailableException>(() => ai.GenerateAsync("s", "p"));
        Assert.Contains("quota", ex.Message);
    }

    [Fact]
    public void IsConfigured_FalseWithoutKey()
    {
        var (ai, _) = Create(HttpStatusCode.OK, "{}", key: null);
        Assert.False(ai.IsConfigured);
    }
}
