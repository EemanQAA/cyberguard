using System.Net;
using System.Text;
using CyberGuard.Application.Common;
using CyberGuard.Infrastructure.Ai;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace CyberGuard.UnitTests;

public class GroqAssistantTests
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

    private static (GroqAssistant, FakeHandler) Create(HttpStatusCode status, string body, string? key = "gsk_test")
    {
        var handler = new FakeHandler(status, body);
        var http = new HttpClient(handler) { BaseAddress = new Uri("https://api.groq.com/openai/v1/") };
        var options = Options.Create(new GroqOptions { ApiKey = key });
        return (new GroqAssistant(http, options, NullLogger<GroqAssistant>.Instance), handler);
    }

    [Fact]
    public async Task GenerateAsync_SendsBearerKey_SystemAndUserMessages_AndReadsAnswer()
    {
        var (ai, handler) = Create(HttpStatusCode.OK,
            """{"choices":[{"message":{"role":"assistant","content":"This link is risky."}}]}""");

        var answer = await ai.GenerateAsync("system rules", "explain");

        Assert.Equal("This link is risky.", answer);
        Assert.Equal("Bearer", handler.Request!.Headers.Authorization!.Scheme);
        Assert.Equal("gsk_test", handler.Request.Headers.Authorization.Parameter);
        Assert.EndsWith("/openai/v1/chat/completions", handler.Request.RequestUri!.AbsolutePath);
        Assert.Contains("\"role\":\"system\"", handler.RequestBody);
        Assert.Contains("openai/gpt-oss-20b", handler.RequestBody);
    }

    [Fact]
    public async Task GenerateAsync_RateLimited_ThrowsServiceUnavailable()
    {
        var (ai, _) = Create(HttpStatusCode.TooManyRequests, "{}");
        await Assert.ThrowsAsync<ServiceUnavailableException>(() => ai.GenerateAsync("s", "p"));
    }

    [Fact]
    public void IsConfigured_FalseWithoutKey()
    {
        var (ai, _) = Create(HttpStatusCode.OK, "{}", key: "");
        Assert.False(ai.IsConfigured);
    }
}
