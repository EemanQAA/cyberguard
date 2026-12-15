using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;

namespace CyberGuard.IntegrationTests;

public class ApiTests : IClassFixture<ApiFactory>
{
    private readonly ApiFactory _factory;

    public ApiTests(ApiFactory factory) => _factory = factory;

    private async Task<HttpClient> SignedInClientAsync()
    {
        var client = _factory.CreateNativeClient();
        var email = $"it.{Guid.NewGuid():N}@example.com";
        (await client.PostAsJsonAsync("api/v1/auth/register", new { email, password = "Str0ngPassw0rd", displayName = "IT" })).EnsureSuccessStatusCode();
        var login = await client.PostAsJsonAsync("api/v1/auth/login", new { email, password = "Str0ngPassw0rd" });
        login.EnsureSuccessStatusCode();
        var token = (await login.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("accessToken").GetString();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return client;
    }

    [RequiresDatabaseFact]
    public async Task Health_IsHealthy_WithModelLoaded()
    {
        var body = await _factory.CreateClient().GetFromJsonAsync<JsonElement>("health");
        Assert.True(body.GetProperty("database").GetBoolean());
        Assert.True(body.GetProperty("model").GetProperty("loaded").GetBoolean());
    }

    [RequiresDatabaseFact]
    public async Task ProtectedEndpoints_RequireAToken()
    {
        var response = await _factory.CreateClient().GetAsync("api/v1/dashboard");
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [RequiresDatabaseFact]
    public async Task OtherUsersRecords_Return404_Idor()
    {
        var alice = await SignedInClientAsync();
        var bob = await SignedInClientAsync();

        var scan = await (await alice.PostAsJsonAsync("api/v1/pii-scans", new { text = "mail a.b@example.org" })).Content.ReadFromJsonAsync<JsonElement>();
        var id = scan.GetProperty("id").GetGuid();

        Assert.Equal(HttpStatusCode.NotFound, (await bob.GetAsync($"api/v1/pii-scans/{id}")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await bob.DeleteAsync($"api/v1/pii-scans/{id}")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await alice.GetAsync($"api/v1/pii-scans/{id}")).StatusCode);
    }

    [RequiresDatabaseFact]
    public async Task PastedText_IsNeverStored_OnlyMaskedFindings()
    {
        var client = await SignedInClientAsync();
        const string secret = "AKIAIOSFODNN7EXAMPLE";
        const string text = "key=" + secret + "\ncnic 35202-1234567-1";

        var response = await client.PostAsJsonAsync("api/v1/pii-scans", new { text });
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        var id = (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetGuid();

        var stored = await _factory.WithDbAsync(db => db.PiiScans.AsNoTracking().SingleAsync(p => p.Id == id));
        Assert.DoesNotContain(secret, stored.MaskedFindingsJson);
        Assert.DoesNotContain("35202-1234567-1", stored.MaskedFindingsJson);
    }

    [RequiresDatabaseFact]
    public async Task PasswordCheck_ExtraPasswordField_IsIgnoredAndNotStored()
    {
        var client = await SignedInClientAsync();
        var response = await client.PostAsJsonAsync("api/v1/password-checks", new
        {
            entropyBits = 70.2, score = 88, rating = "Strong", lengthBucket = "16-19", matchedCommonOrWordlist = false,
            hasMinLength = true, hasUpperAndLower = true, hasDigit = true, hasSymbol = true, noRepeatedPatterns = true,
            password = "Th1s-Must-Never-Be-Stored"
        });

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        Assert.DoesNotContain("Never-Be-Stored", await response.Content.ReadAsStringAsync());
    }

    [RequiresDatabaseFact]
    public async Task UrlScan_HighRisk_CreatesHighAlert_AndRecordsModelVersion()
    {
        var client = await SignedInClientAsync();
        var scan = await (await client.PostAsJsonAsync("api/v1/url-scans", new { url = "http://paypa1-secure-login.xyz/verify/account" }))
            .Content.ReadFromJsonAsync<JsonElement>();

        Assert.True(scan.GetProperty("riskScore").GetInt32() >= 70);
        Assert.Equal("lgbm-v1", scan.GetProperty("modelVersion").GetString());

        var alerts = await client.GetFromJsonAsync<JsonElement>("api/v1/alerts?severity=High");
        Assert.Contains(alerts.EnumerateArray(), a => a.GetProperty("sourceId").GetString() == scan.GetProperty("id").GetString());
    }

    [RequiresDatabaseFact]
    public async Task DeleteAccount_RemovesAllOwnedRows()
    {
        var client = await SignedInClientAsync();
        var me = await client.GetFromJsonAsync<JsonElement>("api/v1/users/me");
        var userId = me.GetProperty("id").GetGuid();
        await client.PostAsJsonAsync("api/v1/wordlist", new { word = "Whiskers", category = "Pet" });

        var request = new HttpRequestMessage(HttpMethod.Delete, "api/v1/users/me") { Content = JsonContent.Create(new { password = "Str0ngPassw0rd" }) };
        Assert.Equal(HttpStatusCode.NoContent, (await client.SendAsync(request)).StatusCode);

        var remaining = await _factory.WithDbAsync(db => db.WordlistEntries.CountAsync(w => w.UserId == userId));
        Assert.Equal(0, remaining);
    }
}
