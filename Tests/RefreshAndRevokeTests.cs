using System.Net;
using System.Text.Json;

namespace OAuthServer.Tests;

/// <summary>
/// Tests the refresh and revoke endpoints, for both AuthID formats
/// </summary>
public class RefreshAndRevokeTests
{
    private TestApp m_app = null!;

    [SetUp]
    public async Task SetUp() => m_app = await TestApp.StartAsync(withStorage: true);

    [TearDown]
    public async Task TearDown() => await m_app.DisposeAsync();

    private Task<HttpResponseMessage> RefreshWithHeaderAsync(string authId)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, "/refresh");
        request.Headers.TryAddWithoutValidation("X-AuthID", authId);
        return m_app.Client.SendAsync(request);
    }

    private Task<HttpResponseMessage> RefreshWithFormAsync(string authId)
        => m_app.Client.PostAsync("/refresh", new FormUrlEncodedContent(new Dictionary<string, string> { ["authid"] = authId }));

    private Task<HttpResponseMessage> RevokeAsync(string authId)
        => m_app.Client.PostAsync("/revoked", new FormUrlEncodedContent(new Dictionary<string, string> { ["authid"] = authId }));

    /// <summary>
    /// Logs in to the service that stores its tokens, and returns the V1 AuthID
    /// </summary>
    private async Task<string> CreateV1AuthIdAsync()
    {
        var authId = TestApp.AuthIdFromPage(await m_app.CompleteLoginAsync("test"));
        m_app.Provider.Requests.Clear();
        return authId;
    }

    [Test]
    public async Task Login_WithStorage_IssuesAV1AuthIdAndStoresTheTokenEncrypted()
    {
        var authId = await CreateV1AuthIdAsync();
        var files = Directory.GetFiles(m_app.StorageFolder!, "*", SearchOption.AllDirectories);

        Assert.Multiple(() =>
        {
            Assert.That(authId, Does.Match("^[0-9a-f]{32}:.{10,}$"));
            Assert.That(files, Has.Length.EqualTo(1));
            Assert.That(File.ReadAllText(files[0]), Does.Not.Contain("test-refresh-token"));
        });
    }

    [Test]
    public async Task Login_ForAServiceThatPrefersV2_IssuesAV2AuthIdAndStoresNothing()
    {
        var authId = TestApp.AuthIdFromPage(await m_app.CompleteLoginAsync("testv2"));

        Assert.Multiple(() =>
        {
            Assert.That(authId, Is.EqualTo("v2:testv2:test-refresh-token"));
            Assert.That(Directory.GetFiles(m_app.StorageFolder!, "*", SearchOption.AllDirectories), Is.Empty);
        });
    }

    [Test]
    public async Task Refresh_WithAV2AuthIdInTheHeader_ReturnsAnAccessToken()
    {
        var response = await RefreshWithHeaderAsync("v2:test:my-refresh-token");
        var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement;
        var request = m_app.Provider.Requests.Single();

        Assert.Multiple(() =>
        {
            Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK));
            Assert.That(json.GetProperty("access_token").GetString(), Is.EqualTo("test-access-token"));
            Assert.That(json.GetProperty("expires").GetInt32(), Is.EqualTo(3590));
            Assert.That(json.GetProperty("type").GetString(), Is.EqualTo("test"));
            Assert.That(request.Form["grant_type"], Is.EqualTo("refresh_token"));
            Assert.That(request.Form["refresh_token"], Is.EqualTo("my-refresh-token"));
            Assert.That(request.Form["client_secret"], Is.EqualTo("test-secret"));
        });
    }

    [Test]
    public async Task Refresh_WithAV2AuthIdInAForm_ReturnsAnAccessToken()
    {
        var response = await RefreshWithFormAsync("v2:test:my-refresh-token");

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK));
    }

    [TestCase("GET")]
    [TestCase("POST")]
    public async Task Refresh_WithTheAuthIdInTheUrl_IsRejected(string method)
    {
        var request = new HttpRequestMessage(new HttpMethod(method), "/refresh?authid=" + Uri.EscapeDataString("v2:test:my-refresh-token"));
        // A valid header does not make the request acceptable, the client must stop putting the AuthID in the url
        request.Headers.TryAddWithoutValidation("X-AuthID", "v2:test:my-refresh-token");

        var response = await m_app.Client.SendAsync(request);

        Assert.Multiple(() =>
        {
            Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.BadRequest));
            Assert.That(m_app.Provider.Requests, Is.Empty);
        });
    }

    [Test]
    public async Task Refresh_ASecondTime_UsesTheCachedAccessToken()
    {
        await RefreshWithHeaderAsync("v2:test:my-refresh-token");
        var second = await RefreshWithHeaderAsync("v2:test:my-refresh-token");
        var other = await RefreshWithHeaderAsync("v2:test:another-refresh-token");

        Assert.Multiple(() =>
        {
            Assert.That(second.StatusCode, Is.EqualTo(HttpStatusCode.OK));
            Assert.That(other.StatusCode, Is.EqualTo(HttpStatusCode.OK));
            Assert.That(m_app.Provider.Requests.Select(x => x.Form["refresh_token"]),
                Is.EqualTo(new[] { "my-refresh-token", "another-refresh-token" }),
                "The cached token is only used for the same refresh token");
        });
    }

    [TestCase("")]
    [TestCase("v2:test")]
    [TestCase("v2:nosuchservice:my-refresh-token")]
    [TestCase("v2:test:short")]
    [TestCase("no-separator")]
    public async Task Refresh_WithAMalformedAuthId_IsRejected(string authId)
    {
        var response = await RefreshWithHeaderAsync(authId);

        Assert.Multiple(() =>
        {
            Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.BadRequest));
            Assert.That(m_app.Provider.Requests, Is.Empty);
        });
    }

    [Test]
    public async Task Refresh_WhenTheProviderRejectsTheToken_IsABadRequest()
    {
        m_app.Provider.RespondWithError(HttpStatusCode.BadRequest, "invalid_grant");

        var response = await RefreshWithHeaderAsync("v2:test:my-refresh-token");

        Assert.Multiple(() =>
        {
            Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.BadRequest));
            Assert.That(response.Headers.GetValues("X-Reason").Single(), Is.EqualTo("The refresh token was rejected by the provider"));
        });
    }

    [Test]
    public async Task Refresh_WhenTheProviderRejectsThisServer_IsABadGateway()
    {
        // A wrong client secret is a fault in the server setup, and not something the caller can fix
        m_app.Provider.RespondWithError(HttpStatusCode.Unauthorized, "invalid_client");

        var response = await RefreshWithHeaderAsync("v2:test:my-refresh-token");
        var body = await response.Content.ReadAsStringAsync();

        Assert.Multiple(() =>
        {
            Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.BadGateway));
            Assert.That(body, Does.Not.Contain("invalid_client"));
        });
    }

    [Test]
    public async Task Refresh_WithAV1AuthId_UsesTheStoredRefreshToken()
    {
        var authId = await CreateV1AuthIdAsync();

        var response = await RefreshWithHeaderAsync(authId);
        var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement;

        Assert.Multiple(() =>
        {
            Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK));
            Assert.That(json.GetProperty("access_token").GetString(), Is.EqualTo("test-access-token"));
            Assert.That(m_app.Provider.Requests.Single().Form["refresh_token"], Is.EqualTo("test-refresh-token"));
        });
    }

    [Test]
    public async Task Refresh_WithAV1AuthIdAndTheWrongPassword_IsUnauthorized()
    {
        var authId = await CreateV1AuthIdAsync();
        var keyId = authId.Split(':')[0];

        var response = await RefreshWithHeaderAsync($"{keyId}:not-the-password");

        Assert.Multiple(() =>
        {
            Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized));
            Assert.That(m_app.Provider.Requests, Is.Empty);
        });
    }

    [TestCase("../../../../etc/passwd")]
    [TestCase("..%2F..%2Fsecrets")]
    [TestCase("0123456789abcdef0123456789abcde")]
    [TestCase("0123456789abcdef0123456789abcdef0")]
    [TestCase("0123456789ABCDEF0123456789ABCDEG")]
    [TestCase("0123456789abcdef/123456789abcdef")]
    public async Task Refresh_WithAKeyIdThatIsNot32HexCharacters_IsRejected(string keyId)
    {
        var response = await RefreshWithHeaderAsync($"{keyId}:password");

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.BadRequest));
    }

    [Test]
    public async Task Refresh_WithAV1AuthIdAndNoStorage_IsRejected()
    {
        await using var app = await TestApp.StartAsync();
        var request = new HttpRequestMessage(HttpMethod.Get, "/refresh");
        request.Headers.TryAddWithoutValidation("X-AuthID", new string('a', 32) + ":password");

        var response = await app.Client.SendAsync(request);

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.BadRequest));
    }

    [Test]
    public async Task Revoke_WithTheRightPassword_DeletesTheStoredToken()
    {
        var authId = await CreateV1AuthIdAsync();

        var response = await RevokeAsync(authId);
        var body = await response.Content.ReadAsStringAsync();
        var refreshAfter = await RefreshWithHeaderAsync(authId);

        Assert.Multiple(() =>
        {
            Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK));
            Assert.That(body, Does.Contain("Token is revoked"));
            Assert.That(Directory.GetFiles(m_app.StorageFolder!, "*", SearchOption.AllDirectories), Is.Empty);
            Assert.That(refreshAfter.IsSuccessStatusCode, Is.False);
        });
    }

    [Test]
    public async Task Revoke_WithTheWrongPassword_KeepsTheStoredToken()
    {
        var authId = await CreateV1AuthIdAsync();
        var keyId = authId.Split(':')[0];

        var response = await RevokeAsync($"{keyId}:not-the-password");
        var refreshAfter = await RefreshWithHeaderAsync(authId);

        Assert.Multiple(() =>
        {
            Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.BadRequest));
            Assert.That(refreshAfter.StatusCode, Is.EqualTo(HttpStatusCode.OK));
        });
    }

    [TestCase("v2:test:my-refresh-token")]
    [TestCase("../../etc/passwd:password")]
    [TestCase("no-separator")]
    public async Task Revoke_WithAnAuthIdThatCannotBeRevoked_IsABadRequest(string authId)
    {
        var response = await RevokeAsync(authId);

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.BadRequest));
    }

    [Test]
    public async Task Revoke_WithoutAnAuthId_IsABadRequest()
    {
        var response = await m_app.Client.PostAsync("/revoked", new FormUrlEncodedContent(new Dictionary<string, string>()));

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.BadRequest));
    }
}
