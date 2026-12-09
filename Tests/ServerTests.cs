using System.Net;
using System.Text;

namespace OAuthServer.Tests;

/// <summary>
/// Tests the parts shared by all endpoints, the pages and the CLI token login
/// </summary>
public class ServerTests
{
    private TestApp m_app = null!;

    [SetUp]
    public async Task SetUp() => m_app = await TestApp.StartAsync();

    [TearDown]
    public async Task TearDown() => await m_app.DisposeAsync();

    private static string CliToken(string username, string authToken)
        => Convert.ToBase64String(Encoding.UTF8.GetBytes($$"""{"username":"{{username}}","auth_token":"{{authToken}}"}"""))
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private Task<HttpResponseMessage> CliTokenLoginAsync(string serviceId, string token, string? origin = null)
    {
        var form = new Dictionary<string, string> { ["id"] = serviceId, ["token"] = token };
        if (origin != null)
            form["origin"] = origin;
        return m_app.Client.PostAsync("/cli-token-login", new FormUrlEncodedContent(form));
    }

    [TestCase("/")]
    [TestCase("/privacy-policy")]
    [TestCase("/revoke")]
    [TestCase("/login?id=nosuchservice")]
    [TestCase("/logged-in?state=unknown&code=x")]
    [TestCase("/refresh")]
    [TestCase("/no-such-page")]
    [TestCase("/logged-in.js")]
    public async Task AllResponses_HaveTheSecurityHeaders(string path)
    {
        var response = await m_app.Client.GetAsync(path);
        var policy = response.Headers.GetValues("Content-Security-Policy").Single();

        Assert.Multiple(() =>
        {
            Assert.That(response.Headers.GetValues("X-Content-Type-Options").Single(), Is.EqualTo("nosniff"));
            Assert.That(policy, Does.Contain("default-src 'none'"));
            Assert.That(policy, Does.Contain("script-src 'self'"));
            Assert.That(policy, Does.Contain("frame-ancestors 'none'"));
            Assert.That(policy, Does.Not.Contain("unsafe-inline"));
        });
    }

    [TestCase("/")]
    [TestCase("/privacy-policy")]
    [TestCase("/revoke")]
    [TestCase("/cli-token?id=clitoken")]
    public async Task Pages_AreServedAsHtmlWithoutInlineScript(string path)
    {
        var response = await m_app.Client.GetAsync(path);
        var body = await response.Content.ReadAsStringAsync();

        Assert.Multiple(() =>
        {
            Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK));
            Assert.That(response.Content.Headers.ContentType?.MediaType, Is.EqualTo("text/html"));
            Assert.That(body, Does.Not.Match("<script(?![^>]*\\bsrc=)[^>]*>"), "The content security policy blocks inline scripts");
            Assert.That(body, Does.Not.Match("\\son[a-z]+\\s*="), "The content security policy blocks inline event handlers");
        });
    }

    [Test]
    public async Task Index_ListsOnlyServicesWithCredentials()
    {
        var body = await m_app.Client.GetStringAsync("/");

        Assert.Multiple(() =>
        {
            Assert.That(body, Does.Contain("Test Provider"));
            Assert.That(body, Does.Contain("Cli Provider"));
            Assert.That(body, Does.Not.Contain("Unset Id Provider"));
            Assert.That(body, Does.Not.Contain("Unset Secret Provider"));
            Assert.That(body, Does.Not.Contain("Google Drive"), "The built-in services have no credentials in the tests");
            Assert.That(body, Does.Not.Contain("test-secret"));
        });
    }

    [Test]
    public async Task Index_DoesNotReflectUnknownParameters()
    {
        var body = await m_app.Client.GetStringAsync("/?type=test&redir=https%3A%2F%2Fevil.example%2Fx&token=abcdefghijkl");

        Assert.Multiple(() =>
        {
            Assert.That(body, Does.Not.Contain("evil.example"));
            Assert.That(body, Does.Not.Contain("abcdefghijkl"));
        });
    }

    [TestCase("/fetch?token=abcdefghijkl")]
    [TestCase("/token-state?token=abcdefghijkl")]
    [TestCase("/index.js")]
    public async Task RemovedEndpoints_AreNotFound(string path)
    {
        var response = await m_app.Client.GetAsync(path);

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.NotFound));
    }

    [Test]
    public async Task Errors_AreReportedAsPlainTextWithTheReason()
    {
        var response = await m_app.Client.GetAsync("/login?id=%3Cscript%3Ealert(1)%3C%2Fscript%3E");
        var body = await response.Content.ReadAsStringAsync();

        Assert.Multiple(() =>
        {
            Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.BadRequest));
            Assert.That(response.Content.Headers.ContentType?.MediaType, Is.EqualTo("text/plain"));
            Assert.That(response.Headers.GetValues("X-Reason").Single(), Is.EqualTo(body));
            Assert.That(response.Headers.CacheControl?.NoStore, Is.True);
            Assert.That(body, Does.Not.Contain("<script>"));
        });
    }

    [Test]
    public async Task CliTokenLogin_ExchangesTheTokenAndShowsTheAuthId()
    {
        var response = await CliTokenLoginAsync("clitoken", CliToken("user@example.com", "cli-secret"), origin: "http://localhost:8200");
        var body = await response.Content.ReadAsStringAsync();
        var request = m_app.Provider.Requests.Single();

        Assert.Multiple(() =>
        {
            Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK));
            Assert.That(response.Content.Headers.ContentType?.MediaType, Is.EqualTo("text/html"));
            Assert.That(response.Headers.CacheControl?.NoStore, Is.True);
            Assert.That(TestApp.AuthIdFromPage(body), Is.EqualTo("v2:clitoken:test-access-token"));
            Assert.That(TestApp.OpenerOriginFromPage(body), Is.EqualTo("http://localhost:8200"));
            Assert.That(request.Uri.ToString(), Is.EqualTo("https://cli.test/token"));
            Assert.That(request.Form["grant_type"], Is.EqualTo("password"));
            Assert.That(request.Form["username"], Is.EqualTo("user@example.com"));
            Assert.That(request.Form["password"], Is.EqualTo("cli-secret"));
        });
    }

    [Test]
    public async Task CliTokenPage_CarriesTheOriginInTheForm()
    {
        var body = await m_app.Client.GetStringAsync("/cli-token?id=clitoken&origin=" + Uri.EscapeDataString("http://localhost:8200/path"));

        Assert.That(body, Does.Match("<input[^>]*name=\"origin\"[^>]*value=\"http://localhost:8200\""));
    }

    [TestCase("clitoken", "short")]
    [TestCase("clitoken", "this-is-not-base64-json!")]
    [TestCase("test", "eyJ1c2VybmFtZSI6ImEiLCJhdXRoX3Rva2VuIjoiYiJ9")]
    [TestCase("nosuchservice", "eyJ1c2VybmFtZSI6ImEiLCJhdXRoX3Rva2VuIjoiYiJ9")]
    public async Task CliTokenLogin_WithABadTokenOrService_IsRejected(string serviceId, string token)
    {
        var response = await CliTokenLoginAsync(serviceId, token);

        Assert.Multiple(() =>
        {
            Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.BadRequest));
            Assert.That(m_app.Provider.Requests, Is.Empty);
        });
    }

    [Test]
    public async Task CliTokenLogin_WhenTheProviderRejectsTheToken_IsABadRequest()
    {
        m_app.Provider.RespondWithError(HttpStatusCode.BadRequest, "invalid_grant");

        var response = await CliTokenLoginAsync("clitoken", CliToken("user@example.com", "cli-secret"));

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.BadRequest));
    }
}
