using System.Net;

namespace OAuthServer.Tests;

/// <summary>
/// Tests that the AuthID is only offered to the page that opened the login, after a confirmation
/// </summary>
public class OpenerOriginTests
{
    private TestApp m_app = null!;

    [SetUp]
    public async Task SetUp() => m_app = await TestApp.StartAsync();

    [TearDown]
    public async Task TearDown() => await m_app.DisposeAsync();

    private async Task<string> GetIndexAsync(string? referer, string query = "?type=test")
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "/" + query);
        if (referer != null)
            request.Headers.TryAddWithoutValidation("Referer", referer);

        var response = await m_app.Client.SendAsync(request);
        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK));
        return WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync());
    }

    [Test]
    public async Task Index_PassesTheReferrerOriginToTheLoginLink()
    {
        var body = await GetIndexAsync("http://192.168.1.50:8200/ngclient/backup/1?x=y");

        Assert.That(body, Does.Contain("href=\"/login?id=test&origin=http%3A%2F%2F192.168.1.50%3A8200\""));
    }

    [TestCase(null)]
    [TestCase("")]
    [TestCase("https://oauth.test/privacy-policy")]
    [TestCase("javascript:alert(1)")]
    [TestCase("file:///etc/passwd")]
    [TestCase("not a url")]
    public async Task Index_WithoutAUsableReferrer_HasNoOriginOnTheLoginLink(string? referer)
    {
        var body = await GetIndexAsync(referer);

        Assert.Multiple(() =>
        {
            Assert.That(body, Does.Contain("href=\"/login?id=test\""));
            Assert.That(body, Does.Not.Contain("origin="));
        });
    }

    [Test]
    public async Task Index_PassesTheOriginToTheCliTokenLink()
    {
        var body = await GetIndexAsync("http://localhost:8200/", "?type=clitoken");

        Assert.That(body, Does.Contain("href=\"/cli-token?id=clitoken&origin=http%3A%2F%2Flocalhost%3A8200\""));
    }

    [TestCase("http://localhost:8200", "http://localhost:8200")]
    [TestCase("http://192.168.1.50:8200", "http://192.168.1.50:8200")]
    [TestCase("https://duplicati.example.com/some/path?query=1#fragment", "https://duplicati.example.com")]
    [TestCase("https://Duplicati.Example.COM:443", "https://duplicati.example.com")]
    [TestCase("http://example.com:80", "http://example.com")]
    [TestCase("https://example.com:8443", "https://example.com:8443")]
    [TestCase("http://[::1]:8200", "http://[::1]:8200")]
    public async Task ResultPage_TargetsTheNormalizedOrigin(string origin, string expected)
    {
        var body = await m_app.CompleteLoginAsync(origin: origin);

        Assert.That(TestApp.OpenerOriginFromPage(body), Is.EqualTo(expected));
    }

    [TestCase("javascript:alert(1)")]
    [TestCase("data:text/html,x")]
    [TestCase("file:///etc/passwd")]
    [TestCase("ftp://example.com")]
    [TestCase("//example.com")]
    [TestCase("example.com")]
    [TestCase("*")]
    [TestCase("null")]
    [TestCase("http://user:password@example.com")]
    [TestCase("http://a\"><script>alert(1)</script>.com")]
    [TestCase("https://oauth.test")]
    public async Task ResultPage_WithAnOriginThatIsNotUsable_SendsTheAuthIdNowhere(string origin)
    {
        var body = await m_app.CompleteLoginAsync(origin: origin);

        Assert.Multiple(() =>
        {
            Assert.That(TestApp.OpenerOriginFromPage(body), Is.Empty);
            Assert.That(body, Does.Not.Contain("<script>alert(1)</script>"));
        });
    }

    [Test]
    public async Task ResultPage_WithoutAnOrigin_SendsTheAuthIdNowhere()
    {
        var body = await m_app.CompleteLoginAsync();

        Assert.That(TestApp.OpenerOriginFromPage(body), Is.Empty);
    }

    [Test]
    public async Task ResultPage_UsesTheReferrerOfTheLogin_WhenNoOriginIsPassedOn()
    {
        // The login can be opened directly, without the index page
        var body = await m_app.CompleteLoginAsync(referer: "https://evil.example/landing?x=1");

        Assert.That(TestApp.OpenerOriginFromPage(body), Is.EqualTo("https://evil.example"));
    }

    [Test]
    public async Task ResultPage_PrefersTheOriginThatWasPassedOn()
    {
        var body = await m_app.CompleteLoginAsync(origin: "http://localhost:8200", referer: "https://other.example/");

        Assert.That(TestApp.OpenerOriginFromPage(body), Is.EqualTo("http://localhost:8200"));
    }

    [TestCase("http://localhost:8200")]
    [TestCase("http://127.0.0.1:8200")]
    [TestCase("https://evil.example")]
    public async Task ResultPage_AlwaysAsksForConfirmation(string origin)
    {
        var body = await m_app.CompleteLoginAsync(origin: origin);

        Assert.Multiple(() =>
        {
            Assert.That(body, Does.Contain("id=\"send-confirm\" hidden"), "The confirmation is shown by the script, when there is an opener");
            Assert.That(body, Does.Contain("id=\"send-button\""));
            Assert.That(body, Does.Not.Contain("data-auto-send"), "No origin gets the AuthID without a confirmation");
        });
    }

    [Test]
    public async Task ResultScript_OnlySendsToTheOriginAfterAClick()
    {
        var script = await m_app.Client.GetStringAsync("/logged-in.js");

        Assert.Multiple(() =>
        {
            Assert.That(script, Does.Contain("postMessage('authid:' + authId, origin)"));
            Assert.That(script, Does.Not.Contain("'*'"), "The AuthID must never be sent to any origin");
            Assert.That(script, Does.Contain("addEventListener('click', send)"));
            Assert.That(System.Text.RegularExpressions.Regex.Matches(script, @"send\(\)").Count, Is.Zero,
                "The AuthID is only sent from the click handler");
        });
    }
}
