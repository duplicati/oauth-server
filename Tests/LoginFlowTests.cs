using System.Net;
using System.Text.RegularExpressions;

namespace OAuthServer.Tests;

/// <summary>
/// Tests the login, from the redirect to the provider to the page with the AuthID
/// </summary>
public class LoginFlowTests
{
    private TestApp m_app = null!;

    [SetUp]
    public async Task SetUp() => m_app = await TestApp.StartAsync();

    [TearDown]
    public async Task TearDown() => await m_app.DisposeAsync();

    [Test]
    public async Task Login_RedirectsToTheProviderWithThePlainRedirectUri()
    {
        var login = await m_app.StartLoginAsync();
        var query = TestApp.Query(login.Location);

        Assert.Multiple(() =>
        {
            Assert.That(login.Location.GetLeftPart(UriPartial.Path), Is.EqualTo("https://provider.test/authorize"));
            Assert.That(query["client_id"], Is.EqualTo("test-client"));
            Assert.That(query["response_type"], Is.EqualTo("code"));
            Assert.That(query["scope"], Is.EqualTo("files"));
            Assert.That(query["redirect_uri"], Is.EqualTo(TestApp.CallbackUrl));
            Assert.That(query["state"], Does.Match("^[0-9a-f]{32}$"));
            Assert.That(query.Keys, Is.EquivalentTo(new[] { "client_id", "response_type", "scope", "state", "redirect_uri" }),
                "Nothing but the standard values should be sent to the provider");
            Assert.That(login.Location.Query, Does.Not.Contain("test-secret"));
        });
    }

    [Test]
    public async Task Login_BindsTheStateToTheBrowserWithACookie()
    {
        var login = await m_app.StartLoginAsync();
        var attributes = login.SetCookie.ToLowerInvariant().Split(';').Select(x => x.Trim()).ToList();

        Assert.Multiple(() =>
        {
            Assert.That(login.Cookie, Does.Match("^oauth-state-" + login.State + "=[0-9A-F]{64}$"));
            Assert.That(attributes, Does.Contain("httponly"));
            Assert.That(attributes, Does.Contain("secure"));
            Assert.That(attributes, Does.Contain("samesite=lax"));
            Assert.That(attributes, Does.Contain("path=/logged-in"));
            Assert.That(attributes, Does.Contain("max-age=600"));
        });
    }

    [Test]
    public async Task Login_UsesANewStateAndNonceEachTime()
    {
        var first = await m_app.StartLoginAsync();
        var second = await m_app.StartLoginAsync();

        Assert.Multiple(() =>
        {
            Assert.That(second.State, Is.Not.EqualTo(first.State));
            Assert.That(second.Cookie.Split('=')[1], Is.Not.EqualTo(first.Cookie.Split('=')[1]));
        });
    }

    [TestCase("graph", "login.microsoftonline.com", "prompt", "select_account")]
    [TestCase("dbx", "www.dropbox.com", "force_reapprove", "true")]
    [TestCase("dbx", "www.dropbox.com", "token_access_type", "offline")]
    [TestCase("goog", "accounts.google.com", "approval_prompt", "force")]
    [TestCase("goog", "accounts.google.com", "access_type", "offline")]
    public async Task Login_AsksTheProviderToAlwaysInvolveTheUser(string serviceId, string host, string parameter, string value)
    {
        // Without these, a provider can complete a login for a signed-in user without showing anything
        var login = await m_app.StartLoginAsync(serviceId);
        var query = TestApp.Query(login.Location);

        Assert.Multiple(() =>
        {
            Assert.That(login.Location.Host, Is.EqualTo(host));
            Assert.That(query.GetValueOrDefault(parameter), Is.EqualTo(value));
            Assert.That(query["redirect_uri"], Is.EqualTo(TestApp.CallbackUrl));
        });
    }

    [TestCase("nosuchservice")]
    [TestCase("")]
    [TestCase("unsetid")]
    [TestCase("unsetsecret")]
    public async Task Login_RejectsAServiceThatIsNotEnabled(string serviceId)
    {
        var response = await m_app.Client.GetAsync($"/login?id={serviceId}");

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.BadRequest));
    }

    [Test]
    public async Task Callback_WithTheCookie_ShowsTheAuthId()
    {
        var login = await m_app.StartLoginAsync();
        var response = await m_app.CallbackAsync(login.State, login.Cookie);
        var body = await response.Content.ReadAsStringAsync();

        Assert.Multiple(() =>
        {
            Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK));
            Assert.That(response.Content.Headers.ContentType?.MediaType, Is.EqualTo("text/html"),
                "Without a content type the browser shows the page source, as sniffing is turned off");
            Assert.That(response.Headers.CacheControl?.NoStore, Is.True);
            Assert.That(TestApp.AuthIdFromPage(body), Is.EqualTo("v2:test:test-refresh-token"));
        });
    }

    [Test]
    public async Task Callback_ExchangesTheCodeWithTheProvider()
    {
        var login = await m_app.StartLoginAsync();
        await m_app.CallbackAsync(login.State, login.Cookie, code: "the-code");

        var request = m_app.Provider.Requests.Single();
        Assert.Multiple(() =>
        {
            Assert.That(request.Uri.ToString(), Is.EqualTo("https://provider.test/token"));
            Assert.That(request.Form["code"], Is.EqualTo("the-code"));
            Assert.That(request.Form["client_id"], Is.EqualTo("test-client"));
            Assert.That(request.Form["client_secret"], Is.EqualTo("test-secret"));
            Assert.That(request.Form["grant_type"], Is.EqualTo("authorization_code"));
            Assert.That(request.Form["redirect_uri"], Is.EqualTo(TestApp.CallbackUrl));
        });
    }

    [Test]
    public async Task Callback_IgnoresATokenParameter()
    {
        // The redirect uri in the exchange must be the one from the login, or the provider rejects it
        var login = await m_app.StartLoginAsync();
        var response = await m_app.CallbackAsync(login.State, login.Cookie, extraQuery: "token=abcdefghijkl");

        Assert.Multiple(() =>
        {
            Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK));
            Assert.That(m_app.Provider.Requests.Single().Form["redirect_uri"], Is.EqualTo(TestApp.CallbackUrl));
        });
    }

    [Test]
    public async Task Callback_WithoutTheCookie_IsRejectedBeforeTheProviderIsCalled()
    {
        var login = await m_app.StartLoginAsync();
        var response = await m_app.CallbackAsync(login.State, cookie: null);
        var body = await response.Content.ReadAsStringAsync();

        Assert.Multiple(() =>
        {
            Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.BadRequest));
            Assert.That(body, Does.Contain("not started in this browser"));
            Assert.That(body, Does.Not.Contain("test-refresh-token"));
            Assert.That(m_app.Provider.Requests, Is.Empty);
        });
    }

    [Test]
    public async Task Callback_WithAnotherBrowsersCookie_IsRejected()
    {
        // An attacker starts a login and gets a victim to complete it with the attacker's state
        var attacker = await m_app.StartLoginAsync();
        var victim = await m_app.StartLoginAsync();

        var withOtherCookie = await m_app.CallbackAsync(attacker.State, victim.Cookie);
        var withOtherNonce = await m_app.CallbackAsync(attacker.State, $"oauth-state-{attacker.State}={victim.Cookie.Split('=')[1]}");
        var withEmptyNonce = await m_app.CallbackAsync(attacker.State, $"oauth-state-{attacker.State}=");

        Assert.Multiple(() =>
        {
            Assert.That(withOtherCookie.StatusCode, Is.EqualTo(HttpStatusCode.BadRequest));
            Assert.That(withOtherNonce.StatusCode, Is.EqualTo(HttpStatusCode.BadRequest));
            Assert.That(withEmptyNonce.StatusCode, Is.EqualTo(HttpStatusCode.BadRequest));
            Assert.That(m_app.Provider.Requests, Is.Empty);
        });
    }

    [Test]
    public async Task Callback_WithAnUnknownState_IsRejected()
    {
        var state = new string('a', 32);
        var response = await m_app.CallbackAsync(state, $"oauth-state-{state}=abc");

        Assert.Multiple(() =>
        {
            Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.BadRequest));
            Assert.That(m_app.Provider.Requests, Is.Empty);
        });
    }

    [Test]
    public async Task Callback_WithoutACode_IsRejected()
    {
        var login = await m_app.StartLoginAsync();
        var response = await m_app.CallbackAsync(login.State, login.Cookie, code: null);

        Assert.Multiple(() =>
        {
            Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.BadRequest));
            Assert.That(m_app.Provider.Requests, Is.Empty);
        });
    }

    [Test]
    public async Task Callback_ShortensTheLifetimeOfTheStateCookie()
    {
        var login = await m_app.StartLoginAsync();
        var response = await m_app.CallbackAsync(login.State, login.Cookie);
        var setCookie = response.Headers.GetValues("Set-Cookie").Single().ToLowerInvariant();

        Assert.Multiple(() =>
        {
            Assert.That(setCookie, Does.StartWith(login.Cookie.ToLowerInvariant()));
            Assert.That(setCookie, Does.Contain("max-age=60;"));
        });
    }

    [Test]
    public async Task Callback_WhenTheProviderRejectsTheCode_IsABadRequest()
    {
        m_app.Provider.RespondWithError(HttpStatusCode.BadRequest, "invalid_grant");

        var login = await m_app.StartLoginAsync();
        var response = await m_app.CallbackAsync(login.State, login.Cookie);
        var body = await response.Content.ReadAsStringAsync();

        Assert.Multiple(() =>
        {
            Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.BadRequest));
            Assert.That(body, Is.EqualTo("The authorization code was rejected by the provider"));
        });
    }

    [TestCase(HttpStatusCode.Unauthorized, "invalid_client")]
    [TestCase(HttpStatusCode.BadRequest, "unauthorized_client")]
    [TestCase(HttpStatusCode.InternalServerError, "server_error")]
    [TestCase(HttpStatusCode.TooManyRequests, "slow_down")]
    public async Task Callback_WhenTheProviderFails_IsABadGateway(HttpStatusCode providerStatus, string providerError)
    {
        m_app.Provider.RespondWithError(providerStatus, providerError);

        var login = await m_app.StartLoginAsync();
        var response = await m_app.CallbackAsync(login.State, login.Cookie);
        var body = await response.Content.ReadAsStringAsync();

        Assert.Multiple(() =>
        {
            Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.BadGateway));
            Assert.That(body, Does.Not.Contain(providerError), "The provider response is not passed on");
            Assert.That(body, Does.Not.Contain("details that must not reach the caller"));
        });
    }

    [Test]
    public async Task Callback_WithoutARefreshToken_AsksTheUserToDeauthorize()
    {
        m_app.Provider.Body = """{"access_token":"test-access-token","expires_in":3600}""";

        var body = await m_app.CompleteLoginAsync();

        Assert.That(TestApp.AuthIdFromPage(body), Does.StartWith("Server error, you must de-authorize"));
    }

    [Test]
    public async Task Callback_ForAnAccessTokenService_ShowsTheAccessTokenAndTheExtraValues()
    {
        var login = await m_app.StartLoginAsync("region");
        var response = await m_app.CallbackAsync(login.State, login.Cookie, extraQuery: "locationid=2&hostname=eapi.region.test");
        var body = await response.Content.ReadAsStringAsync();

        Assert.Multiple(() =>
        {
            Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK));
            Assert.That(TestApp.AuthIdFromPage(body), Is.EqualTo("test-access-token"));
            Assert.That(body, Does.Contain("locationid: 2"));
            Assert.That(m_app.Provider.Requests.Single().Uri.ToString(), Is.EqualTo("https://eapi.region.test/token"),
                "The exchange should go to the regional host from the callback");
        });
    }

    [Test]
    public async Task Callback_WithoutAHostname_UsesTheConfiguredHost()
    {
        var login = await m_app.StartLoginAsync("region");
        await m_app.CallbackAsync(login.State, login.Cookie);

        Assert.That(m_app.Provider.Requests.Single().Uri.ToString(), Is.EqualTo("https://api.region.test/token"));
    }

    [TestCase("evil.example")]
    [TestCase("api.region.test.evil.example")]
    [TestCase("169.254.169.254")]
    [TestCase("localhost")]
    public async Task Callback_WithAHostnameThatIsNotAllowed_IsRejected(string hostname)
    {
        var login = await m_app.StartLoginAsync("region");
        var response = await m_app.CallbackAsync(login.State, login.Cookie, extraQuery: $"hostname={hostname}");

        Assert.Multiple(() =>
        {
            Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.BadRequest));
            Assert.That(m_app.Provider.Requests, Is.Empty, "The code and client secret must not be sent to another host");
        });
    }

    [Test]
    public async Task Callback_ForAServiceThatDoesNotUseTheHostname_IgnoresIt()
    {
        var login = await m_app.StartLoginAsync();
        await m_app.CallbackAsync(login.State, login.Cookie, extraQuery: "hostname=evil.example");

        Assert.That(m_app.Provider.Requests.Single().Uri.Host, Is.EqualTo("provider.test"));
    }

    [Test]
    public async Task Callback_EncodesValuesFromTheRequestInThePage()
    {
        var login = await m_app.StartLoginAsync("region");
        var response = await m_app.CallbackAsync(login.State, login.Cookie, extraQuery: "locationid=" + Uri.EscapeDataString("<script>alert(1)</script>"));
        var body = await response.Content.ReadAsStringAsync();

        Assert.Multiple(() =>
        {
            Assert.That(body, Does.Not.Contain("<script>alert(1)</script>"));
            Assert.That(Regex.Matches(body, "<script").Count, Is.EqualTo(1), "Only the script of the page itself should be present");
        });
    }
}
