using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Logging;

namespace OAuthServer.Tests;

/// <summary>
/// Runs the server in memory, with the real request pipeline and a stand-in for the OAuth providers
/// </summary>
public sealed class TestApp : IAsyncDisposable
{
    /// <summary>
    /// The hostname the server is configured with
    /// </summary>
    public const string Hostname = "oauth.test";

    /// <summary>
    /// The callback url the providers are given
    /// </summary>
    public const string CallbackUrl = "https://oauth.test/logged-in";

    /// <summary>
    /// The services the tests use. The embedded services have no credentials, and are disabled.
    /// </summary>
    private const string ServiceConfig = """
    [
      { "id": "test", "serviceId": "TEST", "name": "Test Provider", "clientId": "test-client", "clientSecret": "test-secret",
        "authUrl": "https://provider.test/token", "loginUrl": "https://provider.test/authorize", "scope": "files",
        "redirectUri": "%OAUTH_CALLBACK_URI%" },
      { "id": "testv2", "serviceId": "TESTV2", "name": "Test Provider V2", "clientId": "test-client", "clientSecret": "test-secret",
        "authUrl": "https://provider.test/token", "loginUrl": "https://provider.test/authorize", "scope": "files",
        "redirectUri": "%OAUTH_CALLBACK_URI%", "preferV2": true },
      { "id": "region", "serviceId": "TESTREGION", "name": "Region Provider", "clientId": "test-client", "clientSecret": "test-secret",
        "authUrl": "https://api.region.test/token", "loginUrl": "https://region.test/authorize", "scope": "files",
        "redirectUri": "%OAUTH_CALLBACK_URI%", "accessTokenOnly": true, "useHostnameFromCallback": true,
        "additionalElements": "locationid,hostname", "allowedCallbackHostnames": "api.region.test,eapi.region.test" },
      { "id": "clitoken", "serviceId": "TESTCLI", "name": "Cli Provider", "clientId": "test-client", "clientSecret": "test-secret",
        "authUrl": "https://cli.test/token", "loginUrl": "https://cli.test/authorize", "scope": "files",
        "redirectUri": "%OAUTH_CALLBACK_URI%", "cliToken": true },
      { "id": "graph", "serviceId": "MSGRAPH", "name": "Graph Provider", "clientId": "test-client", "clientSecret": "test-secret" },
      { "id": "dbx", "serviceId": "DROPBOX", "name": "Dbx Provider", "clientId": "test-client", "clientSecret": "test-secret" },
      { "id": "goog", "serviceId": "GD", "name": "Goog Provider", "clientId": "test-client", "clientSecret": "test-secret" },
      { "id": "unsetid", "serviceId": "TESTUNSET", "name": "Unset Id Provider", "clientId": "%OAUTHTEST_NOT_SET_CLIENT_ID%", "clientSecret": "test-secret",
        "authUrl": "https://unset.test/token", "loginUrl": "https://unset.test/authorize", "scope": "files",
        "redirectUri": "%OAUTH_CALLBACK_URI%" },
      { "id": "unsetsecret", "serviceId": "TESTUNSET", "name": "Unset Secret Provider", "clientId": "test-client", "clientSecret": "%OAUTHTEST_NOT_SET_CLIENT_SECRET%",
        "authUrl": "https://unset.test/token", "loginUrl": "https://unset.test/authorize", "scope": "files",
        "redirectUri": "%OAUTH_CALLBACK_URI%" }
    ]
    """;

    private readonly WebApplication m_app;

    /// <summary>
    /// The stand-in for the OAuth providers
    /// </summary>
    public StubProvider Provider { get; }

    /// <summary>
    /// The application context the server runs with
    /// </summary>
    public ApplicationContext Context { get; }

    /// <summary>
    /// A client for the server. It does not follow redirects and does not keep cookies.
    /// </summary>
    public HttpClient Client { get; }

    /// <summary>
    /// The folder with the stored V1 tokens, if the server runs with storage
    /// </summary>
    public string? StorageFolder { get; }

    private TestApp(WebApplication app, ApplicationContext context, StubProvider provider, string? storageFolder)
    {
        m_app = app;
        Context = context;
        Provider = provider;
        StorageFolder = storageFolder;
        Client = app.GetTestClient();
        Client.BaseAddress = new Uri($"https://{Hostname}");
    }

    /// <summary>
    /// Starts the server
    /// </summary>
    /// <param name="withStorage">If set, the server stores V1 tokens in a temporary folder</param>
    /// <returns>The running server</returns>
    public static async Task<TestApp> StartAsync(bool withStorage = false)
    {
        // The static files are copied to the output folder, and are read from the current directory
        Directory.SetCurrentDirectory(AppContext.BaseDirectory);

        var storageFolder = withStorage
            ? Directory.CreateTempSubdirectory("oauthserver-tests-").FullName
            : null;

        var configuration = new ApplicationConfiguration(
            Hostname: Hostname,
            AppName: "TestApp",
            DisplayName: "Test App OAuth",
            EnabledServiceIds: "",
            SecretsFilePath: "",
            SecretsPassphrase: "",
            ConfigFilePath: "base64:" + Convert.ToBase64String(Encoding.UTF8.GetBytes(ServiceConfig)),
            StorageString: storageFolder ?? "",
            CustomPrivacyPolicyUrl: "",
            SeqLogUrl: "",
            SeqLogApiKey: "",
            BetterStackSourceToken: "",
            BetterStackEndpoint: ""
        );

        var provider = new StubProvider();
        var context = new ApplicationContext(
            configuration,
            ConfigurationLoader.LoadServices(configuration).ToDictionary(x => x.Id),
            new HttpClient(provider),
            new MemCacher<RequestState>(),
            new MemCacher<AccessToken>(),
            ConfigurationLoader.LoadRenderers(configuration),
            storageFolder == null ? null : new StorageProvider(storageFolder)
        );

        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Logging.ClearProviders();

        var app = builder.Build();
        ServerPipeline.Configure(app, context);
        await app.StartAsync();

        return new TestApp(app, context, provider, storageFolder);
    }

    /// <summary>
    /// The result of starting a login
    /// </summary>
    /// <param name="Response">The response from the login endpoint</param>
    /// <param name="Location">The provider url the browser is sent to</param>
    /// <param name="State">The state given to the provider</param>
    /// <param name="SetCookie">The complete cookie header from the response</param>
    /// <param name="Cookie">The cookie as the browser would send it back</param>
    public sealed record StartedLogin(HttpResponseMessage Response, Uri Location, string State, string SetCookie, string Cookie);

    /// <summary>
    /// Starts a login, as the browser does when the user picks a provider
    /// </summary>
    /// <param name="serviceId">The service to log in to</param>
    /// <param name="origin">The opener origin passed on by the index page, if any</param>
    /// <param name="referer">The referrer the browser sends, if any</param>
    /// <returns>The started login</returns>
    public async Task<StartedLogin> StartLoginAsync(string serviceId = "test", string? origin = null, string? referer = null)
    {
        var url = $"/login?id={Uri.EscapeDataString(serviceId)}";
        if (origin != null)
            url += $"&origin={Uri.EscapeDataString(origin)}";

        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        if (referer != null)
            request.Headers.TryAddWithoutValidation("Referer", referer);

        var response = await Client.SendAsync(request);
        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Redirect), "The login should redirect to the provider");

        var location = response.Headers.Location!;
        var state = Query(location)["state"];
        var setCookie = response.Headers.GetValues("Set-Cookie").Single();

        return new StartedLogin(response, location, state, setCookie, setCookie.Split(';')[0]);
    }

    /// <summary>
    /// Sends the callback the provider redirects the browser to
    /// </summary>
    /// <param name="state">The state from the login</param>
    /// <param name="cookie">The cookie the browser sends, if any</param>
    /// <param name="code">The authorization code</param>
    /// <param name="extraQuery">Any additional query string, without the leading separator</param>
    /// <returns>The response</returns>
    public async Task<HttpResponseMessage> CallbackAsync(string state, string? cookie, string? code = "test-code", string? extraQuery = null)
    {
        var url = $"/logged-in?state={Uri.EscapeDataString(state)}";
        if (code != null)
            url += $"&code={Uri.EscapeDataString(code)}";
        if (extraQuery != null)
            url += "&" + extraQuery;

        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        if (cookie != null)
            request.Headers.TryAddWithoutValidation("Cookie", cookie);

        return await Client.SendAsync(request);
    }

    /// <summary>
    /// Completes a login, and returns the result page
    /// </summary>
    /// <param name="serviceId">The service to log in to</param>
    /// <param name="origin">The opener origin passed on by the index page, if any</param>
    /// <param name="referer">The referrer the browser sends to the login, if any</param>
    /// <returns>The html of the result page</returns>
    public async Task<string> CompleteLoginAsync(string serviceId = "test", string? origin = null, string? referer = null)
    {
        var login = await StartLoginAsync(serviceId, origin, referer);
        var response = await CallbackAsync(login.State, login.Cookie);
        var body = await response.Content.ReadAsStringAsync();
        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK), body);
        return body;
    }

    /// <summary>
    /// Reads the AuthID shown on the result page
    /// </summary>
    /// <param name="html">The html of the result page</param>
    /// <returns>The AuthID</returns>
    public static string AuthIdFromPage(string html)
        => WebUtility.HtmlDecode(Regex.Match(html, "<pre id=\"user-id\">([^<]*)</pre>").Groups[1].Value);

    /// <summary>
    /// Reads the origin the result page will send the AuthID to
    /// </summary>
    /// <param name="html">The html of the result page</param>
    /// <returns>The origin, which is empty if the AuthID is not sent anywhere</returns>
    public static string OpenerOriginFromPage(string html)
    {
        var match = Regex.Match(html, "<body data-opener-origin=\"([^\"]*)\"");
        Assert.That(match.Success, Is.True, "The result page should have the opener origin attribute");
        return WebUtility.HtmlDecode(match.Groups[1].Value);
    }

    /// <summary>
    /// Parses the query string of a url
    /// </summary>
    /// <param name="uri">The url</param>
    /// <returns>The query values</returns>
    public static Dictionary<string, string> Query(Uri uri)
        => Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(uri.Query)
            .ToDictionary(x => x.Key, x => x.Value.ToString());

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        Client.Dispose();
        await m_app.StopAsync();
        await m_app.DisposeAsync();

        if (StorageFolder != null && Directory.Exists(StorageFolder))
            Directory.Delete(StorageFolder, true);
    }
}
