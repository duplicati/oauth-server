using System.Security.Cryptography;

namespace OAuthServer.Handler;

/// <summary>
/// Creates a state and redirects the user to the login page
/// </summary>
public static class StartLogin
{
    /// <summary>
    /// The lifetime of the state token
    /// </summary>
    private static readonly TimeSpan StateLifetime = TimeSpan.FromMinutes(10);

    /// <summary>
    /// The path the state cookie is sent to, which is the login callback
    /// </summary>
    private const string StateCookiePath = "/logged-in";

    /// <summary>
    /// Gets the name of the cookie that ties a state to the browser that started the login.
    /// The state key is part of the name, so several logins can run in the same browser.
    /// </summary>
    /// <param name="statekey">The state key</param>
    /// <returns>The cookie name</returns>
    public static string StateCookieName(string statekey)
        => $"oauth-state-{statekey}";

    /// <summary>
    /// Gets the options for the state cookie
    /// </summary>
    /// <param name="service">The service being logged in to</param>
    /// <returns>The cookie options</returns>
    public static CookieOptions StateCookieOptions(ServiceConfiguration service)
        => new CookieOptions
        {
            HttpOnly = true,
            // The cookie is read on the callback, so it follows the scheme of the callback
            Secure = service.RedirectUri.StartsWith("https://", StringComparison.OrdinalIgnoreCase),
            // Lax is required, as the callback is a navigation from the provider
            SameSite = SameSiteMode.Lax,
            Path = StateCookiePath,
            IsEssential = true
        };

    /// <summary>
    /// Handles the request
    /// </summary>
    /// <param name="context">The request context</param>
    /// <param name="appContext">The application context</param>
    /// <returns>A completed task</returns>
    public static Task Handle(HttpContext context, ApplicationContext appContext)
    {
        // Find the OAuth service we are authenticating against
        var id = context.Request.Query["id"].FirstOrDefault();
        var service = appContext.Services.GetValueOrDefault(id ?? string.Empty);
        if (service == null)
            throw new UserReportedHttpException("Service not supported");

        // Pass the fetch token if we are set up
        var token = context.Request.Query["token"].FirstOrDefault();
        if (string.IsNullOrWhiteSpace(token) || appContext.FetchTokens.GetValue(token) == null)
            token = null;

        // We should use V2, unless storage is configured
        var useV2 = appContext.Storage == null || service.PreferV2;

        // Set up a state to provide access to the OAuth service.
        // The nonce is only given to this browser, so the callback can check
        // that the login is completed in the browser that started it
        var nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        var state = new RequestState(service.Id, token, useV2, nonce);
        var statekey = Guid.NewGuid().ToString("N");

        // Just in case....
        if (appContext.ActiveRequests.GetValue(statekey) != null)
            throw new Exception("Unexpected state key conflict");

        appContext.ActiveRequests.SetValue(state, statekey, StateLifetime);

        var cookieOptions = StateCookieOptions(service);
        cookieOptions.MaxAge = StateLifetime;
        context.Response.Cookies.Append(StateCookieName(statekey), nonce, cookieOptions);
        context.Response.Headers.CacheControl = "no-store";

        // Create the redirect url
        var link = QueryStringBuilder.Build(
            service.LoginUrl,

            ("client_id", service.ClientId),
            ("response_type", "code"),
            ("scope", service.Scope),
            ("state", statekey),
            ("redirect_uri", service.RedirectUri)
        );

        if (!string.IsNullOrWhiteSpace(service.ExtraUrl))
            link += service.ExtraUrl;

        context.Response.Redirect(link, false);
        return Task.CompletedTask;
    }
}