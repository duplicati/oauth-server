namespace OAuthServer.Handler;

/// <summary>
/// Implements a handler that queries the fetch token state, 
/// allowing a client to retrieve the token after completing the login
/// </summary>
public static class Fetch
{
    /// <summary>
    /// The allowed format for a JSONP callback name: dot-separated identifiers, such as <c>angular.callbacks._0</c>
    /// </summary>
    private static readonly System.Text.RegularExpressions.Regex ValidCallbackName =
        new(@"\A[A-Za-z_$][A-Za-z0-9_$]*(\.[A-Za-z_$][A-Za-z0-9_$]*)*\z", System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    /// <summary>
    /// The maximum length of a JSONP callback name
    /// </summary>
    private const int MaxCallbackNameLength = 128;

    /// <summary>
    /// Handles a fetch request
    /// </summary>
    /// <param name="context">The http context</param>
    /// <param name="appContext">The application context</param>
    /// <returns>The awaitable token</returns>
    public static Task Handle(HttpContext context, ApplicationContext appContext)
    {
        var token = context.Request.Query["token"].FirstOrDefault();
        if (string.IsNullOrWhiteSpace(token))
            return WriteWrappedJsonAsync(context, new { error = "Missing token" });

        var fetchToken = appContext.FetchTokens.GetValue(token);
        if (fetchToken == null)
            return WriteWrappedJsonAsync(context, new { error = "No such entry" });

        if (string.IsNullOrWhiteSpace(fetchToken.AuthId))
            return WriteWrappedJsonAsync(context, new { wait = "Not ready" });

        // The AuthID can only be fetched once
        appContext.FetchTokens.Remove(token);

        return WriteWrappedJsonAsync(context, new { authid = fetchToken.AuthId });
    }

    /// <summary>
    /// Helper method that wraps json in jsonp if required
    /// </summary>
    /// <param name="context">The context to use</param>
    /// <param name="data">The data to return</param>
    /// <returns>The data, either as JSON or wrapped JSONP as requested</returns>
    private static Task WriteWrappedJsonAsync(HttpContext context, object data)
    {
        var inner = System.Text.Json.JsonSerializer.Serialize(data);
        var cb = context.Request.Query["callback"].FirstOrDefault()
            ?? context.Request.Query["jsonp"].FirstOrDefault();

        // The body is JSON, make sure it is never sniffed as something else
        context.Response.Headers.XContentTypeOptions = "nosniff";

        if (string.IsNullOrWhiteSpace(cb))
        {
            context.Response.ContentType = "application/json";
            return context.Response.WriteAsync(inner);
        }
        else
        {
            // The callback is echoed into a script, so only accept a plain function reference
            if (cb.Length > MaxCallbackNameLength || !ValidCallbackName.IsMatch(cb))
                throw new UserReportedHttpException("Invalid callback name");

            context.Response.ContentType = "application/javascript";
            return context.Response.WriteAsync($"{cb}({inner})");
        }
    }
}
