namespace OAuthServer.Handler;

/// <summary>
/// Finds the origin of the page that opened the login.
/// The AuthID is only sent to that origin, and only after the user has confirmed it.
/// </summary>
/// <remarks>
/// The origin is not trusted for anything but being the target of the message with the AuthID.
/// The browser only delivers the message if the window that opened the login really has that origin,
/// so a made-up origin does not give access to the AuthID.
/// </remarks>
public static class OpenerOrigin
{
    /// <summary>
    /// The name of the query and form value that carries the origin from the index page
    /// </summary>
    public const string ParameterName = "origin";

    /// <summary>
    /// Finds the origin of the page that opened the login
    /// </summary>
    /// <param name="context">The http context</param>
    /// <param name="appContext">The application context</param>
    /// <returns>The origin, or <c>null</c> if it is not known</returns>
    public static string? FromRequest(HttpContext context, ApplicationContext appContext)
    {
        // The index page passes the origin on, as its own links have this server as the referrer
        var carried = context.Request.HasFormContentType
            ? context.Request.Form[ParameterName].FirstOrDefault()
            : context.Request.Query[ParameterName].FirstOrDefault();

        return Normalize(carried, context, appContext)
            ?? Normalize(context.Request.Headers.Referer.FirstOrDefault(), context, appContext);
    }

    /// <summary>
    /// Reduces a url to its origin, in the form the browser uses for it
    /// </summary>
    /// <param name="value">The url or origin</param>
    /// <param name="context">The http context</param>
    /// <param name="appContext">The application context</param>
    /// <returns>The origin, or <c>null</c> if the value is not a http origin, or is this server</returns>
    private static string? Normalize(string? value, HttpContext context, ApplicationContext appContext)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > 2048)
            return null;

        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri))
            return null;

        if (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps)
            return null;

        if (!string.IsNullOrEmpty(uri.UserInfo) || string.IsNullOrEmpty(uri.Host))
            return null;

        // Uri.Host has the brackets for IPv6 addresses, the IDN host does not
        var host = uri.HostNameType == UriHostNameType.IPv6 ? uri.Host : uri.IdnHost;
        var authority = (uri.IsDefaultPort ? host : $"{host}:{uri.Port}").ToLowerInvariant();

        // Pages on this server are not an opener
        if (string.Equals(authority, context.Request.Host.Value, StringComparison.OrdinalIgnoreCase)
            || string.Equals(authority, appContext.Configuration.Hostname, StringComparison.OrdinalIgnoreCase))
            return null;

        return $"{uri.Scheme}://{authority}";
    }
}
