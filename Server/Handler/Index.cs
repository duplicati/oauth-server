using System.Net;

namespace OAuthServer.Handler;

/// <summary>
/// The index handler, responsible for rendering the initial page
/// </summary>
public static class Index
{
    /// <summary>
    /// Handles an index request
    /// </summary>
    /// <param name="context">The http context</param>
    /// <param name="appContext">The application context</param>
    /// <returns>The awaitable token</returns>
    public static async Task Handle(HttpContext context, ApplicationContext appContext)
    {
        // If there is a type in the request, filter the services to only show this one item
        var filter = context.Request.Query["type"].FirstOrDefault();

        // The links are on this server, so the origin of the page that opened it is passed on
        var openerOrigin = OpenerOrigin.FromRequest(context, appContext);

        var serviceItems = appContext.Services.Values
            .Where(x => string.IsNullOrWhiteSpace(filter) || string.Equals(filter, x.Id))
            .Where(x => !string.IsNullOrWhiteSpace(filter) || !x.Hidden)
            .Select(x => new TemplateRenderers.RenderedServiceItem(
                x.Id,
                x.Name,
                openerOrigin == null
                    ? QueryStringBuilder.Build(x.CliToken ? "/cli-token" : "/login", ("id", x.Id))
                    : QueryStringBuilder.Build(x.CliToken ? "/cli-token" : "/login", ("id", x.Id), (OpenerOrigin.ParameterName, openerOrigin)),
                x.ServiceLink,
                x.BrandImage,
                x.Notes
            ))
            .ToList();

        context.Response.ContentType = "text/html";
        context.Response.StatusCode = (int)HttpStatusCode.OK;
        await context.Response.WriteAsync(
            appContext.Render.Index(new TemplateRenderers.IndexTemplateRenderArgs(
                serviceItems
            ))
        );
    }
}