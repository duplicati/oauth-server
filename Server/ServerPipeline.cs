using Microsoft.AspNetCore.Diagnostics;
using Microsoft.Extensions.FileProviders;
using Serilog;

namespace OAuthServer;

/// <summary>
/// Sets up the request pipeline and the endpoints of the server.
/// This is separate from the startup code, so the tests can run the same pipeline.
/// </summary>
public static class ServerPipeline
{
    /// <summary>
    /// The query parameters that are included in the request log.
    /// The rest can hold secrets, such as the authorization code and state in the login callback.
    /// </summary>
    private static readonly string[] LoggedQueryParameters = ["id", "type"];

    /// <summary>
    /// The longest query value that is written to the request log
    /// </summary>
    private const int MaxLoggedQueryValueLength = 64;

    /// <summary>
    /// The content security policy sent with all responses.
    /// The policy allows no inline scripts or styles, so request data can never run as script.
    /// </summary>
    private const string ContentSecurityPolicy =
        "default-src 'none'; " +
        "script-src 'self'; " +
        "style-src 'self'; " +
        "font-src 'self'; " +
        "img-src 'self' data: https:; " +
        "connect-src 'self'; " +
        "form-action 'self'; " +
        "base-uri 'none'; " +
        "frame-ancestors 'none'";

    /// <summary>
    /// Adds the middleware and the endpoints to the application
    /// </summary>
    /// <param name="app">The application to set up</param>
    /// <param name="appContext">The application context</param>
    public static void Configure(WebApplication app, ApplicationContext appContext)
    {
        // Logs each request once, when it has finished.
        // Only the query parameters listed here are logged, as the rest can hold secrets,
        // such as the authorization code and state in the login callback.
        app.Use(async (context, next) =>
        {
            var started = System.Diagnostics.Stopwatch.GetTimestamp();
            try
            {
                await next(context);
            }
            finally
            {
                var query = string.Join("&", LoggedQueryParameters
                    .Where(context.Request.Query.ContainsKey)
                    .Select(x =>
                    {
                        var value = context.Request.Query[x].ToString();
                        if (value.Length > MaxLoggedQueryValueLength)
                            value = value.Substring(0, MaxLoggedQueryValueLength) + "...";
                        return $"{x}={value}";
                    }));

                Log.Information("Request {Method} {Path}{Query} finished with {StatusCode} in {Elapsed:0.0} ms",
                    context.Request.Method,
                    context.Request.Path.Value,
                    query.Length == 0 ? "" : "?" + query,
                    context.Response.StatusCode,
                    System.Diagnostics.Stopwatch.GetElapsedTime(started).TotalMilliseconds);
            }
        });

        // Support LetsEncrypt
        var le_path = Path.Combine(Directory.GetCurrentDirectory(), @".well-known");
        if (Directory.Exists(le_path))
        {
            app.UseStaticFiles(new StaticFileOptions
            {
                FileProvider = new PhysicalFileProvider(le_path),
                RequestPath = new PathString("/.well-known"),
                ServeUnknownFileTypes = true // serve extensionless file
            });
        }

        // Security headers for all responses.
        // The policy allows no inline scripts or styles, so request data can never run as script.
        // Applied in OnStarting so they are also sent with error responses.


        app.Use((context, next) =>
        {
            context.Response.OnStarting(() =>
            {
                context.Response.Headers.XContentTypeOptions = "nosniff";
                context.Response.Headers.ContentSecurityPolicy = ContentSecurityPolicy;
                return Task.CompletedTask;
            });
            return next(context);
        });

        app.MapGet("/login", ctx => Handler.StartLogin.Handle(ctx, appContext));
        app.MapGet("/logged-in", ctx => Handler.CompleteLogin.Handle(ctx, appContext));
        app.MapGet("/privacy-policy", ctx => Handler.PrivacyPolicy.Handle(ctx, appContext));
        app.MapGet("/cli-token", ctx => Handler.CliToken.Handle(ctx, appContext));
        app.MapPost("/cli-token-login", ctx => Handler.CliTokenLogin.Handle(ctx, appContext));
        app.MapGet("/refresh", ctx => Handler.Refresh.Handle(ctx, appContext));
        app.MapPost("/refresh", ctx => Handler.Refresh.Handle(ctx, appContext));
        app.MapGet("/revoke", ctx => Handler.StartRevoke.Handle(ctx, appContext));
        app.MapPost("/revoked", ctx => Handler.CompleteRevoke.Handle(ctx, appContext));
        app.MapGet("/", ctx => Handler.Index.Handle(ctx, appContext));

        app.UseStaticFiles(new StaticFileOptions
        {
            FileProvider = new PhysicalFileProvider(Path.Combine(Directory.GetCurrentDirectory(), @"wwwroot")),
            RequestPath = new PathString("")
        });

        app.UseExceptionHandler(errorApp =>
        {
            errorApp.Run(async context =>
            {
                if (context.Response.HasStarted) return;

                var thrownException = context.Features.Get<IExceptionHandlerPathFeature>()?.Error;

                context.Response.Clear();
                context.Response.Headers.CacheControl = "no-store";

                if (thrownException is UserReportedHttpException ex)
                {
                    context.Response.Headers["X-Reason"] = ex.Message;
                    context.Response.StatusCode = (int)ex.StatusCode;
                }
                else
                {
                    context.Response.StatusCode = StatusCodes.Status500InternalServerError;
                }

                context.Response.Headers["Access-Control-Expose-Headers"] = "X-Reason";
                context.Response.ContentType = "text/plain";

                var body = thrownException is UserReportedHttpException
                           ? thrownException.Message
                           : "An error occurred";

                await context.Response.WriteAsync(body);
            });
        });

        // Rejected requests are expected outcomes of bad input, not server faults.
        // They are handled here, inside the exception handler above, so they are logged as warnings
        // and never reach the handler's error-level "unhandled exception" log entry.
        app.Use(async (context, next) =>
        {
            try
            {
                await next(context);
            }
            catch (UserReportedHttpException ex) when (!context.Response.HasStarted)
            {
                Log.Warning(ex.InnerException, "Request {Method} {Path} rejected with {StatusCode}: {Reason}",
                    context.Request.Method, context.Request.Path.Value, (int)ex.StatusCode, ex.Message);

                await WriteRejectionAsync(context, (int)ex.StatusCode, ex.Message);
            }
            catch (BadHttpRequestException ex) when (!context.Response.HasStarted)
            {
                // Malformed requests, such as an unreadable or too large form; the details are only logged
                Log.Warning("Request {Method} {Path} rejected with {StatusCode}: {Reason}",
                    context.Request.Method, context.Request.Path.Value, ex.StatusCode, ex.Message);

                await WriteRejectionAsync(context, ex.StatusCode, "Bad request");
            }
        });
    }

    /// <summary>
    /// Writes the response for a rejected request
    /// </summary>
    /// <param name="context">The http context</param>
    /// <param name="statusCode">The status code to respond with</param>
    /// <param name="reason">The reason to report to the caller</param>
    /// <returns>An awaitable task</returns>
    private static Task WriteRejectionAsync(HttpContext context, int statusCode, string reason)
    {
        context.Response.Clear();
        context.Response.Headers.CacheControl = "no-store";
        context.Response.Headers["X-Reason"] = reason;
        context.Response.Headers["Access-Control-Expose-Headers"] = "X-Reason";
        context.Response.StatusCode = statusCode;
        context.Response.ContentType = "text/plain";

        return context.Response.WriteAsync(reason);
    }
}
