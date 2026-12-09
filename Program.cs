using Microsoft.AspNetCore.Diagnostics;
using Microsoft.Extensions.FileProviders;
using OAuthServer;
using BetterStack.Logs.Serilog;
using Serilog;
using Serilog.Events;

var appconfig = ConfigurationLoader.LoadApplicationConfiguration(args);
var renderers = ConfigurationLoader.LoadRenderers(appconfig);
var services = ConfigurationLoader.LoadServices(appconfig)
    .ToDictionary(x => x.Id);

var stateTokenCache = new MemCacher<RequestState>();
var fetchTokenCache = new MemCacher<FetchToken>();
var accessTokenCache = new MemCacher<AccessToken>();
var httpClient = new HttpClient(
    // Per docs, we refresh every 15 min to ensure DNS TTL is re-applied
    new SocketsHttpHandler() { PooledConnectionLifetime = TimeSpan.FromMinutes(15) }
);

var storage = string.IsNullOrWhiteSpace(appconfig.StorageString)
    ? null
    : new StorageProvider(appconfig.StorageString);

var appContext = new ApplicationContext(
    appconfig,
    services,
    httpClient,
    stateTokenCache,
    fetchTokenCache,
    accessTokenCache,
    renderers,
    storage
);

var builder = WebApplication.CreateBuilder(args);
var logConfiguration = new LoggerConfiguration()
    // The built-in request entries include the full query string, which carries authorization codes
    // and other secrets. They are turned off, and each request is logged once by the middleware below.
    .MinimumLevel.Override("Microsoft.AspNetCore.Hosting.Diagnostics", LogEventLevel.Warning)
    .MinimumLevel.Override("Microsoft.AspNetCore.Routing.EndpointMiddleware", LogEventLevel.Warning)
    .WriteTo.Console();
builder.Host.UseSerilog();

if (!string.IsNullOrWhiteSpace(appconfig.SeqLogUrl))
    logConfiguration = logConfiguration.WriteTo.Seq(appconfig.SeqLogUrl, apiKey: appconfig.SeqLogApiKey);

if (!string.IsNullOrWhiteSpace(appconfig.BetterStackSourceToken))
{
    // The ingesting endpoint is specific to the source; it can be given as a hostname or a full url
    var betterStackEndpoint = appconfig.BetterStackEndpoint;
    if (!string.IsNullOrWhiteSpace(betterStackEndpoint) && !betterStackEndpoint.Contains("://"))
        betterStackEndpoint = $"https://{betterStackEndpoint}";

    logConfiguration = string.IsNullOrWhiteSpace(betterStackEndpoint)
        ? logConfiguration.WriteTo.BetterStack(sourceToken: appconfig.BetterStackSourceToken)
        : logConfiguration.WriteTo.BetterStack(sourceToken: appconfig.BetterStackSourceToken, betterStackEndpoint: betterStackEndpoint);
}

Log.Logger = logConfiguration
    .CreateLogger();

// Report where the V1 tokens are stored, so a missing or unexpected storage is visible in the log.
// Only the type is logged, as the storage string can contain credentials.
if (storage == null)
    Log.Warning("No storage is configured; only V2 tokens are issued, and V1 tokens cannot be refreshed or revoked");
else
    Log.Information("V1 tokens are stored in {StorageType} storage",
        appconfig.StorageString.IndexOf("://") < 0 ? "file" : appconfig.StorageString.Substring(0, appconfig.StorageString.IndexOf("://")));

var app = builder.Build();

// Logs each request once, when it has finished.
// Only the query parameters listed here are logged, as the rest can hold secrets,
// such as the authorization code and state in the login callback.
string[] loggedQueryParameters = ["id", "type"];
const int maxLoggedQueryValueLength = 64;

app.Use(async (context, next) =>
{
    var started = System.Diagnostics.Stopwatch.GetTimestamp();
    try
    {
        await next(context);
    }
    finally
    {
        var query = string.Join("&", loggedQueryParameters
            .Where(context.Request.Query.ContainsKey)
            .Select(x =>
            {
                var value = context.Request.Query[x].ToString();
                if (value.Length > maxLoggedQueryValueLength)
                    value = value.Substring(0, maxLoggedQueryValueLength) + "...";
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
const string contentSecurityPolicy =
    "default-src 'none'; " +
    "script-src 'self'; " +
    "style-src 'self'; " +
    "font-src 'self'; " +
    "img-src 'self' data: https:; " +
    "connect-src 'self'; " +
    "form-action 'self'; " +
    "base-uri 'none'; " +
    "frame-ancestors 'none'";

app.Use((context, next) =>
{
    context.Response.OnStarting(() =>
    {
        context.Response.Headers.XContentTypeOptions = "nosniff";
        context.Response.Headers.ContentSecurityPolicy = contentSecurityPolicy;
        return Task.CompletedTask;
    });
    return next(context);
});

app.MapGet("/login", ctx => OAuthServer.Handler.StartLogin.Handle(ctx, appContext));
app.MapGet("/logged-in", ctx => OAuthServer.Handler.CompleteLogin.Handle(ctx, appContext));
app.MapGet("/privacy-policy", ctx => OAuthServer.Handler.PrivacyPolicy.Handle(ctx, appContext));
app.MapGet("/fetch", ctx => OAuthServer.Handler.Fetch.Handle(ctx, appContext));
app.MapGet("/cli-token", ctx => OAuthServer.Handler.CliToken.Handle(ctx, appContext));
app.MapPost("/cli-token-login", ctx => OAuthServer.Handler.CliTokenLogin.Handle(ctx, appContext));
app.MapGet("/refresh", ctx => OAuthServer.Handler.Refresh.Handle(ctx, appContext));
app.MapPost("/refresh", ctx => OAuthServer.Handler.Refresh.Handle(ctx, appContext));
app.MapGet("/revoke", ctx => OAuthServer.Handler.StartRevoke.Handle(ctx, appContext));
app.MapPost("/revoked", ctx => OAuthServer.Handler.CompleteRevoke.Handle(ctx, appContext));
app.MapGet("/", ctx => OAuthServer.Handler.Index.Handle(ctx, appContext));

app.UseStaticFiles(new StaticFileOptions
{
    FileProvider = new PhysicalFileProvider(Path.Combine(Directory.GetCurrentDirectory(), @"wwwroot")),
    RequestPath = new PathString("")
});

app.UseExceptionHandler(app =>
{
    app.Run(async context =>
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

static Task WriteRejectionAsync(HttpContext context, int statusCode, string reason)
{
    context.Response.Clear();
    context.Response.Headers.CacheControl = "no-store";
    context.Response.Headers["X-Reason"] = reason;
    context.Response.Headers["Access-Control-Expose-Headers"] = "X-Reason";
    context.Response.StatusCode = statusCode;
    context.Response.ContentType = "text/plain";

    return context.Response.WriteAsync(reason);
}

Log.Information("Starting OAuth Server at {Url}", appconfig.Hostname);

try
{
    app.Run();
}
finally
{
    Log.CloseAndFlush();
}
