using OAuthServer;
using Serilog;
using Serilog.Events;

var appconfig = ConfigurationLoader.LoadApplicationConfiguration(args);
var renderers = ConfigurationLoader.LoadRenderers(appconfig);
var services = ConfigurationLoader.LoadServices(appconfig)
    .ToDictionary(x => x.Id);

var stateTokenCache = new MemCacher<RequestState>();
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

ServerPipeline.Configure(app, appContext);

Log.Information("Starting OAuth Server at {Url}", appconfig.Hostname);

try
{
    app.Run();
}
finally
{
    Log.CloseAndFlush();
}
