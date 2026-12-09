using System.Collections.Immutable;
using System.CommandLine;
using System.Reflection;
using HandlebarsDotNet;
namespace OAuthServer;

public static class ConfigurationLoader
{
    /// <summary>
    /// Placeholder string for using the default callback Uri
    /// </summary>
    public const string DefaultCallbackUri = "%OAUTH_CALLBACK_URI%";

    /// <summary>
    /// Placeholder string for using the default callback Uri
    /// </summary>
    public const string Hostname = "%HOSTNAME%";

    /// <summary>
    /// The environment key for the application name
    /// </summary>
    private const string AppNameEnvKey = "APPNAME";

    /// <summary>
    /// The environment key for the hostname
    /// </summary>
    private const string HostNameEnvKey = "HOSTNAME";

    /// <summary>
    /// The environment key for the hostname
    /// </summary>
    private const string RedirectHostNameEnvKey = "REDIRECT_HOSTNAME";

    /// <summary>
    /// The environment key for the display
    /// </summary>
    private const string DisplayNameEnvKey = "DISPLAYNAME";

    /// <summary>
    /// The environment key for the services
    /// </summary>
    private const string ServicesEnvKey = "SERVICES";

    /// <summary>
    /// The environment key for the secrets file
    /// </summary>
    private const string SecretsFileEnvKey = "SECRETS";

    /// <summary>
    /// The environment key for the passphrase to decrypt the secrets file
    /// </summary>
    private const string SecretsPassphraseKey = "SECRETS_PASSPHRASE";

    /// <summary>
    /// The environment key for the config file
    /// </summary>
    private const string ConfigFileEnvKey = "CONFIGFILE";

    /// <summary>
    /// The environment key for the storage destination
    /// </summary>
    private const string StorageStringEnvKey = "STORAGE";

    /// <summary>
    /// URL for the privacy policy, if not using the default
    /// </summary>
    private const string PrivacyPolicyEnvKey = "PRIVACY_POLICY_URL";

    /// <summary>
    /// The environment key for the Seq logging Url
    /// </summary>
    private const string SeqUrlEnvKey = "SEQ_URL";

    /// <summary>
    /// The environment key for the Seq API key
    /// </summary>
    private const string SeqApiKeyEnvKey = "SEQ_APIKEY";

    /// <summary>
    /// The environment key for the Better Stack source token
    /// </summary>
    private const string BetterStackSourceTokenEnvKey = "BETTERSTACK_SOURCE_TOKEN";

    /// <summary>
    /// The environment key for the Better Stack ingesting endpoint
    /// </summary>
    private const string BetterStackEndpointEnvKey = "BETTERSTACK_ENDPOINT";

    /// <summary>
    /// The service configuration resource filename
    /// </summary>
    private const string ConfigResourceFilename = "config.json";

    /// <summary>
    /// Matches a placeholder, such as <c>%GD_CLIENT_ID%</c>, that was not replaced with a value
    /// </summary>
    private static readonly System.Text.RegularExpressions.Regex UnresolvedPlaceholder =
        new System.Text.RegularExpressions.Regex(@"^%[^%\s]+%$", System.Text.RegularExpressions.RegexOptions.Compiled);

    /// <summary>
    /// Checks if a credential has a usable value
    /// </summary>
    /// <param name="value">The value to check</param>
    /// <returns><c>true</c> if the value is set and is not a placeholder; <c>false</c> otherwise</returns>
    private static bool IsConfiguredCredential(string? value)
        => !string.IsNullOrWhiteSpace(value) && !UnresolvedPlaceholder.IsMatch(value.Trim());

    /// <summary>
    /// The deserializer options to use when reading settings
    /// </summary>
    /// <returns></returns>
    private static readonly System.Text.Json.JsonSerializerOptions DeserializerOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    /// <summary>
    /// Returns the manifest resource stream with the given name, or null if no stream was found
    /// </summary>
    /// <param name="name">The stream to locate</param>
    /// <param name="assembly">The optional assembly</param>
    /// <returns>The stream matching the name, or <c>null</c></returns>
    private static Stream? GetResourceStreamByName(string name, Assembly? assembly = null)
    {
        var resourcename = (assembly ?? typeof(Program).Assembly).GetManifestResourceNames()
            .FirstOrDefault(x =>
                x.Equals(name, StringComparison.OrdinalIgnoreCase)
                || x.EndsWith("." + name, StringComparison.OrdinalIgnoreCase)); // Handle namespace.folder.name

        if (resourcename == null)
            return null;

        return typeof(Program).Assembly.GetManifestResourceStream(resourcename);
    }

    /// <summary>
    /// Deserializes a resource stream
    /// </summary>
    /// <param name="name">The stream to locate</param>
    /// <param name="assembly">The optional assembly</param>
    /// <typeparam name="T">The datatype to deserialize</typeparam>
    /// <returns>The deserialized object</returns>
    private static T DeserializeResourceStream<T>(string name, Assembly? assembly = null)
    {
        using var stream = GetResourceStreamByName(name)
            ?? throw new Exception($"Missing {name} file in assembly");

        return DeserializeStream<T>(stream, name);
    }

    /// <summary>
    /// Reads an embedded resource as a string
    /// </summary>
    /// <param name="name">The stream to locate</param>
    /// <param name="assembly">The optional assembly</param>
    /// <returns>The stream contents</returns>
    private static string GetResourceStreamAsString(string name, Assembly? assembly = null)
    {
        using var stream = new StreamReader(GetResourceStreamByName(name)
            ?? throw new Exception($"Missing {name} file in assembly"));

        return stream.ReadToEnd();
    }

    /// <summary>
    /// Deserializes a file
    /// </summary>
    /// <param name="stream">Path to the file to deserialize</param>
    /// <typeparam name="T">The datatype to deserialize</typeparam>
    /// <returns>The deserialized object</returns>
    private static T DeserializeFile<T>(string path)
    {
        using var stream = File.OpenRead(path);
        return DeserializeStream<T>(stream, path);
    }

    /// <summary>
    /// Deserializes a stream
    /// </summary>
    /// <param name="stream">The stream to deserialize</param>
    /// <param name="name">The name or path to add to the error mesasge</param>
    /// <typeparam name="T">The datatype to deserialize</typeparam>
    /// <returns>The deserialized object</returns>
    private static T DeserializeStream<T>(Stream stream, string name)
    {
        return System.Text.Json.JsonSerializer.Deserialize<T>(
            stream,
            DeserializerOptions
        ) ?? throw new Exception($"Failed to deserialize {name}");
    }

    /// <summary>
    /// The field names not settable by the default object
    /// </summary>
    private static readonly HashSet<string> NonDefaultValueFields = new HashSet<string>() {
        nameof(ServiceConfiguration.Id),
        nameof(ServiceConfiguration.ClientId),
        nameof(ServiceConfiguration.ClientSecret)
     };

    /// <summary>
    /// Translates placeholders into actual values
    /// </summary>
    /// <param name="name">The property name</param>
    /// <param name="record">The record to use</param>
    /// <param name="defaults">The defaults to use if there is no value</param>
    /// <param name="translates">A lookup with the strings that should be translated</param>
    /// <returns>The resulting string</returns>
    private static object? Translate(string name, ServiceRecord record, ServiceDefault? defaults, IReadOnlyDictionary<string, string> translates)
    {
        var sourceprop = typeof(ServiceRecord).GetProperty(name) ?? throw new Exception($"The property {name} is not found on type {nameof(ServiceRecord)}");
        var sourceproptype = Nullable.GetUnderlyingType(sourceprop.PropertyType) ?? sourceprop.PropertyType;

        var targetfield = typeof(ServiceConfiguration).GetProperty(name) ?? throw new Exception($"The property {name} is not found on type {nameof(ServiceConfiguration)}");
        var targetproptype = Nullable.GetUnderlyingType(targetfield.PropertyType) ?? targetfield.PropertyType;

        if (sourceproptype != targetproptype)
            throw new Exception($"Field {name} on {nameof(ServiceRecord)} has type {sourceproptype.Name} but the property has type {targetproptype.Name} on {nameof(ServiceConfiguration)}");

        var sourcevalue = sourceprop.GetValue(record);
        if (sourcevalue != null)
            sourcevalue = Convert.ChangeType(sourcevalue, sourceproptype);

        if (!NonDefaultValueFields.Contains(name) && defaults != null && sourcevalue == null)
        {
            var defaultprop = typeof(ServiceDefault).GetProperty(name) ?? throw new Exception($"The property {name} is not found on type {nameof(ServiceDefault)}");
            var defaultproptype = Nullable.GetUnderlyingType(defaultprop.PropertyType) ?? defaultprop.PropertyType;

            if (sourceproptype != defaultproptype)
                throw new Exception($"Field {name} on {nameof(ServiceRecord)} has type {sourceproptype.Name} but the property has type {defaultproptype.Name} on {nameof(ServiceDefault)}");

            var targetvalue = defaultprop.GetValue(defaults);
            if (targetvalue != null)
                sourcevalue = Convert.ChangeType(targetvalue, sourceproptype);
        }

        if (sourcevalue != null && sourcevalue is string svs)
        {
            if (translates.TryGetValue(svs, out var translated) && translated != null)
                sourcevalue = translated;

            sourcevalue = Environment.ExpandEnvironmentVariables((string)sourcevalue);
        }

        if (sourcevalue != null)
            return sourcevalue;

        if (Nullable.GetUnderlyingType(targetfield.PropertyType) != null || !targetfield.PropertyType.IsValueType)
            return null;

        return Activator.CreateInstance(targetproptype);
    }

    /// <summary>
    /// The application configuration from the commandline
    /// </summary>
    /// <param name="Hostname">The hostname to use</param>
    /// <param name="AppName">The name of the application</param>
    /// <param name="DisplayName">The display name of the application</param>
    /// <param name="Services">The services to enable</param>
    /// <param name="Secrets">The secrets file</param>
    /// <param name="SecretsPassphrase">The passphrase to decrypt the secrets file</param>
    /// <param name="ConfigFile">The configuration file</param>
    /// <param name="Storage">The storage destination</param>
    /// <param name="PrivacyPolicy">The URL to the privacy policy</param>
    /// <param name="SeqUrl">The Seq logging URL</param>
    /// <param name="SeqApiKey">The Seq API key</param>
    /// <param name="BetterStackSourceToken">The Better Stack source token</param>
    /// <param name="BetterStackEndpoint">The Better Stack ingesting endpoint</param>
    /// <param name="ListenPorts">The port to listen on</param>
    private sealed record CommandLineArguments(
        string? Hostname,
        string? AppName,
        string? DisplayName,
        string? Services,
        string? Secrets,
        string? SecretsPassphrase,
        string? ConfigFile,
        string? Storage,
        string? PrivacyPolicy,
        string? SeqUrl,
        string? SeqApiKey,
        string? BetterStackSourceToken,
        string? BetterStackEndpoint,
        int? ListenPorts,
        string? ListenUrls,
        string? CertificatePath,
        string? CertificatePassword
    );

    /// <summary>
    /// The commandline binder does not support underscores in the names
    /// </summary>
    private static readonly Dictionary<string, string> EnvNameMap = new()
    {
        { nameof(CommandLineArguments.SecretsPassphrase), SecretsPassphraseKey },
        { nameof(CommandLineArguments.PrivacyPolicy), PrivacyPolicyEnvKey },
        { nameof(CommandLineArguments.SeqUrl), SeqUrlEnvKey },
        { nameof(CommandLineArguments.SeqApiKey), SeqApiKeyEnvKey },
        { nameof(CommandLineArguments.BetterStackSourceToken), BetterStackSourceTokenEnvKey },
        { nameof(CommandLineArguments.BetterStackEndpoint), BetterStackEndpointEnvKey },
        { nameof(CommandLineArguments.ListenPorts), "ASPNETCORE_HTTP_PORTS" },
        { nameof(CommandLineArguments.ListenUrls), "ASPNETCORE_URLS" },
        { nameof(CommandLineArguments.CertificatePath), "ASPNETCORE_Kestrel__Certificates__Default__Path" },
        { nameof(CommandLineArguments.CertificatePassword), "ASPNETCORE_Kestrel__Certificates__Default__Password" }
    };

    /// <summary>
    /// Creates a command to run the OAuth server
    /// </summary>
    /// <returns></returns>
    private static Command CreateCommand()
    {
        var hostname = new Option<string>("--hostname") { Description = "The hostname to listen on", DefaultValueFactory = _ => "localhost" };
        var appname = new Option<string>("--appname") { Description = "The name of the application", DefaultValueFactory = _ => "Duplicati" };
        var displayname = new Option<string>("--displayname") { Description = "The display name of the application", DefaultValueFactory = _ => "Duplicati OAuth Handler" };
        var services = new Option<string>("--services") { Description = "The services to enable" };
        var secrets = new Option<string>("--secrets") { Description = "The secrets file" };
        var secretsPassphrase = new Option<string>("--secrets-passphrase") { Description = "The passphrase to decrypt the secrets file" };
        var configfile = new Option<string>("--configfile") { Description = "The configuration file" };
        var storage = new Option<string>("--storage") { Description = "The storage destination for V1 tokens; if not set, only V2 tokens are issued" };
        var privacyPolicy = new Option<string>("--privacy-policy") { Description = "The URL to the privacy policy" };
        var seqUrl = new Option<string>("--seq-url") { Description = "The Seq logging URL" };
        var seqApiKey = new Option<string>("--seq-apikey") { Description = "The Seq API key" };
        var betterStackSourceToken = new Option<string>("--betterstack-source-token") { Description = "The Better Stack source token" };
        var betterStackEndpoint = new Option<string>("--betterstack-endpoint") { Description = "The Better Stack ingesting endpoint" };
        var listenPorts = new Option<int?>("--listen-ports") { Description = "The port to listen on" };
        var listenUrls = new Option<string>("--listen-urls") { Description = "The URL to listen on", DefaultValueFactory = _ => "http://localhost:8080" };
        var certificatePath = new Option<string>("--certificate-path") { Description = "The path to the certificate file" };
        var certificatePassword = new Option<string>("--certificate-password") { Description = "The password for the certificate file" };

        var command = new Command("run", "Starts the OAuth server")
        {
            hostname, appname, displayname, services, secrets, secretsPassphrase, configfile, storage,
            privacyPolicy, seqUrl, seqApiKey, betterStackSourceToken, betterStackEndpoint,
            listenPorts, listenUrls, certificatePath, certificatePassword
        };

        // The names of the options given on the command line, without the dashes, which matches
        // the property names. Options that only have their default value are not included.
        HashSet<string> GivenOptions(ParseResult result)
            => command.Options
                .Where(x => result.GetResult(x) is { Implicit: false })
                .Select(x => x.Name.TrimStart('-').Replace("-", ""))
                .ToHashSet(StringComparer.OrdinalIgnoreCase);

        command.SetAction(result => SetEnvFromCommandlineArgs(GivenOptions(result), new CommandLineArguments(
            Hostname: result.GetValue(hostname),
            AppName: result.GetValue(appname),
            DisplayName: result.GetValue(displayname),
            Services: result.GetValue(services),
            Secrets: result.GetValue(secrets),
            SecretsPassphrase: result.GetValue(secretsPassphrase),
            ConfigFile: result.GetValue(configfile),
            Storage: result.GetValue(storage),
            PrivacyPolicy: result.GetValue(privacyPolicy),
            SeqUrl: result.GetValue(seqUrl),
            SeqApiKey: result.GetValue(seqApiKey),
            BetterStackSourceToken: result.GetValue(betterStackSourceToken),
            BetterStackEndpoint: result.GetValue(betterStackEndpoint),
            ListenPorts: result.GetValue(listenPorts),
            ListenUrls: result.GetValue(listenUrls),
            CertificatePath: result.GetValue(certificatePath),
            CertificatePassword: result.GetValue(certificatePassword)
        )));

        return command;
    }

    /// <summary>
    /// Sets the environment variables from the command line arguments
    /// </summary>
    /// <remarks>
    /// An option given on the command line is always used. An option that was not given
    /// only gets its default value if the environment variable is not set, so a deployment
    /// can be configured with environment variables alone.
    /// </remarks>
    /// <param name="givenOptions">The names of the options that were given on the command line</param>
    /// <param name="args">The parsed arguments</param>
    private static void SetEnvFromCommandlineArgs(HashSet<string> givenOptions, CommandLineArguments args)
    {
        static string EnvName(string propertyName)
            => EnvNameMap.GetValueOrDefault(propertyName, propertyName).ToUpperInvariant();

        bool UseEnvironmentValue(string propertyName)
            => !givenOptions.Contains(propertyName)
                && !string.IsNullOrEmpty(Environment.GetEnvironmentVariable(EnvName(propertyName)));

        // The default listen url is not used if the ports are set, as the url would take precedence over the ports
        var portsAreSet = args.ListenPorts != null
            || !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("ASPNETCORE_HTTP_PORTS"))
            || !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("ASPNETCORE_HTTPS_PORTS"));
        if (portsAreSet && !givenOptions.Contains(nameof(CommandLineArguments.ListenUrls)))
            args = args with { ListenUrls = null };

        if (!string.IsNullOrWhiteSpace(args.Storage) && !UseEnvironmentValue(nameof(CommandLineArguments.Storage)))
        {
            if (args.Storage.IndexOf("://") < 0)
                args = args with { Storage = $"file://{args.Storage}?pathmapped=true" };

            if (args.Storage.StartsWith("file://"))
            {
                var parts = args.Storage.Substring("file://".Length).Split('?', 2);
                if (!Path.IsPathRooted(parts[0]))
                    parts[0] = Path.Combine(Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location) ?? "", parts[0]);
                var path = Path.GetFullPath(parts[0]);
                args = args with { Storage = $"file://{path}?{parts.Skip(1).FirstOrDefault()}" };
                if (!Directory.Exists(path))
                    Directory.CreateDirectory(path);
            }
        }

        args.GetType().GetProperties().ToList().ForEach(x =>
        {
            var value = x.GetValue(args);
            if (value != null && !UseEnvironmentValue(x.Name))
                Environment.SetEnvironmentVariable(EnvName(x.Name), value.ToString());
        });

    }

    /// <summary>
    /// Loads the application settings from the command line arguments
    /// </summary>
    /// <param name="args">The command line arguments</param>
    /// <returns>The application configuration</returns>
    public static ApplicationConfiguration LoadApplicationConfiguration(string[] args)
    {
        var root = new RootCommand
        {
            CreateCommand()
        };

        var res = root.Parse(args).Invoke();
        if (res != 0)
            Environment.Exit(res);

        return LoadApplicationConfiguration();
    }

    /// <summary>
    /// Loads the application settings from the embedded settings file
    /// </summary>
    /// <returns>The application configuration</returns>
    private static ApplicationConfiguration LoadApplicationConfiguration()
    {
        // Slightly backwards to set the environment variables from the command line arguments,
        // but this enables us to be be more Docker compatible
        var settings = new ApplicationConfiguration(
            Environment.GetEnvironmentVariable(RedirectHostNameEnvKey) ?? Environment.GetEnvironmentVariable(HostNameEnvKey) ?? string.Empty,
            Environment.GetEnvironmentVariable(AppNameEnvKey) ?? string.Empty,
            Environment.GetEnvironmentVariable(DisplayNameEnvKey) ?? string.Empty,
            Environment.GetEnvironmentVariable(ServicesEnvKey) ?? string.Empty,

            ExpandEnvPath(Environment.GetEnvironmentVariable(SecretsFileEnvKey)) ?? string.Empty,
            Environment.GetEnvironmentVariable(SecretsPassphraseKey) ?? string.Empty,
            ExpandEnvPath(Environment.GetEnvironmentVariable(ConfigFileEnvKey)) ?? string.Empty,
            Environment.GetEnvironmentVariable(StorageStringEnvKey) ?? string.Empty,
            Environment.GetEnvironmentVariable(PrivacyPolicyEnvKey) ?? string.Empty,

            Environment.GetEnvironmentVariable(SeqUrlEnvKey) ?? string.Empty,
            Environment.GetEnvironmentVariable(SeqApiKeyEnvKey) ?? string.Empty,
            Environment.GetEnvironmentVariable(BetterStackSourceTokenEnvKey) ?? string.Empty,
            Environment.GetEnvironmentVariable(BetterStackEndpointEnvKey) ?? string.Empty
        );

        if (string.IsNullOrWhiteSpace(settings.Hostname))
            throw new InvalidDataException($"Missing the hostname, please set then environment variable {HostNameEnvKey}");
        if (string.IsNullOrWhiteSpace(settings.AppName))
            throw new InvalidDataException($"Missing the appname, please set then environment variable {AppNameEnvKey}");

        if (string.IsNullOrWhiteSpace(settings.DisplayName))
            settings = settings with { DisplayName = $"{settings.AppName} OAuth Handler" };

        return settings;
    }

    /// <summary>
    /// Expands environment variables and expands the path of the <paramref name="setting"/> value
    /// </summary>
    /// <param name="setting">The value to expand to a path</param>
    /// <returns>The expanded path</returns>
    private static string? ExpandEnvPath(string? setting)
        => string.IsNullOrEmpty(setting) || setting.StartsWith("base64:")
                ? setting
                : Path.GetFullPath(Environment.ExpandEnvironmentVariables(setting));

    // Internal record for reading the config file; all except id and serviceId are nullable properties
    private sealed record ServiceRecord(
        string Id,
        string ServiceId,
        string? Name,
        string? ClientId,
        string? ClientSecret,
        string? AuthUrl,
        string? LoginUrl,
        string? Scope,
        string? RedirectUri,
        string? ExtraUrl,
        string? ServiceLink,
        string? DeAuthLink,
        string? BrandImage,
        string? Notes,
        bool? Hidden,
        bool? NoStateForTokenRequest,
        bool? NoRedirectUriForRefreshRequest,
        bool? CliToken,
        bool? PreferV2,
        bool? AccessTokenOnly,
        bool? UseHostnameFromCallback,
        string? AdditionalElements,
        string? AllowedCallbackHostnames
    );

    /// <summary>
    /// Loads the services from the embedded configuration file
    /// </summary>
    /// <param name="domainname">The external domain name</param>
    /// <returns>The services in the system</returns>
    public static IEnumerable<ServiceConfiguration> LoadServices(ApplicationConfiguration configuration)
    {
        // The placeholders are replaced with values from the secrets file or the environment.
        // A placeholder with no value is left as-is, and disables the service below.
        var translationvalues = new Dictionary<string, string>();

        translationvalues[DefaultCallbackUri] = $"https://{configuration.Hostname}/logged-in";
        translationvalues[Hostname] = configuration.Hostname;

        if (!string.IsNullOrWhiteSpace(configuration.SecretsFilePath))
        {
            using Stream secretsData = new MemoryStream();
            string name;
            if (configuration.SecretsFilePath.StartsWith("base64:", StringComparison.OrdinalIgnoreCase))
            {
                name = "secrets env data";
                secretsData.Write(Convert.FromBase64String(configuration.SecretsFilePath.Substring("base64:".Length)));
            }
            else
            {
                if (!File.Exists(configuration.SecretsFilePath))
                    throw new InvalidDataException($"Secrets file specified, but not found: {Path.GetFullPath(configuration.SecretsFilePath)}");

                name = configuration.SecretsFilePath;
                using var fs = File.OpenRead(configuration.SecretsFilePath);
                fs.CopyTo(secretsData);
            }

            secretsData.Position = 0;

            var decryptedStream = secretsData;
            using var ms = new MemoryStream();
            if (!string.IsNullOrWhiteSpace(configuration.SecretsPassphrase))
            {
                SharpAESCrypt.SharpAESCrypt.Decrypt(configuration.SecretsPassphrase, secretsData, ms);
                ms.Position = 0;
                decryptedStream = ms;
            }

            var secrets = DeserializeStream<Dictionary<string, string>>(decryptedStream, name);
            foreach (var kp in secrets)
                translationvalues[$"%{kp.Key}%"] = kp.Value;
        }

        var serviceDefaults = DefaultConfigurations.AllServices;
        var serviceRecords = DeserializeResourceStream<IEnumerable<ServiceRecord>>(ConfigResourceFilename);
        if (!string.IsNullOrWhiteSpace(configuration.ConfigFilePath))
        {
            using Stream configData = new MemoryStream();
            string name;
            if (configuration.ConfigFilePath.StartsWith("base64:", StringComparison.OrdinalIgnoreCase))
            {
                name = "config env data";
                configData.Write(Convert.FromBase64String(configuration.ConfigFilePath.Substring("base64:".Length)));
            }
            else
            {
                if (!File.Exists(configuration.ConfigFilePath))
                    throw new InvalidDataException($"Config file specified, but not found: {Path.GetFullPath(configuration.ConfigFilePath)}");

                name = configuration.ConfigFilePath;
                using var fs = File.OpenRead(configuration.ConfigFilePath);
                fs.CopyTo(configData);
            }

            configData.Position = 0;
            serviceRecords = DeserializeStream<IEnumerable<ServiceRecord>>(configData, name)
                .Concat(serviceRecords)
                .DistinctBy(x => x.Id);
        }

        var enabledServiceIds = configuration.EnabledServiceIds
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        return serviceRecords
            .Where(config => enabledServiceIds.Count == 0 || enabledServiceIds.Contains(config.Id ?? string.Empty) || enabledServiceIds.Contains(config.ServiceId ?? string.Empty))
            .Select(config =>
            {
                var defaultValues = serviceDefaults.GetValueOrDefault(config.ServiceId);

                var constructor = typeof(ServiceConfiguration)
                    .GetConstructors()
                    .Where(x => x.GetParameters().Count() > 0)
                    .OrderByDescending(x => x.GetParameters().Count())
                    .FirstOrDefault()
                    ?? throw new Exception($"Missing constructor in type {nameof(ServiceConfiguration)}");

                var fieldnames = constructor.GetParameters().Select(x => x.Name ?? throw new Exception("Unnamed parameter in constructor"));
                var arguments = fieldnames.Select(x => Translate(x, config, defaultValues, translationvalues)).ToArray();
                var result = (ServiceConfiguration)constructor.Invoke(arguments);

                if (string.IsNullOrWhiteSpace(result.Id))
                    throw new Exception("Found entry with empty Id");

                return result;
            })
            // A service is only enabled if both credentials are set, and not left as a placeholder
            .Where(config => IsConfiguredCredential(config.ClientId) && IsConfiguredCredential(config.ClientSecret));
    }

    /// <summary>
    /// Compiles the embedded resource templates and sets up render functions
    /// </summary>
    /// <param name="configuration">The configuration</param>
    /// <returns>The renderers</returns>
    public static TemplateRenderers LoadRenderers(ApplicationConfiguration configuration)
    {
        var indexTemplate = Handlebars.Compile(GetResourceStreamAsString("index.html.handlebars"));
        var loggedInTemplate = Handlebars.Compile(GetResourceStreamAsString("logged-in.html.handlebars"));
        var cliFileTemplate = Handlebars.Compile(GetResourceStreamAsString("cli-token.html.handlebars"));
        var policyTemplate = Handlebars.Compile(GetResourceStreamAsString("privacy-policy.html.handlebars"));
        var revokeTemplate = Handlebars.Compile(GetResourceStreamAsString("revoke.html.handlebars"));
        var revokedTemplate = Handlebars.Compile(GetResourceStreamAsString("revoked.html.handlebars"));

        return new TemplateRenderers(
            data => indexTemplate(new
            {
                Providers = data.Providers,
                AppName = configuration.AppName,
                LongAppName = configuration.DisplayName,
                MoreThanOne = data.Providers.Count > 1 // Workaround for missing "x > 1" in handlebars
            }),

            data => loggedInTemplate(new
            {
                AppName = configuration.AppName,
                LongAppName = configuration.DisplayName,
                AuthId = data.AuthId,
                Service = data.Service,
                DeAuthLink = data.DeAuthLink ?? string.Empty,
                AdditionalData = data.AdditionalData ?? [],
                OpenerOrigin = data.OpenerOrigin ?? string.Empty
            }),

            data => cliFileTemplate(new
            {
                AppName = configuration.AppName,
                LongAppName = configuration.DisplayName,
                Id = data.Id,
                Service = data.Service,
                OpenerOrigin = data.OpenerOrigin ?? string.Empty
            }),

            policyTemplate(new
            {
                AppName = configuration.AppName,
                LongAppName = configuration.DisplayName
            }),

            revokeTemplate(new
            {
                AppName = configuration.AppName,
                LongAppName = configuration.DisplayName
            }),

            data => revokedTemplate(new
            {
                AppName = configuration.AppName,
                LongAppName = configuration.DisplayName,
                Result = data.Result
            })
        );
    }
}