using System.Text.Json;

namespace OAuthServer.Handler;

/// <summary>
/// Helper for interpreting token responses from the remote OAuth provider
/// </summary>
public static class ProviderResponse
{
    /// <summary>
    /// Checks the response from the provider's token endpoint.
    /// If the provider rejected the supplied code or token, this is reported as a client error.
    /// Any other failure is a problem between this server and the provider, such as a wrong client secret
    /// or the provider being unavailable, and is reported as a bad gateway.
    /// </summary>
    /// <param name="response">The response from the provider</param>
    /// <param name="body">The response body</param>
    /// <param name="rejectedMessage">The message to report if the provider rejected the grant</param>
    public static void EnsureAccepted(HttpResponseMessage response, string? body, string rejectedMessage)
    {
        if (response.IsSuccessStatusCode)
            return;

        // The provider response is not passed on, as it may contain details about the client registration
        var error = GetErrorCode(body);
        if ((int)response.StatusCode is 400 or 401 && string.Equals(error, "invalid_grant", StringComparison.OrdinalIgnoreCase))
            throw new UserReportedHttpException(rejectedMessage);

        // This is not caused by the request, so it is logged as an error for the operator,
        // while the caller only gets a generic message
        Serilog.Log.Error("The provider at {ProviderHost} responded with {ProviderStatusCode} and error code {ProviderError}",
            response.RequestMessage?.RequestUri?.Host, (int)response.StatusCode, error ?? "(none)");

        throw new UserReportedHttpException("The provider did not accept the request from this server", System.Net.HttpStatusCode.BadGateway);
    }

    /// <summary>
    /// Reads the error code from a standard OAuth error response, such as <c>invalid_grant</c>,
    /// which means that the code or token is invalid, expired or revoked
    /// </summary>
    /// <param name="body">The response body</param>
    /// <returns>The error code, or <c>null</c> if the body is not an OAuth error response</returns>
    private static string? GetErrorCode(string? body)
    {
        if (string.IsNullOrWhiteSpace(body))
            return null;

        try
        {
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.ValueKind == JsonValueKind.Object
                && doc.RootElement.TryGetProperty("error", out var error)
                && error.ValueKind == JsonValueKind.String)
            {
                // The value is from the provider, so it is kept short for the log
                var code = error.GetString();
                return code == null || code.Length <= 64 ? code : code.Substring(0, 64);
            }

            return null;
        }
        catch (JsonException)
        {
            return null;
        }
    }
}
