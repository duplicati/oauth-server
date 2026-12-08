using System.Text.Json;

namespace OAuthServer.Handler;

/// <summary>
/// Helper for interpreting token responses from the remote OAuth provider
/// </summary>
public static class ProviderResponse
{
    /// <summary>
    /// Checks the response from the provider's token endpoint.
    /// If the provider rejected the supplied code or token, this is reported as a client error;
    /// any other failure is treated as a server error.
    /// </summary>
    /// <param name="response">The response from the provider</param>
    /// <param name="body">The response body</param>
    /// <param name="rejectedMessage">The message to report if the provider rejected the grant</param>
    public static void EnsureAccepted(HttpResponseMessage response, string? body, string rejectedMessage)
    {
        if (response.IsSuccessStatusCode)
            return;

        // The provider response is not passed on, as it may contain details about the client registration
        if ((int)response.StatusCode is 400 or 401 && IsInvalidGrant(body))
            throw new UserReportedHttpException(rejectedMessage);

        response.EnsureSuccessStatusCode();
    }

    /// <summary>
    /// Checks if the body is a standard OAuth error response reporting <c>invalid_grant</c>,
    /// meaning that the code or token is invalid, expired or revoked
    /// </summary>
    /// <param name="body">The response body</param>
    /// <returns><c>true</c> if the error is <c>invalid_grant</c>; <c>false</c> otherwise</returns>
    private static bool IsInvalidGrant(string? body)
    {
        if (string.IsNullOrWhiteSpace(body))
            return false;

        try
        {
            using var doc = JsonDocument.Parse(body);
            return doc.RootElement.ValueKind == JsonValueKind.Object
                && doc.RootElement.TryGetProperty("error", out var error)
                && error.ValueKind == JsonValueKind.String
                && string.Equals(error.GetString(), "invalid_grant", StringComparison.OrdinalIgnoreCase);
        }
        catch (JsonException)
        {
            return false;
        }
    }
}
