using System.Net;
using System.Text;

namespace OAuthServer.Tests;

/// <summary>
/// Stands in for the token endpoints of the OAuth providers.
/// It records the requests the server sends, and answers them with a configurable response.
/// </summary>
public sealed class StubProvider : HttpMessageHandler
{
    /// <summary>
    /// A request the server sent to a provider
    /// </summary>
    /// <param name="Uri">The url the request was sent to</param>
    /// <param name="Form">The form values in the request</param>
    public sealed record ProviderRequest(Uri Uri, Dictionary<string, string> Form);

    /// <summary>
    /// The requests received, in order
    /// </summary>
    public List<ProviderRequest> Requests { get; } = new();

    /// <summary>
    /// The status code to respond with
    /// </summary>
    public HttpStatusCode StatusCode { get; set; } = HttpStatusCode.OK;

    /// <summary>
    /// The body to respond with
    /// </summary>
    public string Body { get; set; } = """{"access_token":"test-access-token","refresh_token":"test-refresh-token","expires_in":3600}""";

    /// <summary>
    /// Makes the provider respond with a standard OAuth error
    /// </summary>
    /// <param name="statusCode">The status code</param>
    /// <param name="error">The OAuth error code</param>
    public void RespondWithError(HttpStatusCode statusCode, string error)
    {
        StatusCode = statusCode;
        Body = $$"""{"error":"{{error}}","error_description":"details that must not reach the caller"}""";
    }

    /// <inheritdoc/>
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var body = request.Content == null ? "" : await request.Content.ReadAsStringAsync(cancellationToken);
        var form = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(body)
            .ToDictionary(x => x.Key, x => x.Value.ToString());

        Requests.Add(new ProviderRequest(request.RequestUri!, form));

        return new HttpResponseMessage(StatusCode)
        {
            RequestMessage = request,
            Content = new StringContent(Body, Encoding.UTF8, "application/json")
        };
    }
}
