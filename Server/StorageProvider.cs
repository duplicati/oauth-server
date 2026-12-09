using System.Text;
using System.Text.Json;
using KVPSButter;

namespace OAuthServer;

/// <summary>
/// Wrapper class that provides encrypted key storage
/// </summary>
public class StorageProvider
{
    [Serializable]
    public class DecryptingFailedException : Exception
    {
        public DecryptingFailedException() { }
        public DecryptingFailedException(string message) : base(message) { }
        public DecryptingFailedException(string message, Exception inner) : base(message, inner) { }
    }

    /// <summary>
    /// Reduce on-disk storage for encrypted entities
    /// </summary>
    static StorageProvider()
    {
        SharpAESCrypt.SharpAESCrypt.Extension_InsertPlaceholder = false;
    }

    /// <summary>
    /// The storage interface to use
    /// </summary>
    private readonly IKVPS m_storage;
    
    /// <summary>
    /// The minimum expiration for an access token (when nothing is reported from service)
    /// </summary>
    public static long MinimumExpirationLength = 1000;

    /// <summary>
    /// Returns the best-guess expiration time in seconds
    /// </summary>
    /// <param name="a">One expiration time</param>
    /// <param name="b">Another expiration time</param>
    /// <returns>The best-guess expiration time</returns>
    public static long ExpirationSeconds(long a, long b)
        => Math.Max(Math.Max(a, b), MinimumExpirationLength);

    /// <summary>
    /// Creates a new storage provider
    /// </summary>
    /// <param name="storageString">The storage destination</param>
    public StorageProvider(string storageString)
    {
        // If we just get a plain path, map it to the file provider.
        // Since the filenames are guaranteed to be alphanumeric we can store them without encoding
        if (storageString.IndexOf("://") < 0)
            storageString = $"file://{storageString}?pathmapped=true";

        m_storage = KVPSLoader.Default.Create(storageString);
    }

    /// <summary>
    /// A parsed remote storage token
    /// </summary>
    /// <param name="ServiceId">The service the token was created for</param>
    /// <param name="Expires">The time when the access token expires</param>
    /// <param name="AccessToken">The access token</param>
    /// <param name="RefreshToken">The refresh token</param>
    /// <param name="Json">The complete original JSON response</param>
    public record StoredEntry(string ServiceId, DateTime Expires, string AccessToken, string RefreshToken, string Json);

    /// <summary>
    /// Internal record for de-serializing the OAuth JSON response
    /// </summary>
    /// <param name="access_token">The current access token</param>
    /// <param name="refresh_token">The refresh token</param>
    /// <param name="expires">The number of seconds before the access token expires</param>
    private record OAuthEntry(string access_token, string refresh_token, long expires, long expires_in);

    /// <summary>
    /// The length of a key id, which is a guid without separators
    /// </summary>
    private const int KeyIdLength = 32;

    /// <summary>
    /// Checks if the key id has the format of the ids created by <see cref="CreateAuthTokenAsync"/>.
    /// The key id is used as the name of the stored entry, so nothing else is passed on to the storage.
    /// </summary>
    /// <param name="keyId">The key id to check</param>
    /// <returns><c>true</c> if the key id is 32 hex characters; <c>false</c> otherwise</returns>
    public static bool IsValidKeyId(string? keyId)
        => keyId != null && keyId.Length == KeyIdLength && keyId.All(char.IsAsciiHexDigit);

    /// <summary>
    /// Throws if the key id is not valid
    /// </summary>
    /// <param name="keyId">The key id to check</param>
    private static void EnsureValidKeyId(string keyId)
    {
        if (!IsValidKeyId(keyId))
            throw new ArgumentException("Invalid key id", nameof(keyId));
    }

    /// <summary>
    /// Creates a new auth-token
    /// </summary>
    /// <param name="serviceId">The service to create it for</param>
    /// <param name="json">The JSON to store</param>
    /// <param name="cancellationToken">The cancellation token to use</param>
    /// <returns>The auth-token</returns>
    public async Task<string> CreateAuthTokenAsync(string serviceId, string json, CancellationToken cancellationToken)
    {
        // Generate key and password
        string keyId = Guid.NewGuid().ToString("N");
        string password = PasswordGenerator.Generate();

        var resp = JsonSerializer.Deserialize<OAuthEntry>(json)
            ?? throw new InvalidDataException("Response JSON could not be deserialized");
        var expires = DateTime.UtcNow.AddSeconds(ExpirationSeconds(resp.expires, resp.expires_in));

        var entry = new StoredEntry(serviceId, expires, resp.access_token, resp.refresh_token, json);
        await EncryptAndWriteEntryAsync(keyId, password, entry, cancellationToken);
        return $"{keyId}:{password}";
    }

    /// <summary>
    /// Updates a stored entry
    /// </summary>
    /// <param name="keyId">The key to update</param>
    /// <param name="password">The password to use</param>
    /// <param name="json">The json response</param>
    /// <param name="cancellationToken">The cancellation token</param>
    /// <returns>An awaitable task</returns>
    public async Task UpdateEntryAsync(string keyId, string password, string json, CancellationToken cancellationToken)
    {
        var resp = JsonSerializer.Deserialize<OAuthEntry>(json)
            ?? throw new InvalidDataException("Response JSON could not be deserialized");

        var existing = await GetFromKeyIdAsync(keyId, password, cancellationToken);
        var expires = DateTime.UtcNow.AddSeconds(ExpirationSeconds(resp.expires, resp.expires_in));

        var updated = existing with
        {
            Json = json,
            Expires = expires,

            AccessToken = string.IsNullOrWhiteSpace(resp.access_token)
                ? existing.AccessToken
                : resp.access_token,

            RefreshToken = string.IsNullOrWhiteSpace(resp.refresh_token)
                ? existing.RefreshToken
                : resp.refresh_token
        };

        await EncryptAndWriteEntryAsync(keyId, password, updated, cancellationToken);
    }

    /// <summary>
    /// Retrieves a previously stored token
    /// </summary>
    /// <param name="keyId">The key ID</param>
    /// <param name="password">The password used to decrypt it</param>
    /// <param name="cancellationToken">The cancellation token to use</param>
    /// <returns>The decrypted instance</returns>
    public async Task<StoredEntry> GetFromKeyIdAsync(string keyId, string password, CancellationToken cancellationToken)
    {
        try
        {
            using var decrypted = new MemoryStream();

            using (var encrypted = await ReadEntryAsync(keyId, cancellationToken))
                SharpAESCrypt.SharpAESCrypt.Decrypt(password, encrypted, decrypted);

            decrypted.Position = 0;
            return JsonSerializer.Deserialize<StoredEntry>(decrypted)
                ?? throw new InvalidDataException("Failed to parse contents of decrypted file");
        }
        catch (Exception ex)
        {
            throw new DecryptingFailedException("Decryption failed, invalid key?", ex);
        }
    }

    /// <summary>
    /// Delete a previously stored token
    /// </summary>
    /// <param name="keyId">The key ID</param>
    /// <param name="cancellationToken">The cancellation token to use</param>
    /// <returns>An awaitable task</returns>
    public Task DeleteByKeyIdAsync(string keyId, CancellationToken cancellationToken)
        => DeleteEntryAsync(keyId, cancellationToken);

    /// <summary>
    /// Serializes the entry, encrypts it, and writes it to storage
    /// </summary>
    /// <param name="keyId">The key ID</param>
    /// <param name="password">The password to encrypt with</param>
    /// <param name="entry">The entry to encrypt</param>
    /// <param name="cancellationToken">The cancellation token to use</param>
    /// <returns>An awaitable task</returns>
    private async Task EncryptAndWriteEntryAsync(string keyId, string password, StoredEntry entry, CancellationToken cancellationToken)
    {
        var plaintext = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(entry));
        using (var enc = new MemoryStream())
        {
            using (var ms = new MemoryStream(plaintext))
                SharpAESCrypt.SharpAESCrypt.Encrypt(password, ms, enc);

            enc.Position = 0;
            await WriteEntryAsync(keyId, enc, cancellationToken);
        }
    }

    /// <summary>
    /// Writes an encrypted entry to persistent storage
    /// </summary>
    /// <param name="key">The key to use</param>
    /// <param name="data">The data to write</param>
    /// <param name="cancellationToken">The cancellation token</param>
    /// <returns>An awaitable task</returns>
    private Task WriteEntryAsync(string key, Stream data, CancellationToken cancellationToken)
    {
        EnsureValidKeyId(key);
        return m_storage.WriteAsync(key, data, cancellationToken);
    }

    /// <summary>
    /// Reads an encrypted entry from persistent storage
    /// </summary>
    /// <param name="key">The key to read</param>
    /// <param name="cancellationToken">The cancellation token</param>
    /// <returns>An awaitable task</returns>
    private async Task<Stream> ReadEntryAsync(string key, CancellationToken cancellationToken)
    {
        EnsureValidKeyId(key);
        return await m_storage.ReadAsync(key, cancellationToken) ?? throw new KeyNotFoundException();
    }

    /// <summary>
    /// Deletes an entry from persistent storage
    /// </summary>
    /// <param name="key">The key to delete</param>
    /// <param name="cancellationToken">The cancellation token</param>
    /// <returns>An awaitable task</returns>
    private Task DeleteEntryAsync(string key, CancellationToken cancellationToken)
    {
        EnsureValidKeyId(key);
        return m_storage.DeleteAsync(key, cancellationToken);
    }
}
