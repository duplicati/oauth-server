namespace OAuthServer.Tests;

/// <summary>
/// Tests the validation of the key ids that name the stored tokens
/// </summary>
public class StorageProviderTests
{
    [TestCase("0123456789abcdef0123456789abcdef", true)]
    [TestCase("0123456789ABCDEF0123456789ABCDEF", true)]
    [TestCase("", false)]
    [TestCase(null, false)]
    [TestCase("0123456789abcdef0123456789abcde", false)]
    [TestCase("0123456789abcdef0123456789abcdef0", false)]
    [TestCase("0123456789abcdef0123456789abcdeg", false)]
    [TestCase("../../../../../../../etc/passwd/", false)]
    [TestCase("0123456789abcdef0123456789abcde\n", false)]
    [TestCase(" 123456789abcdef0123456789abcdef", false)]
    public void IsValidKeyId_AcceptsOnly32HexCharacters(string? keyId, bool expected)
    {
        Assert.That(StorageProvider.IsValidKeyId(keyId), Is.EqualTo(expected));
    }

    [Test]
    public async Task StoredEntries_CanOnlyBeReadWithThePassword()
    {
        var folder = Directory.CreateTempSubdirectory("oauthserver-tests-").FullName;
        try
        {
            var storage = new StorageProvider(folder);
            var authId = await storage.CreateAuthTokenAsync("test", """{"access_token":"a-token","refresh_token":"r-token","expires_in":3600}""", CancellationToken.None);
            var parts = authId.Split(':', 2);

            var entry = await storage.GetFromKeyIdAsync(parts[0], parts[1], CancellationToken.None);

            Assert.Multiple(() =>
            {
                Assert.That(StorageProvider.IsValidKeyId(parts[0]), Is.True);
                Assert.That(entry.ServiceId, Is.EqualTo("test"));
                Assert.That(entry.RefreshToken, Is.EqualTo("r-token"));
                Assert.ThrowsAsync<StorageProvider.DecryptingFailedException>(
                    () => storage.GetFromKeyIdAsync(parts[0], "wrong-password", CancellationToken.None));
                Assert.That(async () => await storage.GetFromKeyIdAsync("../" + parts[0], parts[1], CancellationToken.None), Throws.Exception);
            });
        }
        finally
        {
            Directory.Delete(folder, true);
        }
    }
}
