using DotNetCertAuthSample.Models;
using DotNetCertAuthSample.Services;
using Xunit;

namespace DotNetCertAuthSample.Test;

/// <summary>
/// Offline unit tests for how long renewAll remembers a certificate it already renewed.
/// </summary>
public class RotationRecordRetentionTests : IDisposable
{
    private static readonly DateTime UtcNow = new(2026, 11, 1, 12, 0, 0, DateTimeKind.Utc);

    private readonly string _settingsFilePath = Path.Combine(
        Path.GetTempPath(),
        $"certClientSettings-{Guid.NewGuid():N}.json"
    );

    public void Dispose()
    {
        File.Delete(_settingsFilePath);
    }

    [Theory]
    [InlineData(10, true)]
    [InlineData(3, true)]
    [InlineData(0, true)]
    [InlineData(-8, true)]
    [InlineData(-30, true)]
    [InlineData(-37, true)]
    [InlineData(-38, false)]
    [InlineData(-60, false)]
    public void ShouldKeepRotationRecord_Keeps_Record_Until_A_Week_After_The_Store_Drops_The_Certificate(
        int daysUntilExpiry,
        bool keep
    )
    {
        DateTime expiry = UtcNow.AddDays(daysUntilExpiry);
        Assert.Equal(keep, SettingsService.ShouldKeepRotationRecord(expiry, UtcNow));
    }

    [Fact]
    public void ShouldKeepRotationRecord_Keeps_Record_While_The_Store_Still_Has_The_Certificate()
    {
        DateTime firstSaveTime = new(2027, 1, 1, 12, 0, 0, DateTimeKind.Utc);
        for (int saveDay = 0; saveDay < 366; saveDay++)
        {
            DateTime saveTime = firstSaveTime.AddDays(saveDay);
            for (int daysSinceExpiry = 0; daysSinceExpiry <= 45; daysSinceExpiry++)
            {
                DateTime expiry = saveTime.AddDays(-daysSinceExpiry);
                bool isRecordKept = SettingsService.ShouldKeepRotationRecord(expiry, saveTime);
                bool isCertificateStillListed = !CertUtils.IsExpiredLongEnoughToRemove(
                    expiry,
                    saveTime
                );
                Assert.False(
                    isCertificateStillListed && !isRecordKept,
                    $"A save on {saveTime:d} dropped the record for a certificate expiring on {expiry:d} that the store still lists."
                );
            }
        }
    }

    [Fact]
    public void SaveSettings_Keeps_A_Record_Added_For_A_Certificate_Expiring_Within_A_Week()
    {
        SettingsService settingsService = new(_settingsFilePath);
        SettingsModel settings = settingsService.GetSettings(null);
        string renewedThumbprint = "AB12CD34";
        settings.RotatedCertificates.Add(new(renewedThumbprint, DateTime.Now.AddDays(3)));

        settingsService.SaveSettings(settings, null);

        SettingsModel savedSettings = new SettingsService(_settingsFilePath).GetSettings(null);
        Assert.Contains(
            savedSettings.RotatedCertificates,
            rotatedCertificate => rotatedCertificate.Thumbprint == renewedThumbprint
        );
    }

    [Fact]
    public void SaveSettings_Drops_Only_Records_The_Store_No_Longer_Needs()
    {
        SettingsService settingsService = new(_settingsFilePath);
        SettingsModel settings = settingsService.GetSettings(null);
        string recentlyExpiredThumbprint = "RECENT01";
        string longExpiredThumbprint = "OLD00001";
        settings.RotatedCertificates.Add(new(recentlyExpiredThumbprint, DateTime.Now.AddDays(-20)));
        settings.RotatedCertificates.Add(new(longExpiredThumbprint, DateTime.Now.AddDays(-60)));

        settingsService.SaveSettings(settings, null);

        List<string> savedThumbprints = new SettingsService(_settingsFilePath)
            .GetSettings(null)
            .RotatedCertificates.Select(rotatedCertificate => rotatedCertificate.Thumbprint)
            .ToList();
        Assert.Contains(recentlyExpiredThumbprint, savedThumbprints);
        Assert.DoesNotContain(longExpiredThumbprint, savedThumbprints);
    }

    [Fact]
    public void SettingsService_Refuses_A_Relative_Settings_File_Path()
    {
        Assert.Throws<ArgumentException>(() => new SettingsService("certClientSettings.json"));
    }
}
