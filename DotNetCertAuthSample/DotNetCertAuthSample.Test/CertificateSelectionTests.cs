using System.Security.Cryptography.X509Certificates;
using DotNetCertAuthSample.Services;
using Xunit;

namespace DotNetCertAuthSample.Test;

/// <summary>
/// Which certificate `renew -s` picks when --Issuer or --Template narrow it down. A store usually
/// holds many certificates from one CA or template, so the filters may only ever choose between
/// certificates carrying the requested subject.
/// </summary>
public class CertificateSelectionTests
{
    private const string Issuer = "ZZ Selection Test CA";

    /// <summary>
    /// An in-memory store that matches subjects and issuers the way the real stores do, and
    /// templates by an explicit list since test certificates carry no template extension.
    /// </summary>
    private sealed class InMemoryStore(
        List<X509Certificate2> certificates,
        List<X509Certificate2>? templateMatches = null
    ) : IStoreService
    {
        public X509Certificate2Collection FindCertificatesBySubject(
            string subjectName,
            bool localStore,
            string? password = null
        ) =>
            [
                .. certificates.Where(cert =>
                    CertUtils.MatchesSubjectDistinguishedName(cert, subjectName)
                ),
            ];

        public X509Certificate2Collection GetAllCertificatesInStore(
            bool localStore,
            string? password = null
        ) => [.. certificates];

        public X509Certificate2Collection FindCertificatesByTemplate(
            string templateName,
            bool localStore,
            string? password = null
        ) => [.. templateMatches ?? []];

        public X509Certificate2Collection FindCertificatesByIssuer(
            string issuerName,
            bool localStore,
            string? password = null
        ) =>
            [
                .. certificates.Where(cert =>
                    CertUtils.MatchesIssuerDistinguishedName(cert, issuerName)
                ),
            ];

        public void RemoveCertificateFromStore(X509Certificate2 certificate, bool localStore) =>
            throw new NotSupportedException();

        public void WriteCertificateWithPrivateKeyToStore(
            X509Certificate2 certificate,
            bool localStore,
            string? password = null
        ) => throw new NotSupportedException();
    }

    private static X509Certificate2 Leaf(X509Certificate2 ca, string name, int daysLeft) =>
        TestCertificates.IssueLeaf(
            ca,
            name,
            DateTimeOffset.UtcNow.AddDays(-30),
            DateTimeOffset.UtcNow.AddDays(daysLeft)
        );

    [Theory]
    [InlineData(Issuer)]
    [InlineData("CN=" + Issuer)]
    public void The_Issuer_Only_Chooses_Among_Certificates_For_The_Subject(string issuer)
    {
        using X509Certificate2 ca = TestCertificates.CreateCa(Issuer);
        // The other subject's certificate comes first and lasts longest, so any lookup that
        // ignores the subject picks it.
        using X509Certificate2 other = Leaf(ca, "other.selection.test", 300);
        using X509Certificate2 target = Leaf(ca, "target.selection.test", 60);
        InMemoryStore store = new([other, target]);

        X509Certificate2 selected = CertUtils.GetCertFromStore(
            store,
            "target.selection.test",
            false,
            issuer
        );

        Assert.Equal(target.Thumbprint, selected.Thumbprint);
    }

    [Fact]
    public void The_Template_Only_Chooses_Among_Certificates_For_The_Subject()
    {
        using X509Certificate2 ca = TestCertificates.CreateCa(Issuer);
        using X509Certificate2 other = Leaf(ca, "other.selection.test", 300);
        using X509Certificate2 target = Leaf(ca, "target.selection.test", 60);
        InMemoryStore store = new([other, target], templateMatches: [other, target]);

        X509Certificate2 selected = CertUtils.GetCertFromStore(
            store,
            "target.selection.test",
            false,
            templateName: "WebServer"
        );

        Assert.Equal(target.Thumbprint, selected.Thumbprint);
    }

    [Fact]
    public void The_Newest_Certificate_For_The_Subject_From_The_Issuer_Wins()
    {
        using X509Certificate2 ca = TestCertificates.CreateCa(Issuer);
        using X509Certificate2 otherCa = TestCertificates.CreateCa("ZZ Some Other CA");
        using X509Certificate2 older = Leaf(ca, "target.selection.test", 30);
        using X509Certificate2 newer = Leaf(ca, "target.selection.test", 90);
        // Newest of all, but from another CA, so the issuer rules it out.
        using X509Certificate2 fromOtherCa = Leaf(otherCa, "target.selection.test", 300);
        InMemoryStore store = new([older, fromOtherCa, newer]);

        X509Certificate2 selected = CertUtils.GetCertFromStore(
            store,
            "target.selection.test",
            false,
            Issuer
        );

        Assert.Equal(newer.Thumbprint, selected.Thumbprint);
    }

    [Fact]
    public void Issuer_And_Template_Both_Have_To_Match()
    {
        using X509Certificate2 ca = TestCertificates.CreateCa(Issuer);
        using X509Certificate2 otherCa = TestCertificates.CreateCa("ZZ Some Other CA");
        using X509Certificate2 rightIssuer = Leaf(ca, "target.selection.test", 30);
        using X509Certificate2 rightTemplateOnly = Leaf(otherCa, "target.selection.test", 300);
        using X509Certificate2 both = Leaf(ca, "target.selection.test", 60);
        InMemoryStore store = new(
            [rightIssuer, rightTemplateOnly, both],
            templateMatches: [rightTemplateOnly, both]
        );

        X509Certificate2 selected = CertUtils.GetCertFromStore(
            store,
            "target.selection.test",
            false,
            Issuer,
            "WebServer"
        );

        Assert.Equal(both.Thumbprint, selected.Thumbprint);
    }

    /// <summary>
    /// A filter that matches none of the subject's certificates used to leave the choice to the
    /// subject. That stays, but a certificate for another subject is never the answer.
    /// </summary>
    [Fact]
    public void A_Filter_Matching_Only_Other_Subjects_Falls_Back_To_The_Subject()
    {
        using X509Certificate2 ca = TestCertificates.CreateCa(Issuer);
        using X509Certificate2 otherCa = TestCertificates.CreateCa("ZZ Some Other CA");
        using X509Certificate2 other = Leaf(ca, "other.selection.test", 300);
        using X509Certificate2 target = Leaf(otherCa, "target.selection.test", 60);
        InMemoryStore store = new([other, target]);

        X509Certificate2 selected = CertUtils.GetCertFromStore(
            store,
            "target.selection.test",
            false,
            Issuer
        );

        Assert.Equal(target.Thumbprint, selected.Thumbprint);
    }
}
