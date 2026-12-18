#if WINDOWS
using System.Net;
using DotNetCertAuthSample.Services;
using Xunit;
using Endpoint = DotNetCertAuthSample.Services.WindowsSystemInfoService.HttpsBindingInfo;

namespace DotNetCertAuthSample.Test;

/// <summary>
/// HTTP.sys keeps one certificate per IP address and port for https bindings without SNI, so
/// setting it for one such binding sets it for every other binding on that endpoint. --IISSite
/// must leave such a binding alone rather than change what other bindings serve. These cover the
/// rule that decides it; nothing here talks to a real IIS.
/// </summary>
public class IISSharedEndpointTests
{
    private static readonly IPEndPoint AnyAddress443 = new(IPAddress.Any, 443);
    private static readonly IPEndPoint SpecificAddress443 = new(IPAddress.Parse("10.0.0.5"), 443);

    private static Endpoint NoSni(IPEndPoint endPoint) => new(endPoint, false, false);

    private static Endpoint Sni(IPEndPoint endPoint) => new(endPoint, true, false);

    [Fact]
    public void Another_Binding_Without_Sni_On_The_Same_Endpoint_Shares_It()
    {
        List<int> sharing = WindowsSystemInfoService.FindBindingsSharingEndpoint(
            NoSni(AnyAddress443),
            [Sni(AnyAddress443), NoSni(new IPEndPoint(IPAddress.Any, 8443)), NoSni(AnyAddress443)]
        );

        Assert.Equal([2], sharing);
    }

    [Fact]
    public void A_Binding_With_Sni_Has_Its_Own_Certificate()
    {
        Assert.Empty(
            WindowsSystemInfoService.FindBindingsSharingEndpoint(
                Sni(AnyAddress443),
                [NoSni(AnyAddress443), Sni(AnyAddress443)]
            )
        );
    }

    [Fact]
    public void Bindings_With_Sni_Do_Not_Share_The_Endpoint()
    {
        Assert.Empty(
            WindowsSystemInfoService.FindBindingsSharingEndpoint(
                NoSni(AnyAddress443),
                [Sni(AnyAddress443)]
            )
        );
    }

    /// <summary>
    /// "*" and an explicit address are separate HTTP.sys entries, so they do not share.
    /// </summary>
    [Fact]
    public void An_Explicit_Address_Is_A_Different_Endpoint_From_Any_Address()
    {
        Assert.Empty(
            WindowsSystemInfoService.FindBindingsSharingEndpoint(
                NoSni(AnyAddress443),
                [NoSni(SpecificAddress443)]
            )
        );
        Assert.Equal(
            [0],
            WindowsSystemInfoService.FindBindingsSharingEndpoint(
                NoSni(SpecificAddress443),
                [NoSni(new IPEndPoint(IPAddress.Parse("10.0.0.5"), 443))]
            )
        );
    }

    [Fact]
    public void Central_Certificate_Store_Bindings_Do_Not_Share_The_Endpoint()
    {
        Assert.Empty(
            WindowsSystemInfoService.FindBindingsSharingEndpoint(
                NoSni(AnyAddress443),
                [new Endpoint(AnyAddress443, false, true)]
            )
        );
    }

    private const string OldCert = "AA11";
    private const string OtherCert = "BB22";
    private static readonly List<string> WildcardNames = ["*.contoso.com"];

    private static Endpoint Bound(string host, string thumbprint, bool sni = false) =>
        new(AnyAddress443, sni, false, host, thumbprint);

    /// <summary>
    /// Several sites behind one wildcard certificate on *:443 without SNI: renewing it for one
    /// site moves them all, as renewAll would, instead of refusing every run.
    /// </summary>
    [Fact]
    public void Bindings_That_Already_Share_The_Certificate_Move_Together()
    {
        WindowsSystemInfoService.SharedEndpointPlan plan =
            WindowsSystemInfoService.PlanSharedEndpoints(
                [Bound("a.contoso.com", OldCert)],
                [Bound("b.contoso.com", OldCert), Bound("c.contoso.com", OldCert, sni: true)],
                WildcardNames
            );

        Assert.Empty(plan.LeftOutTargets);
        Assert.Equal([0], plan.MovedOthers);
    }

    [Fact]
    public void A_Binding_On_Another_Certificate_Keeps_The_Target_Out()
    {
        WindowsSystemInfoService.SharedEndpointPlan plan =
            WindowsSystemInfoService.PlanSharedEndpoints(
                [Bound("a.contoso.com", OldCert)],
                [Bound("b.contoso.com", OtherCert)],
                WildcardNames
            );

        Assert.Equal([0], plan.LeftOutTargets);
        Assert.Empty(plan.MovedOthers);
        Assert.Equal([0], plan.SharingByTarget[0]);
    }

    [Fact]
    public void A_Host_The_New_Certificate_Does_Not_Cover_Keeps_The_Target_Out()
    {
        WindowsSystemInfoService.SharedEndpointPlan plan =
            WindowsSystemInfoService.PlanSharedEndpoints(
                [Bound("a.contoso.com", OldCert)],
                [Bound("shop.fabrikam.com", OldCert)],
                WildcardNames
            );

        Assert.Equal([0], plan.LeftOutTargets);
        Assert.Empty(plan.MovedOthers);
    }

    /// <summary>A binding with no host name could be serving anything, so it never moves along.</summary>
    [Fact]
    public void A_Hostless_Binding_Elsewhere_Keeps_The_Target_Out()
    {
        WindowsSystemInfoService.SharedEndpointPlan plan =
            WindowsSystemInfoService.PlanSharedEndpoints(
                [Bound("a.contoso.com", OldCert)],
                [Bound("", OldCert)],
                WildcardNames
            );

        Assert.Equal([0], plan.LeftOutTargets);
    }

    [Fact]
    public void A_Target_With_No_Certificate_Yet_Does_Not_Pull_Others_Along()
    {
        WindowsSystemInfoService.SharedEndpointPlan plan =
            WindowsSystemInfoService.PlanSharedEndpoints(
                [Bound("a.contoso.com", "")],
                [Bound("b.contoso.com", "")],
                WildcardNames
            );

        Assert.Equal([0], plan.LeftOutTargets);
        Assert.Empty(plan.MovedOthers);
    }

    /// <summary>
    /// Two targets on one endpoint get one decision: moving the endpoint for one of them changes
    /// what the other serves too.
    /// </summary>
    [Fact]
    public void Targets_On_One_Endpoint_Are_Decided_Together()
    {
        WindowsSystemInfoService.SharedEndpointPlan plan =
            WindowsSystemInfoService.PlanSharedEndpoints(
                [Bound("a.contoso.com", OldCert), Bound("", OtherCert)],
                [Bound("b.contoso.com", OldCert)],
                WildcardNames
            );

        Assert.Equal([0, 1], plan.LeftOutTargets.Order());
        Assert.Empty(plan.MovedOthers);
    }

    [Fact]
    public void Targets_With_Sni_Or_Alone_On_Their_Endpoint_Are_Untouched()
    {
        WindowsSystemInfoService.SharedEndpointPlan plan =
            WindowsSystemInfoService.PlanSharedEndpoints(
                [
                    Bound("a.contoso.com", OldCert, sni: true),
                    new(SpecificAddress443, false, false, "a.contoso.com", OldCert),
                ],
                [Bound("b.contoso.com", OtherCert)],
                WildcardNames
            );

        Assert.Empty(plan.LeftOutTargets);
        Assert.Empty(plan.MovedOthers);
        Assert.Empty(plan.SharingByTarget);
    }

    [Fact]
    public void A_Binding_Without_An_Endpoint_Shares_Nothing()
    {
        Assert.Empty(
            WindowsSystemInfoService.FindBindingsSharingEndpoint(
                new Endpoint(null, false, false),
                [new Endpoint(null, false, false), NoSni(AnyAddress443)]
            )
        );
    }
}
#endif
