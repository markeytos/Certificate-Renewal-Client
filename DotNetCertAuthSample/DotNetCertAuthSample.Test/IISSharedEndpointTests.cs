#if WINDOWS
using System.Net;
using DotNetCertAuthSample.Services;
using Xunit;
using Endpoint = DotNetCertAuthSample.Services.WindowsSystemInfoService.HttpsBindingEndpoint;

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
