using NfsSharp.Protocol;

namespace NfsSharp.Tests;

public sealed class NfsV4ReadLinkStatusTests
{
    [Fact]
    public void WrongTypeUsesTheRegisteredStatusAndDescription()
    {
        // RFC 8881 §15.1.2.9 specifies the literal NFS4ERR_WRONG_TYPE value.
        Assert.Equal(10083u, NfsV4Status.WrongType);
        Assert.Equal("WRONG_TYPE", NfsV4Status.Describe(10083u));
    }
}
