using NfsSharp.Protocol;

namespace NfsSharp.Tests;

public sealed class NfsV42LinkTests
{
    [Fact]
    public void LinkSuccessCapturesOnlyDestinationChangeInfo()
    {
        var writer = new XdrWriter();
        writer.UInt(0); writer.Str("link"); writer.UInt(2);
        writer.UInt(11); writer.UInt(0);
        writer.Bool(true); writer.ULong(123); writer.ULong(124);
        writer.UInt(10); writer.UInt(0); writer.Opaque([1, 2, 3, 4]);

        var reply = NfsV4CompoundResponse.Decode(new XdrReader(writer.ToArray()), "link", [NfsV4Op.Link, NfsV4Op.GetFh]);
        var change = reply.Results[0].Data!;
        Assert.True(change.Bool());
        Assert.Equal(123ul, change.ULong());
        Assert.Equal(124ul, change.ULong());
        Assert.Equal(0, change.Remaining);
        Assert.Equal(new byte[] { 1, 2, 3, 4 }, reply.Results[1].Data!.Opaque());
        Assert.False(NfsV4CompoundResponse.CanDecodeV40Result(NfsV4Op.Link));
    }

    [Fact]
    public void ExistingNameHasNoChangeInfo()
    {
        var writer = new XdrWriter();
        writer.UInt(17); writer.Str("link"); writer.UInt(1);
        writer.UInt(11); writer.UInt(17);
        var reply = NfsV4CompoundResponse.Decode(new XdrReader(writer.ToArray()), "link", [NfsV4Op.Link]);
        Assert.Equal(17u, reply.Status);
        Assert.Null(Assert.Single(reply.Results).Data);
    }
}
