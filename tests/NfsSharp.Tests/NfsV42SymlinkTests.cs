using NfsSharp.Client;
using NfsSharp.Protocol;

namespace NfsSharp.Tests;

public sealed class NfsV42SymlinkTests
{
    [Fact]
    public void CreateSymlinkUsesLiteralArmBeforeNameAndEmptyAttributes()
    {
        var operation = NfsV4Client.MakeV42SymbolicLinkCreateOp("alias", "absent.literal"u8);
        Assert.Equal(NfsV4Op.Create, operation.Op);
        var reader = new XdrReader(operation.Args!);
        Assert.Equal(5u, reader.UInt());
        Assert.Equal("absent.literal"u8.ToArray(), reader.Opaque());
        Assert.Equal("alias", reader.Str());
        Assert.Empty(NfsV4Bitmap.Decode(reader).Masks);
        Assert.Empty(reader.Opaque());
        Assert.Equal(0, reader.Remaining);
    }
}
