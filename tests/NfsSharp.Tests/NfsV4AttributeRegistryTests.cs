using NfsSharp.Protocol;

namespace NfsSharp.Tests;

public class NfsV4AttributeRegistryTests
{
    [Fact]
    public void NfsV4SystemAttribute_UsesTheStandardBitmapBit()
    {
        Assert.Equal(46u, NfsV4Attr.System);

        // bitmap4: two words, the first empty, the second with only bit 14 set.
        var expected = Convert.FromHexString("000000020000000000004000");
        var writer = new XdrWriter();
        NfsV4Bitmap.Of(NfsV4Attr.System).Encode(writer);
        Assert.Equal(expected, writer.ToArray());

        var reader = new XdrReader(expected);
        var bitmap = NfsV4Bitmap.Decode(reader);
        Assert.True(bitmap.HasAttr(NfsV4Attr.System));
        Assert.False(bitmap.HasAttr(NfsV4Attr.SpaceUsed));
        Assert.False(bitmap.HasAttr(NfsV4Attr.TimeAccess));
        Assert.Equal(0, reader.Remaining);
    }
}
