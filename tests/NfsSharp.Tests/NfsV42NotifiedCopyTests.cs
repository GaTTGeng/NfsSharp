using NfsSharp.Protocol;

namespace NfsSharp.Tests;

public sealed class NfsV42NotifiedCopyTests
{
    private const string LeaseState = "4100000142434445464748494A4B4C4D";
    private const string DestinationState = "5000000152535455565758595A5B5C5D";
    private const string Locations = "00000002 00000002 00000007 6E66733A2F2F7300 " + // nfs://s
        "00000003 00000003 74637000 0000000D 3132372E302E302E312E382E31000000";

    [Fact]
    public void InterServerCopyUsesNotificationStateAndUnchangedOrderedSourceList()
    {
        var notification = NfsV42OffloadWire.DecodeCopyNotifySuccess(new XdrReader(Hex(
            "000000000000001E 00000000 " + LeaseState + Locations)));
        var writer = new XdrWriter();
        NfsV42OffloadWire.EncodeNotifiedCopyArgs(writer, notification,
            new NfsV4StateId(Hex(DestinationState)), 12, 24, 0x100000040, new(true, false));

        Assert.Equal(Hex(LeaseState + DestinationState +
            "000000000000000C 0000000000000018 0000000100000040 00000001 00000000 " +
            Locations), writer.ToArray());
    }

    [Fact]
    public void AbsentNotificationLocationsDoNotBecomeAnIntraServerRequest()
    {
        var empty = new NfsV42CopyNotifyResult(30, 0, new NfsV4StateId(Hex(LeaseState)), []);
        var writer = new XdrWriter();
        Assert.Throws<ArgumentException>(() => NfsV42OffloadWire.EncodeNotifiedCopyArgs(writer,
            empty, new NfsV4StateId(Hex(DestinationState)), 0, 0, 10, new(true, false)));
        Assert.Empty(writer.ToArray());
    }

    private static byte[] Hex(string words) => Convert.FromHexString(words.Replace(" ", ""));
}
