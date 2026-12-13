using NfsSharp.Protocol;

namespace NfsSharp.Tests;

public sealed class NfsV41CreateSessionChannelsTests
{
    private static readonly NfsV41CreateSessionChannels Offer = new(
        new(32, 65536, 32768, 16384, 16, 4, null),
        new(8, 8192, 4096, 1024, 6, 2, 0));

    // Literal XDR words, independent of the codec. The backchannel includes an explicit zero IRD.
    private static readonly byte[] OfferBytes = Convert.FromHexString(
        "00000020000100000000800000004000000000100000000400000000" +
        "0000000800002000000010000000040000000006000000020000000100000000");

    [Fact]
    public void EncodeWritesBothChannelsInOrder()
    {
        var writer = new XdrWriter();
        Offer.Encode(writer);
        Assert.Equal(OfferBytes, writer.ToArray());
    }

    [Fact]
    public void DecodeLeavesTheFollowingCallbackProgramUnread()
    {
        var reader = new XdrReader([.. OfferBytes, 0x40, 0, 0, 1]);
        Assert.Equal(Offer, NfsV41CreateSessionChannels.Decode(reader));
        Assert.Equal(0x40000001u, reader.UInt());
        Assert.Equal(0, reader.Remaining);
    }

    [Fact]
    public void ForechannelDepthDoesNotDisplaceTheBackchannel()
    {
        var bytes = Convert.FromHexString(
            "0000000000010000000080000000400000000010000000040000000100000005" +
            "00000000000020000000100000000400000000060000000200000000");
        var expected = new NfsV41CreateSessionChannels(
            Offer.Fore with { HeaderPadSize = 0, RdmaIrd = 5 },
            Offer.Back with { HeaderPadSize = 0, RdmaIrd = null });
        var reader = new XdrReader(bytes);
        Assert.Equal(expected, NfsV41CreateSessionChannels.Decode(reader));
        Assert.Equal(0, reader.Remaining);

        var writer = new XdrWriter();
        expected.Encode(writer);
        Assert.Equal(bytes, writer.ToArray());
    }

    [Theory]
    [InlineData(0u)]
    [InlineData(uint.MaxValue)]
    public void WireCountsRetainTheirFullUnsignedRange(uint value)
    {
        var attributes = new NfsV41ChannelAttributes(value, value, value, value, value, value, value);
        var writer = new XdrWriter();
        attributes.Encode(writer);
        Assert.Equal(attributes, NfsV41ChannelAttributes.Decode(new XdrReader(writer.ToArray())));
    }

    [Fact]
    public void RejectsAnArrayCountAboveTheSingleElementBound()
    {
        var bytes = OfferBytes.ToArray();
        bytes[27] = 2; // forechannel ca_rdma_ird count
        var reader = new XdrReader(bytes);
        var error = Assert.Throws<NfsException>(() => NfsV41CreateSessionChannels.Decode(reader));
        Assert.Contains("ca_rdma_ird", error.Message);
        Assert.Equal(32, reader.Remaining);
    }

    [Fact]
    public void MissingBackchannelDepthFailsInsteadOfDefaultingToZero()
    {
        var reader = new XdrReader(OfferBytes[..^4]);
        Assert.Throws<NfsException>(() => NfsV41CreateSessionChannels.Decode(reader));
    }

    [Fact]
    public void AcceptsReducedSizesAndAdjustedForechannelCounts()
    {
        var offered = Offer with { Fore = Offer.Fore with { RdmaIrd = 4 } };
        var reply = new NfsV41CreateSessionChannels(
            offered.Fore with { HeaderPadSize = 0, MaxOperations = 32, MaxRequests = 1, RdmaIrd = 2 },
            offered.Back with { MaxRequestSize = 4096, MaxResponseSize = 2048, MaxResponseSizeCached = 0 });
        reply.ValidateReplyLimits(offered);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void NeitherChannelCanIncreaseOfferedSizesOrDepth(bool fore)
    {
        var offered = fore ? Offer.Fore : Offer.Back;
        foreach (var larger in new[]
        {
            offered with { HeaderPadSize = offered.HeaderPadSize + 1 },
            offered with { MaxRequestSize = offered.MaxRequestSize + 1 },
            offered with { MaxResponseSize = offered.MaxResponseSize + 1 },
            offered with { MaxResponseSizeCached = offered.MaxResponseSizeCached + 1 },
            offered with { RdmaIrd = 1 }
        })
        {
            var reply = fore ? Offer with { Fore = larger } : Offer with { Back = larger };
            Assert.Throws<NfsException>(() => reply.ValidateReplyLimits(Offer));
        }
    }

    [Fact]
    public void ExplicitZeroDepthStillRequiresAnOffer()
    {
        var unoffered = Offer with { Fore = Offer.Fore with { RdmaIrd = 0 } };
        Assert.Throws<NfsException>(() => unoffered.ValidateReplyLimits(Offer));
        Offer.ValidateReplyLimits(Offer);
    }

    [Fact]
    public void BackchannelCountsMustMatchEvenWhenReduced()
    {
        var fewer = Offer with { Back = Offer.Back with { MaxRequests = 1 } };
        var more = Offer with { Back = Offer.Back with { MaxOperations = 7 } };
        Assert.Throws<NfsException>(() => fewer.ValidateReplyLimits(Offer));
        Assert.Throws<NfsException>(() => more.ValidateReplyLimits(Offer));
    }
}
