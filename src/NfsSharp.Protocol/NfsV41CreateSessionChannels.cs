namespace NfsSharp.Protocol;

/// <summary>RFC 8881 §18.36 channel_attrs4. A missing IRD is distinct from an explicit zero.</summary>
internal readonly record struct NfsV41ChannelAttributes(
    uint HeaderPadSize,
    uint MaxRequestSize,
    uint MaxResponseSize,
    uint MaxResponseSizeCached,
    uint MaxOperations,
    uint MaxRequests,
    uint? RdmaIrd)
{
    internal void Encode(XdrWriter writer)
    {
        writer.UInt(HeaderPadSize);
        writer.UInt(MaxRequestSize);
        writer.UInt(MaxResponseSize);
        writer.UInt(MaxResponseSizeCached);
        writer.UInt(MaxOperations);
        writer.UInt(MaxRequests);
        writer.UInt(RdmaIrd.HasValue ? 1u : 0u);
        if (RdmaIrd is uint depth)
            writer.UInt(depth);
    }

    internal static NfsV41ChannelAttributes Decode(XdrReader reader)
    {
        var padding = reader.UInt();
        var request = reader.UInt();
        var response = reader.UInt();
        var cached = reader.UInt();
        var operations = reader.UInt();
        var requests = reader.UInt();
        uint? depth = reader.UInt() switch
        {
            0 => null,
            1 => reader.UInt(),
            _ => throw new NfsException("CREATE_SESSION ca_rdma_ird must contain at most one value.")
        };
        return new(padding, request, response, cached, operations, requests, depth);
    }
}

/// <summary>The adjacent channel fields shared by CREATE_SESSION4args and CREATE_SESSION4resok.</summary>
internal readonly record struct NfsV41CreateSessionChannels(
    NfsV41ChannelAttributes Fore, NfsV41ChannelAttributes Back)
{
    internal void Encode(XdrWriter writer)
    {
        Fore.Encode(writer);
        Back.Encode(writer);
    }

    internal static NfsV41CreateSessionChannels Decode(XdrReader reader) =>
        new(NfsV41ChannelAttributes.Decode(reader), NfsV41ChannelAttributes.Decode(reader));

    // Check negotiated bounds separately from XDR layout. This does not establish a usable session.
    internal void ValidateReplyLimits(NfsV41CreateSessionChannels offer)
    {
        CheckSizes("fore", Fore, offer.Fore);
        CheckSizes("back", Back, offer.Back);
        // The server may adjust these counts on the forechannel only.
        if (Back.MaxOperations != offer.Back.MaxOperations || Back.MaxRequests != offer.Back.MaxRequests)
            throw new NfsException("CREATE_SESSION changed the backchannel operation or request count.");
    }

    private static void CheckSizes(string channel, NfsV41ChannelAttributes reply, NfsV41ChannelAttributes offer)
    {
        if (reply.HeaderPadSize > offer.HeaderPadSize || reply.MaxRequestSize > offer.MaxRequestSize ||
            reply.MaxResponseSize > offer.MaxResponseSize || reply.MaxResponseSizeCached > offer.MaxResponseSizeCached)
            throw new NfsException($"CREATE_SESSION {channel} channel exceeded an offered size limit.");
        if (reply.RdmaIrd is uint depth && (offer.RdmaIrd is not uint maximum || depth > maximum))
            throw new NfsException($"CREATE_SESSION {channel} channel returned an unoffered RDMA depth.");
    }
}
