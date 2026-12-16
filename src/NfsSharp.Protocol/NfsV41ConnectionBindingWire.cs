namespace NfsSharp.Protocol;

internal enum NfsV41BindClientDirection : uint
{
    Fore = 1, Back = 2, ForeOrBoth = 3, BackOrBoth = 7
}

internal enum NfsV41BindServerDirection : uint
{
    Fore = 1, Back = 2, Both = 3
}

internal readonly record struct NfsV41BindRequest(ReadOnlyMemory<byte> SessionId,
    NfsV41BindClientDirection Direction, bool UseRdma);
internal readonly record struct NfsV41BindAccepted(ReadOnlyMemory<byte> SessionId,
    NfsV41BindServerDirection Direction, bool UseRdma)
{
    internal void Encode(XdrWriter writer)
    {
        writer.FixedBytes(SessionId.Span);
        writer.UInt((uint)Direction);
        writer.Bool(UseRdma);
    }

    internal static NfsV41BindAccepted Decode(XdrReader reader)
    {
        var sessionId = reader.FixedBytes(16);
        var direction = (NfsV41BindServerDirection)reader.UInt();
        if (!Enum.IsDefined(direction))
            throw new NfsException("BIND_CONN_TO_SESSION returned an unknown server direction.");
        return new(sessionId, direction, reader.Bool());
    }
}

internal readonly record struct NfsV41BindResult(uint Status, NfsV41BindAccepted? Accepted);

internal readonly record struct NfsV41BackchannelSequence(ReadOnlyMemory<byte> SessionId,
    uint SequenceId, uint SlotId, uint HighestSlotId, bool CacheThis);
internal readonly record struct NfsV41BackchannelSequenceResult(ReadOnlyMemory<byte> SessionId,
    uint SequenceId, uint SlotId, uint HighestSlotId, uint TargetHighestSlotId, uint StatusFlags);
internal readonly record struct NfsV41BackchannelControlResult(uint Status, NfsV41BackchannelSequenceResult? Sequence);

internal abstract record NfsV41CallbackSecurity
{
    internal sealed record None : NfsV41CallbackSecurity;
    internal sealed record Sys(uint Stamp, ReadOnlyMemory<byte> MachineName,
        uint UserId, uint GroupId, IReadOnlyList<uint> AuxiliaryGroups) : NfsV41CallbackSecurity;
    internal sealed record Gss(RpcSecGssService Service, ReadOnlyMemory<byte> ServerHandle,
        ReadOnlyMemory<byte> ClientHandle) : NfsV41CallbackSecurity;
}

// RFC 8881 §§18.33–34. These methods encode/decode COMPOUND bodies only.
// A caller must independently authenticate the connection and own its session/slot.
internal static class NfsV41ConnectionBindingWire
{
    private const int MaxSecurityOffers = 16;
    private const int MaxGssHandleBytes = 400; // local wire-only bound, not a protocol capability claim

    internal static byte[] EncodeBind(string tag, uint minorVersion, NfsV41BindRequest request)
    {
        if (request.SessionId.Length != 16 || !Enum.IsDefined(request.Direction))
            throw new ArgumentException("Binding requires a session ID and a valid client direction.", nameof(request));
        var writer = Header(tag, minorVersion, 1);
        writer.UInt((uint)NfsV4Op.BindConnToSession);
        writer.FixedBytes(request.SessionId.Span);
        writer.UInt((uint)request.Direction);
        writer.Bool(request.UseRdma);
        return writer.ToArray();
    }

    internal static NfsV41BindResult DecodeBind(XdrReader reader, string tag, NfsV41BindRequest requested)
    {
        if (requested.SessionId.Length != 16 || !Enum.IsDefined(requested.Direction))
            throw new ArgumentException("Binding requires a session ID and a valid client direction.", nameof(requested));
        var response = NfsV4CompoundResponse.Decode(reader, tag, [NfsV4Op.BindConnToSession]);
        if (response.Results.Count != 1)
            throw new NfsException("BIND_CONN_TO_SESSION requires exactly one operation result.");
        if (response.Status != NfsV4Status.Ok) return new(response.Status, null);

        var accepted = NfsV41BindAccepted.Decode(response.Results[0].Data!);
        var compatible = requested.Direction switch
        {
            NfsV41BindClientDirection.Fore => accepted.Direction == NfsV41BindServerDirection.Fore,
            NfsV41BindClientDirection.Back => accepted.Direction == NfsV41BindServerDirection.Back,
            NfsV41BindClientDirection.ForeOrBoth => accepted.Direction is NfsV41BindServerDirection.Fore or NfsV41BindServerDirection.Both,
            NfsV41BindClientDirection.BackOrBoth => accepted.Direction is NfsV41BindServerDirection.Back or NfsV41BindServerDirection.Both,
            _ => false
        };
        if (!accepted.SessionId.Span.SequenceEqual(requested.SessionId.Span) || !compatible ||
            (accepted.UseRdma && !requested.UseRdma))
            throw new NfsException("BIND_CONN_TO_SESSION result does not match the requested session, direction, or transport.");
        return new(NfsV4Status.Ok, accepted);
    }

    internal static byte[] EncodeBackchannelControl(string tag, uint minorVersion, NfsV41BackchannelSequence sequence,
        uint program, IReadOnlyList<NfsV41CallbackSecurity> security)
    {
        if (sequence.SessionId.Length != 16 || sequence.SlotId > sequence.HighestSlotId)
            throw new ArgumentException("BACKCHANNEL_CTL requires a valid session and forechannel slot.", nameof(sequence));
        ArgumentNullException.ThrowIfNull(security);
        if (security.Count > MaxSecurityOffers)
            throw new ArgumentOutOfRangeException(nameof(security), "Too many local callback security offers.");

        var writer = Header(tag, minorVersion, 2);
        writer.UInt((uint)NfsV4Op.Sequence);
        writer.FixedBytes(sequence.SessionId.Span);
        writer.UInt(sequence.SequenceId);
        writer.UInt(sequence.SlotId);
        writer.UInt(sequence.HighestSlotId);
        writer.Bool(sequence.CacheThis);
        writer.UInt((uint)NfsV4Op.BackchannelCtl);
        writer.UInt(program);
        writer.UInt((uint)security.Count);
        foreach (var offer in security)
        {
            switch (offer)
            {
                case NfsV41CallbackSecurity.None:
                    writer.UInt((uint)RpcSecGssFlavor.None);
                    break;
                case NfsV41CallbackSecurity.Sys sys when sys.MachineName.Length <= RpcAuthSys.MaxMachineNameLength &&
                    sys.AuxiliaryGroups.Count <= RpcAuthSys.MaxAuxiliaryGroups:
                    writer.UInt((uint)RpcSecGssFlavor.Sys);
                    writer.UInt(sys.Stamp);
                    writer.Opaque(sys.MachineName.Span);
                    writer.UInt(sys.UserId);
                    writer.UInt(sys.GroupId);
                    writer.UInt((uint)sys.AuxiliaryGroups.Count);
                    foreach (var group in sys.AuxiliaryGroups) writer.UInt(group);
                    break;
                case NfsV41CallbackSecurity.Gss gss when Enum.IsDefined(gss.Service) &&
                    gss.ServerHandle.Length <= MaxGssHandleBytes && gss.ClientHandle.Length <= MaxGssHandleBytes:
                    writer.UInt((uint)RpcSecGssFlavor.Gss);
                    writer.UInt((uint)gss.Service);
                    writer.Opaque(gss.ServerHandle.Span);
                    writer.Opaque(gss.ClientHandle.Span);
                    break;
                default:
                    throw new ArgumentException("Unsupported or oversized callback security offer.", nameof(security));
            }
        }
        return writer.ToArray();
    }

    internal static NfsV41BackchannelControlResult DecodeBackchannelControl(XdrReader reader, string tag,
        NfsV41BackchannelSequence requested)
    {
        var response = NfsV4CompoundResponse.Decode(reader, tag, [NfsV4Op.Sequence, NfsV4Op.BackchannelCtl]);
        if (response.Results.Count < 1)
            throw new NfsException("BACKCHANNEL_CTL reply did not include its leading SEQUENCE.");
        var first = response.Results[0];
        if (first.Status != NfsV4Status.Ok)
            return new(response.Status, null);
        if (response.Results.Count != 2)
            throw new NfsException("BACKCHANNEL_CTL reply is missing the operation result.");

        var body = first.Data!;
        var sequence = new NfsV41BackchannelSequenceResult(body.FixedBytes(16), body.UInt(), body.UInt(),
            body.UInt(), body.UInt(), body.UInt());
        if (!sequence.SessionId.Span.SequenceEqual(requested.SessionId.Span) ||
            sequence.SequenceId != requested.SequenceId || sequence.SlotId != requested.SlotId ||
            sequence.HighestSlotId < sequence.SlotId)
            throw new NfsException("BACKCHANNEL_CTL SEQUENCE does not match the requested session or slot.");
        return new(response.Status, sequence);
    }

    private static XdrWriter Header(string tag, uint minorVersion, uint operations)
    {
        if (minorVersion is not (1 or 2))
            throw new ArgumentOutOfRangeException(nameof(minorVersion), "Connection binding requires an NFS session minor version.");
        var writer = new XdrWriter();
        writer.Str(tag);
        writer.UInt(minorVersion);
        writer.UInt(operations);
        return writer;
    }
}
