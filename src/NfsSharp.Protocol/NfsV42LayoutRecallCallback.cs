using System.Buffers.Binary;

namespace NfsSharp.Protocol;

internal readonly record struct NfsPnfsFileSystemId(ulong Major, ulong Minor);

internal abstract record NfsPnfsLayoutRecallScope
{
    internal sealed record File(ReadOnlyMemory<byte> FileHandle, NfsPnfsRange Range, NfsV4StateId StateId)
        : NfsPnfsLayoutRecallScope;
    internal sealed record FileSystem(NfsPnfsFileSystemId Id) : NfsPnfsLayoutRecallScope;
    internal sealed record All : NfsPnfsLayoutRecallScope;
}

/// <summary>Pure RFC 8881 §20.3 CB_LAYOUTRECALL framing following the existing CB_SEQUENCE.</summary>
internal sealed record NfsV42LayoutRecallCallback(
    ReadOnlyMemory<byte> Tag, uint CallbackIdent, NfsV42CallbackSequence Sequence,
    uint LayoutType, NfsPnfsIoMode IoMode, bool Changed, NfsPnfsLayoutRecallScope Scope)
    : NfsV42CallbackCompound(Tag, CallbackIdent, Sequence)
{
    internal static NfsV42LayoutRecallCallback DecodeSequenced(XdrReader reader) =>
        NfsV42CallbackCompound.Decode(reader, permitUnsupported: false, decodeLayoutRecall: true)
        as NfsV42LayoutRecallCallback ?? throw new NfsException("Expected CB_LAYOUTRECALL after CB_SEQUENCE.");

    internal static NfsV42LayoutRecallCallback DecodeOperation(XdrReader reader, ReadOnlyMemory<byte> tag,
        uint callbackIdent, NfsV42CallbackSequence sequence)
    {
        var layoutType = reader.UInt();
        var ioMode = (NfsPnfsIoMode)reader.UInt();
        if (ioMode is not (NfsPnfsIoMode.Read or NfsPnfsIoMode.ReadWrite or NfsPnfsIoMode.Any))
            throw new NfsException("Invalid CB_LAYOUTRECALL I/O mode.");
        var changed = reader.Bool();
        NfsPnfsLayoutRecallScope scope = reader.UInt() switch
        {
            1 => DecodeFile(reader),
            2 => new NfsPnfsLayoutRecallScope.FileSystem(new(reader.ULong(), reader.ULong())),
            3 => new NfsPnfsLayoutRecallScope.All(),
            _ => throw new NfsException("Invalid CB_LAYOUTRECALL scope.")
        };
        return new(tag, callbackIdent, sequence, layoutType, ioMode, changed, scope);
    }

    internal byte[] EncodeReply(uint sequenceStatus, uint recallStatus, uint highestSlotId, uint targetHighestSlotId) =>
        EncodeCompoundReply(sequenceStatus, highestSlotId, targetHighestSlotId, CbLayoutRecall, recallStatus);

    private static NfsPnfsLayoutRecallScope.File DecodeFile(XdrReader reader)
    {
        var fileHandle = reader.Opaque(128);
        if (fileHandle.Length == 0)
            throw new NfsException("CB_LAYOUTRECALL file handle is empty.");
        var range = NfsPnfsRange.Decode(reader);
        var stateId = NfsV4StateId.Decode(reader);
        if (BinaryPrimitives.ReadUInt32BigEndian(stateId.Data) == 0)
            throw new NfsException("CB_LAYOUTRECALL file state sequence must not be zero.");
        return new(fileHandle, range, stateId);
    }
}
