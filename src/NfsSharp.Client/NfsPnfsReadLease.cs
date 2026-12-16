using System.Buffers.Binary;
using NfsSharp.Protocol;

namespace NfsSharp.Client;

/// <summary>
/// A purely managed policy for one acquired layout, used only for read admission.
/// It does not own connections, device mappings or a callback dispatcher.
/// </summary>
internal sealed class NfsPnfsReadLease
{
    internal const uint NoMatchingLayout = 10060;
    private const int MaxOutstandingReads = 16;

    // A file return carries only the generic scope here. A future executor must
    // supply any layout-specific body locally before it sends the operation.
    internal sealed record ReturnPlan(ReadOnlyMemory<byte>? CurrentFileHandle,
        NfsPnfsLayoutReturnArgs Arguments, NfsPnfsFileSystemId? RecalledFileSystem,
        bool InvalidateDeviceMappings, bool LayoutChanged, bool IsResidualCleanup);

    private enum Phase { Acquired, ReturnPending, ReturnInFlight, Returned, Uncertain }

    private readonly object _sync = new();
    private readonly byte[] _sessionId;
    private readonly byte[] _fileHandle;
    private readonly NfsPnfsFileSystemId _fileSystem;
    private readonly uint _layoutType;
    private readonly NfsPnfsIoMode _ioMode;
    private readonly NfsPnfsRange _grantedRange;
    private NfsV4StateId _stateId;
    private Phase _phase;
    private ReturnPlan? _plan;
    private int _reads;
    private bool _cleanupRequired;

    internal NfsPnfsReadLease(ReadOnlyMemory<byte> sessionId, ReadOnlyMemory<byte> fileHandle,
        NfsPnfsFileSystemId fileSystem, NfsV4StateId acquiredState, NfsPnfsLayoutSegment acquired)
    {
        if (sessionId.Length != 16)
            throw new ArgumentException("A layout lease belongs to one established session.", nameof(sessionId));
        if (fileHandle.Length is < 1 or > 128)
            throw new ArgumentException("A layout lease requires a bounded local file handle.", nameof(fileHandle));
        if (!acquired.Range.IsValid || acquired.Range.Length == 0 || acquired.Range.Offset == ulong.MaxValue ||
            acquired.IoMode is not (NfsPnfsIoMode.Read or NfsPnfsIoMode.ReadWrite) ||
            BinaryPrimitives.ReadUInt32BigEndian(acquiredState.Data) == 0)
            throw new ArgumentException("The acquired layout is not a usable file range.", nameof(acquired));

        _sessionId = sessionId.ToArray();
        _fileHandle = fileHandle.ToArray();
        _fileSystem = fileSystem;
        _layoutType = acquired.Content.LayoutType;
        _ioMode = acquired.IoMode;
        _grantedRange = acquired.Range;
        _stateId = new(acquiredState.Data);
    }

    internal IDisposable? TryBeginRead(NfsPnfsRange range)
    {
        lock (_sync)
        {
            if (_phase != Phase.Acquired || _reads == MaxOutstandingReads || !range.IsValid ||
                range.Length == 0 || !Covers(_grantedRange, range))
                return null;
            _reads++;
            return new ReadUse(this);
        }
    }

    /// <remarks>
    /// The owner must first accept CB_SEQUENCE and settle any referring calls. A
    /// successful decision closes read admission, but must not run an RPC inline.
    /// </remarks>
    internal uint AcceptSequencedRecall(NfsV42LayoutRecallCallback callback, bool referringCallsSettled)
    {
        lock (_sync)
        {
            if (!callback.Sequence.SessionId.Span.SequenceEqual(_sessionId) || callback.Sequence.SlotId != 0)
                return NfsV4Status.BadStateId;
            if (callback.LayoutType != _layoutType ||
                (callback.IoMode != _ioMode && callback.IoMode != NfsPnfsIoMode.Any))
                return NoMatchingLayout;
            if (_phase == Phase.Returned)
                return NoMatchingLayout;
            if (_phase != Phase.Acquired || !referringCallsSettled)
                return NfsV4Status.Delay;

            switch (callback.Scope)
            {
                case NfsPnfsLayoutRecallScope.File file:
                    if (!file.FileHandle.Span.SequenceEqual(_fileHandle) || !Overlaps(_grantedRange, file.Range))
                        return NoMatchingLayout;
                    // Only the exact next sequence and already-owned 'other' bytes
                    // are acceptable. Construct the return state from local state.
                    var expectedState = NextLayoutState(_stateId);
                    if (!file.StateId.Data.AsSpan().SequenceEqual(expectedState.Data))
                        return NfsV4Status.BadStateId;
                    _stateId = expectedState;
                    _cleanupRequired = !Covers(file.Range, _grantedRange);
                    _plan = new(_fileHandle,
                        new(false, _layoutType, callback.IoMode,
                            new NfsPnfsLayoutReturnScope.File(file.Range, _stateId, ReadOnlyMemory<byte>.Empty)),
                        null, false, callback.Changed, false);
                    break;
                case NfsPnfsLayoutRecallScope.FileSystem filesystem:
                    if (filesystem.Id != _fileSystem)
                        return NoMatchingLayout;
                    _plan = new(_fileHandle, new(false, _layoutType, callback.IoMode,
                        new NfsPnfsLayoutReturnScope.FileSystem()), _fileSystem, true, callback.Changed, false);
                    break;
                case NfsPnfsLayoutRecallScope.All:
                    _plan = new(null, new(false, _layoutType, callback.IoMode,
                        new NfsPnfsLayoutReturnScope.All()), null, true, callback.Changed, false);
                    break;
                default:
                    return NfsV4Status.BadXdr;
            }

            _phase = Phase.ReturnPending;
            return NfsV4Status.Ok;
        }
    }

    /// <summary>
    /// Atomically consume one plan once all existing reads have finished. The
    /// caller can queue it on the forechannel outside the callback reader only.
    /// Bulk scope also needs the caller's device-mapping invalidation first.
    /// </summary>
    internal ReturnPlan? TryTakeReturnPlan(bool deviceMappingsInvalidated = false)
    {
        lock (_sync)
        {
            if (_phase != Phase.ReturnPending || _reads != 0 || _plan is not { } plan ||
                (plan.InvalidateDeviceMappings && !deviceMappingsInvalidated))
                return null;
            _phase = Phase.ReturnInFlight;
            return plan;
        }
    }

    internal bool CompleteReturn(NfsPnfsLayoutReturnResult result)
    {
        lock (_sync)
        {
            if (_phase != Phase.ReturnInFlight)
                return false;
            if (result.Status != NfsV4Status.Ok)
            {
                _phase = Phase.Uncertain;
                return false;
            }

            if (_cleanupRequired)
            {
                // The exact recalled range is already returned. The remaining
                // grant is retired locally and must be released separately.
                var expectedState = NextLayoutState(_stateId);
                if (result.StateId is null || !result.StateId.Data.AsSpan().SequenceEqual(expectedState.Data))
                {
                    _phase = Phase.Uncertain;
                    return false;
                }
                _stateId = expectedState;
                _cleanupRequired = false;
                _plan = new(_fileHandle, new(false, _layoutType, _ioMode,
                    new NfsPnfsLayoutReturnScope.File(_grantedRange, _stateId, ReadOnlyMemory<byte>.Empty)),
                    null, false, false, true);
                _phase = Phase.ReturnPending;
                return true;
            }

            if (result.StateId is not null)
            {
                _phase = Phase.Uncertain;
                return false;
            }
            _phase = Phase.Returned;
            _plan = null;
            return true;
        }
    }

    internal void MarkReturnUnknown()
    {
        lock (_sync)
        {
            if (_phase == Phase.ReturnInFlight)
                _phase = Phase.Uncertain;
        }
    }

    private static NfsV4StateId NextLayoutState(NfsV4StateId state)
    {
        var data = state.Data;
        var sequence = BinaryPrimitives.ReadUInt32BigEndian(data);
        BinaryPrimitives.WriteUInt32BigEndian(data, sequence == uint.MaxValue ? 1 : sequence + 1);
        return new(data);
    }

    private static bool Overlaps(NfsPnfsRange a, NfsPnfsRange b) =>
        a.Length != 0 && b.Length != 0 && (a.Offset <= b.Offset
            ? a.ContainsFileOffset(b.Offset) : b.ContainsFileOffset(a.Offset));

    private static bool Covers(NfsPnfsRange outer, NfsPnfsRange inner)
    {
        if (outer.Offset > inner.Offset || inner.Offset == ulong.MaxValue)
            return false;
        if (outer.Length == ulong.MaxValue)
            return true;
        var skip = inner.Offset - outer.Offset;
        return skip <= outer.Length && inner.Length <= outer.Length - skip;
    }

    private sealed class ReadUse(NfsPnfsReadLease owner) : IDisposable
    {
        private NfsPnfsReadLease? _owner = owner;

        public void Dispose()
        {
            var current = Interlocked.Exchange(ref _owner, null);
            if (current is null)
                return;
            lock (current._sync)
                current._reads--;
        }
    }
}
