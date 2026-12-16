using System.Buffers.Binary;
using System.Net;
using static NfsSharp.Client.NfsV42FlexLoopbackReadContract;
using NfsSharp.Protocol;

namespace NfsSharp.Client;

internal sealed partial class NfsV41Session
{
    private const uint FixtureOpaqueBudget = 2048;
    private static readonly NfsPnfsRange WholeFile = new(0, ulong.MaxValue);
    internal static ReadOnlySpan<byte> FlexFixtureSeed => "NfsSharp Flex Files read-only seed v1\n\0\x01\x7f"u8;
    private static ReadOnlySpan<byte> SeedTail => [0x80, 0xff, 0x0a];
    private static int SeedLength => FlexFixtureSeed.Length + SeedTail.Length;
    private int _pnfsFixtureStarted;
    private int _pnfsFixtureRetired;

    // One read-only fixture, not the production pNFS path. The authorizer
    // supplies an already configured exact loopback data connector, NEVER an
    // endpoint or credentials obtained by selecting a server-provided value.
    // Linux's same-server Flex implementation disables recalls.
    internal async Task<byte[]> ReadLinuxFlexFixtureSeedAsync(IPEndPoint authorizedMetadataEndpoint,
        Func<IPEndPoint, CancellationToken, Task<RpcClient>> connectFixedData, CancellationToken cancellationToken)
    {
        if (!IPAddress.Loopback.Equals(authorizedMetadataEndpoint.Address) || authorizedMetadataEndpoint.Port != ApprovedPort)
            throw new NfsException("The pNFS MDS is not the authorized disposable loopback fixture.");
        if (!_pnfsMetadataOnly || _backchannel is null || ReportedCallbackPathDown || IsRetired || _rpc is not RpcClient rpc)
            throw new NfsException("The read-only Flex fixture requires its dedicated callback-capable MDS session.");
        ArgumentNullException.ThrowIfNull(connectFixedData);
        rpc.EnsureFlexFixtureIdentity(MetadataUser, DataGroup);
        cancellationToken.ThrowIfCancellationRequested();
        if (Interlocked.CompareExchange(ref _pnfsFixtureStarted, 1, 0) != 0)
            throw new NfsException("The private Flex fixture can acquire only one layout per session.");

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(15));
        var ct = deadline.Token;
        NfsV4StateId? fileOpen = null;
        NfsV4StateId? layoutState = null;
        byte[]? fileHandle = null;
        var mayOwnOpen = false;
        var mayOwnLayout = false;
        var dataVerified = false;
        try
        {
            var fresh = await FixtureAsync("flex-fresh", ct, (NfsV4Op.ReclaimComplete, w => w.Bool(false)));
            Require(fresh, "RECLAIM_COMPLETE");

            mayOwnOpen = true;
            var opened = await FixtureAsync("flex-open", ct, (NfsV4Op.PutRootFh, null),
                (NfsV4Op.Lookup, w => w.Str("export")), (NfsV4Op.Open, EncodeReadOpen), (NfsV4Op.GetFh, null));
            if (opened.Status != NfsV4Status.Ok && opened.Results[^1].Op != NfsV4Op.GetFh)
                mayOwnOpen = false;
            Require(opened, "OPEN");
            fileHandle = opened.Results[^1].Data!.Opaque(64);
            var state = opened.Results[^2].Data!;
            fileOpen = NfsV4StateId.Decode(state);
            state.Bool(); state.ULong(); state.ULong(); // change_info4
            var flags = state.UInt();
            NfsV4Bitmap.Decode(state);
            var delegation = state.UInt();
            if (fileHandle.Length == 0 || !IsOrdinaryState(fileOpen) || (flags & 2) != 0 || delegation is not (0 or 3))
            {
                fileOpen = null;
                throw new NfsException("The Flex fixture did not obtain a usable plain read OPEN.");
            }

            if (ReportedCallbackPathDown)
                throw new NfsException("The Flex fixture's MDS callback path is down.");
            mayOwnLayout = true;
            var get = new NfsPnfsLayoutGetArgs(false, NfsV42FlexFileWire.LayoutType, NfsPnfsIoMode.Read,
                WholeFile, (ulong)SeedLength, fileOpen, FixtureOpaqueBudget);
            var acquired = await FixtureAsync("flex-acquire", ct,
                (NfsV4Op.Putfh, w => w.Opaque(fileHandle)), (NfsV4Op.LayoutGet, get.Encode));
            if (acquired.Status != NfsV4Status.Ok) mayOwnLayout = false;
            Require(acquired, "LAYOUTGET");
            var grant = NfsPnfsLayoutGetResult.Decode(acquired.Status, acquired.Results[^1].Data!);
            if (grant.StateId is not { } grantedState || !IsOrdinaryState(grantedState) ||
                grantedState.Data.AsSpan().SequenceEqual(fileOpen.Data))
                throw new NfsException("The Flex fixture did not obtain a distinct layout state.");
            layoutState = grantedState;
            if (grant.Layouts is not [var segment] || segment.Range != WholeFile || segment.IoMode != NfsPnfsIoMode.Read ||
                segment.Content.LayoutType != NfsV42FlexFileWire.LayoutType || segment.Content.Body.Length > FixtureOpaqueBudget)
                throw new NfsException("The received layout is not the expected whole-file Linux READ layout.");
            var server = ValidateLayout(segment, fileHandle, checked((uint)SeedLength));

            var info = new NfsPnfsGetDeviceInfoArgs(server.DeviceId, NfsV42FlexFileWire.LayoutType,
                FixtureOpaqueBudget, new NfsV4Bitmap([]));
            var discovered = await FixtureAsync("flex-device", ct, (NfsV4Op.Getdeviceinfo, info.Encode));
            Require(discovered, "GETDEVICEINFO");
            var device = NfsPnfsGetDeviceInfoResult.Decode(discovered.Status, discovered.Results[^1].Data!);
            if (device.DeviceAddress is not { LayoutType: NfsV42FlexFileWire.LayoutType } addr ||
                addr.Body.Length > FixtureOpaqueBudget || device.Notifications is null ||
                device.Notifications.Masks.Any(mask => mask != 0))
                throw new NfsException("The Linux Flex fixture received an unsupported device reply.");
            if (ReportedCallbackPathDown)
                throw new NfsException("The Flex fixture's MDS callback path went down.");
            var approved = Select(authorizedMetadataEndpoint, segment, fileHandle,
                server.DeviceId, device, checked((uint)SeedLength));

            await using var ds = await connectFixedData(approved.Destination, ct);
            ds.EnsureFlexFixtureIdentity(approved.UserId, approved.GroupId);
            var options = NfsClientOptions.Default;
            var client = new NfsV3ProtocolClient(ds, options, new NfsDirectoryCache(options));
            var bytes = new byte[SeedLength];
            var read = await client.ReadAsync(approved.FileHandle.ToArray(), 0, bytes, ct);
            if (read != (SeedLength, true) || !bytes.AsSpan(0, FlexFixtureSeed.Length).SequenceEqual(FlexFixtureSeed) ||
                !bytes.AsSpan(FlexFixtureSeed.Length).SequenceEqual(SeedTail))
                throw new NfsException("The NFSv3 data server did not return the exact fixture seed and EOF.");
            dataVerified = true;
            return bytes;
        }
        finally
        {
            try
            {
                using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                if (mayOwnLayout)
                {
                    if (layoutState is null || fileHandle is null || IsRetired)
                        throw new NfsException("The fixture layout grant could not be correlated for safe return.");
                    var giveBack = new NfsPnfsLayoutReturnArgs(false, NfsV42FlexFileWire.LayoutType, NfsPnfsIoMode.Read,
                        new NfsPnfsLayoutReturnScope.File(WholeFile, layoutState, new byte[8])); // RFC 8435 §9.3: two empty report arrays.
                    var returned = await FixtureAsync("flex-return", cleanup.Token,
                        (NfsV4Op.Putfh, w => w.Opaque(fileHandle)), (NfsV4Op.LayoutReturn, giveBack.Encode));
                    Require(returned, "LAYOUTRETURN");
                    if (NfsPnfsLayoutReturnResult.Decode(returned.Status, returned.Results[^1].Data!).StateId is not null)
                        throw new NfsException("The fixture retained state after a whole-file layout return.");
                }
                if (mayOwnOpen)
                {
                    if (fileOpen is null || fileHandle is null || IsRetired)
                        throw new NfsException("The fixture OPEN could not be correlated for safe close.");
                    var closed = await FixtureAsync("flex-close", cleanup.Token, (NfsV4Op.Putfh, w => w.Opaque(fileHandle)),
                        (NfsV4Op.Close, w => { w.UInt(0); fileOpen.Encode(w); }));
                    Require(closed, "CLOSE");
                }
            }
            catch
            {
                Volatile.Write(ref _pnfsFixtureRetired, 1);
                _backchannel.Retire();
                try { await rpc.StopAndCloseActiveConnectionAsync(); }
                catch { /* Preserve the primary fixture outcome. */ }
                if (dataVerified) throw;
            }
        }
    }

    private Task<NfsV4CompoundResponse> FixtureAsync(string tag, CancellationToken ct,
        params (NfsV4Op Op, Action<XdrWriter>? Encode)[] operations) =>
        CompoundProfileAsync(tag, ct, null, null, null, pnfsReadFixture: true, protectedSecInfo: false, operations);

    private void EncodeReadOpen(XdrWriter w)
    {
        w.UInt(0); w.UInt(0x0401); w.UInt(0); // READ with WANT_NO_DELEG
        w.ULong(ClientId); w.Str($"flex-fixture-{ClientId}");
        w.UInt(0); w.UInt(0); // NOCREATE / CLAIM_NULL
        w.Str("flex-read.seed");
    }

    private static bool IsOrdinaryState(NfsV4StateId state)
    {
        var id = state.Data;
        return BinaryPrimitives.ReadUInt32BigEndian(id) != 0 && id.Any(b => b != 255);
    }

    private static void Require(NfsV4CompoundResponse reply, string op)
    {
        if (reply.Status != NfsV4Status.Ok)
            throw new NfsException($"The Linux Flex fixture's {op} did not succeed.", reply.Status);
    }
}
