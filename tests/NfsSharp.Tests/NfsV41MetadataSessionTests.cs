using NfsSharp.Client;
using NfsSharp.Protocol;

namespace NfsSharp.Tests;

public sealed class NfsV41MetadataSessionTests
{
    private const ulong Client = 0x1122334455667788;
    private const uint SetupSequence = 37;
    private static readonly byte[] Session = Convert.FromHexString("000102030405060708090A0B0C0D0E0F");

    // Literal RFC 8881 values, independent of the request builders under test.
    private delegate void Exchange(XdrReader request, XdrWriter result);

    private sealed class Peer(params Exchange[] steps) : IRpcCallClient
    {
        public int Calls { get; private set; }

        public Task<XdrReader> CallAsync(uint program, uint version, uint procedure, byte[] arguments,
            CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            Assert.Equal((100003u, 4u, 1u), (program, version, procedure));
            var request = new XdrReader(arguments);
            var result = new XdrWriter();
            steps[Calls++](request, result);
            Assert.Equal(0, request.Remaining);
            return Task.FromResult(new XdrReader(result.ToArray()));
        }

        public void Verify() => Assert.Equal(steps.Length, Calls);
    }

    private static Exchange Call(uint op, Exchange body, uint status = 0, uint resultCount = 1,
        uint requestCount = 0, uint minorVersion = 1) => (r, w) =>
    {
        var tag = r.Str();
        if (minorVersion == 2)
            Assert.Equal(0, System.Text.Encoding.UTF8.GetByteCount(tag) & 3);
        Assert.Equal(minorVersion, r.UInt());
        Assert.Equal(requestCount == 0 ? (op == 53 ? 4u : 1u) : requestCount, r.UInt());
        Assert.Equal(op, r.UInt());

        w.UInt(status);
        w.Str(tag);
        w.UInt(resultCount);
        w.UInt(op);
        w.UInt(resultCount == 1 ? status : 0u);
        body(r, w);
    };

    private static Exchange Register(uint flags = 0x10000, uint minorVersion = 1, uint status = 0,
        bool requestFencing = true) => Call(42, (r, w) =>
    {
        r.FixedBytes(8);
        Assert.Equal(16, r.Opaque(1024).Length);
        Assert.Equal(minorVersion == 2 && requestFencing ? 0x10004u : 0x10000u, r.UInt());
        Assert.Equal(0u, r.UInt()); // SP4_NONE
        Assert.Equal(0u, r.UInt());

        if (status != 0) return;
        w.ULong(Client);
        w.UInt(SetupSequence);
        w.UInt(flags);
        w.UInt(0);
        w.ULong(7);
        w.Str("server");
        w.Str("scope");
        w.UInt(1);
        w.Str("example.org");
        w.Str("fixture");
        w.ULong(1);
        w.UInt(0);
    }, status, minorVersion: minorVersion);

    private static Exchange Create(uint maxOperations = 4, uint status = 0, uint minorVersion = 1) => Call(43, (r, w) =>
    {
        Assert.Equal(Client, r.ULong());
        Assert.Equal(SetupSequence, r.UInt());
        Assert.Equal(0u, r.UInt());
        uint[] channel = [0, 65536, 65536, 4096, 16, 1, 0];
        foreach (var expected in channel.Concat(channel))
            Assert.Equal(expected, r.UInt());
        Assert.Equal(0u, r.UInt());
        Assert.Equal(0u, r.UInt());
        if (status != 0) return;

        w.FixedBytes(Session);
        w.UInt(SetupSequence);
        w.UInt(0);
        uint[] fore = [0, 8192, 8192, 2048, maxOperations, 1, 0];
        foreach (var word in fore.Concat(channel)) w.UInt(word);
    }, status, minorVersion: minorVersion);

    private static Exchange Type(uint sequence, string name, uint status = 0, uint flags = 0,
        uint minorVersion = 1) => Call(53, (r, w) =>
    {
        Assert.Equal(Session, r.FixedBytes(16));
        Assert.Equal(sequence, r.UInt());
        Assert.Equal(0u, r.UInt()); // slot
        Assert.Equal(0u, r.UInt()); // highest
        Assert.False(r.Bool());
        Assert.Equal(24u, r.UInt()); // PUTROOTFH
        Assert.Equal(15u, r.UInt()); // LOOKUP
        Assert.Equal(name, r.Str());
        Assert.Equal(9u, r.UInt()); // GETATTR
        Assert.Equal(1u, r.UInt());
        Assert.Equal(2u, r.UInt());

        if (status == 10052) return; // BADSESSION
        w.FixedBytes(Session);
        w.UInt(sequence);
        w.UInt(0);
        w.UInt(0);
        w.UInt(0);
        w.UInt(flags);
        w.UInt(24);
        w.UInt(0);
        w.UInt(15);
        w.UInt(status);
        if (status != 0) return;
        w.UInt(9);
        w.UInt(0);
        w.UInt(1);
        w.UInt(2);
        w.UInt(4);
        w.UInt(2); // NF4DIR
    }, status, status switch { 0 => 4, 2 => 3, 10052 => 1, _ => throw new ArgumentOutOfRangeException(nameof(status)) },
        minorVersion: minorVersion);

    private static Exchange Destroy(uint status = 0, uint minorVersion = 1) =>
        Call(44, (r, _) => Assert.Equal(Session, r.FixedBytes(16)), status, minorVersion: minorVersion);

    private static Exchange Release(uint minorVersion = 1) =>
        Call(57, (r, _) => Assert.Equal(Client, r.ULong()), minorVersion: minorVersion);

    [Fact]
    public async Task InitialSequenceIsIndependentOfSetupAndAdvancesPastLookupFailure()
    {
        var peer = new Peer(Register(), Create(), Type(1, "export", flags: 1), Type(2, "absent", 2),
            Type(3, "export"), Destroy(), Release());
        var entries = await NfsV41MetadataSession.ReadTypesAsync(
            peer, ["export", "absent", "export"], CancellationToken.None);
        var directory = new NfsV41MetadataSession.Entry(0, NfsV4FType.Dir);
        Assert.Equal([directory, new(2, null), directory], entries);
        peer.Verify();
    }

    [Fact]
    public async Task MinorTwoIsUsedForSetupSequencedMetadataAndTeardown()
    {
        var peer = new Peer(Register(0x10004, minorVersion: 2), Create(minorVersion: 2),
            Type(1, "export", minorVersion: 2), Type(2, "absent", 2, minorVersion: 2),
            Type(3, "export", minorVersion: 2), Destroy(minorVersion: 2), Release(minorVersion: 2));
        var entries = await NfsV41MetadataSession.ReadTypesAsync(
            peer, ["export", "absent", "export"], CancellationToken.None, minorVersion: 2);
        var directory = new NfsV41MetadataSession.Entry(0, NfsV4FType.Dir);
        Assert.Equal([directory, new(2, null), directory], entries);
        peer.Verify();
    }

    [Fact]
    public async Task MinorTwoMismatchIsReturnedWithoutRetryOrDowngrade()
    {
        var peer = new Peer((r, w) =>
        {
            var tag = r.Str();
            Assert.Equal(2u, r.UInt());
            Assert.Equal(1u, r.UInt());
            Assert.Equal(42u, r.UInt());
            r.FixedBytes(8);
            Assert.Equal(16, r.Opaque(1024).Length);
            Assert.Equal(0x10004u, r.UInt());
            Assert.Equal(0u, r.UInt());
            Assert.Equal(0u, r.UInt());
            w.UInt(10021); // NFS4ERR_MINOR_VERS_MISMATCH
            w.Str(tag);
            w.UInt(0);
        });
        var error = await Assert.ThrowsAsync<NfsException>(() =>
            NfsV41Session.OpenAsync(peer, CancellationToken.None, minorVersion: 2));
        Assert.Equal(10021u, error.Status);
        peer.Verify();
    }

    [Fact]
    public async Task RefusedMinorTwoFencingIsRetriedOnceWithoutChangingMinorVersion()
    {
        var peer = new Peer(Register(minorVersion: 2, status: 22),
            Register(minorVersion: 2, requestFencing: false), Create(minorVersion: 2),
            Destroy(minorVersion: 2), Release(minorVersion: 2));
        var session = await NfsV41Session.OpenAsync(peer, CancellationToken.None, minorVersion: 2);
        await session.CloseAsync(CancellationToken.None);
        peer.Verify();
    }

    [Fact]
    public async Task RepeatedMinorTwoRegistrationRefusalDoesNotAttemptFurtherNegotiation()
    {
        var peer = new Peer(Register(minorVersion: 2, status: 22),
            Register(minorVersion: 2, status: 22, requestFencing: false));
        var error = await Assert.ThrowsAsync<NfsException>(() =>
            NfsV41Session.OpenAsync(peer, CancellationToken.None, minorVersion: 2));
        Assert.Equal(22u, error.Status);
        peer.Verify();
    }

    [Fact]
    public async Task ReadLinkUsesTheForechannelAndRetainsOpaqueBytes()
    {
        byte[] target = [(byte)'.', (byte)'/', 0xff, 0xfe];
        var readLink = Call(53, (r, w) =>
        {
            Assert.Equal(Session, r.FixedBytes(16));
            Assert.Equal(1u, r.UInt());
            Assert.Equal(0u, r.UInt());
            Assert.Equal(0u, r.UInt());
            Assert.False(r.Bool()); // A read-only query does not require a cached reply.
            Assert.Equal(24u, r.UInt()); // PUTROOTFH
            Assert.Equal(15u, r.UInt()); // LOOKUP
            Assert.Equal("alias", r.Str());
            Assert.Equal(27u, r.UInt()); // READLINK, no arguments

            w.FixedBytes(Session);
            foreach (var word in new uint[] { 1, 0, 0, 0, 0, 24, 0, 15, 0, 27, 0 }) w.UInt(word);
            w.Opaque(target);
        }, resultCount: 4);
        var peer = new Peer(Register(), Create(), readLink, Destroy(), Release());
        var session = await NfsV41Session.OpenAsync(peer, CancellationToken.None);
        var reply = await session.CompoundAsync("readlink", CancellationToken.None,
            (NfsV4Op.PutRootFh, null), (NfsV4Op.Lookup, w => w.Str("alias")), (NfsV4Op.ReadLink, null));
        Assert.Equal(target, reply.Results[^1].Data!.Opaque());
        await session.CloseAsync(CancellationToken.None);
        peer.Verify();
    }

    [Fact]
    public async Task ChannelAndOperationRejectionsDoNotConsumeTheFirstSlot()
    {
        var peer = new Peer(Register(), Create(), Type(1, "export"), Destroy(), Release());
        var session = await NfsV41Session.OpenAsync(peer, CancellationToken.None);

        var tooMany = await Assert.ThrowsAsync<NfsException>(() => session.CompoundAsync("too-many", CancellationToken.None,
            (NfsV4Op.PutRootFh, null), (NfsV4Op.PutRootFh, null), (NfsV4Op.PutRootFh, null), (NfsV4Op.PutRootFh, null)));
        Assert.Contains("operation limit", tooMany.Message);
        var unsupported = await Assert.ThrowsAsync<NfsException>(() => session.CompoundAsync("unsupported",
            CancellationToken.None, (NfsV4Op.Lock, null)));
        Assert.Contains("not available in this session", unsupported.Message);
        Assert.Equal(2, peer.Calls);

        var reply = await session.CompoundAsync("type", CancellationToken.None,
            (NfsV4Op.PutRootFh, null), (NfsV4Op.Lookup, w => w.Str("export")),
            (NfsV4Op.GetAttr, w => NfsV4Bitmap.Of(NfsV4Attr.Type).Encode(w)));
        Assert.Equal(0u, reply.Status);
        Assert.Equal([NfsV4Op.PutRootFh, NfsV4Op.Lookup, NfsV4Op.GetAttr], reply.Results.Select(r => r.Op));
        await session.CloseAsync(CancellationToken.None);
        await session.CloseAsync(CancellationToken.None);
        var closed = await Assert.ThrowsAsync<NfsException>(() => session.CompoundAsync("closed",
            CancellationToken.None, (NfsV4Op.PutRootFh, null)));
        Assert.Contains("closed", closed.Message);
        peer.Verify();
    }

    [Fact]
    public async Task DoesNotAdoptAPreviouslyConfirmedIdentity()
    {
        var peer = new Peer(Register(0x80010000));
        await Assert.ThrowsAsync<NfsException>(() =>
            NfsV41MetadataSession.ReadTypesAsync(peer, ["export"], CancellationToken.None));
        peer.Verify();
    }

    [Theory]
    [InlineData(0x20001u)]
    [InlineData(0x60000u)]
    [InlineData(0x50000u)]
    public async Task OrdinaryMetadataDoesNotRequireLayoutsEvenWhenAdvertised(uint roles)
    {
        var peer = new Peer(Register(roles), Create(), Type(1, "export"), Destroy(), Release());
        var entries = await NfsV41MetadataSession.ReadTypesAsync(peer, ["export"], CancellationToken.None);
        Assert.Equal(NfsV4FType.Dir, Assert.Single(entries).Type);
        peer.Verify();
    }

    [Theory]
    [InlineData(0x40000u)]
    [InlineData(0x30000u)]
    public async Task UnsupportedRolesAreRejectedBeforeCreatingASession(uint roles)
    {
        var peer = new Peer(Register(roles));
        var error = await Assert.ThrowsAsync<NfsException>(() =>
            NfsV41MetadataSession.ReadTypesAsync(peer, ["export"], CancellationToken.None));
        Assert.Contains("metadata-serving role", error.Message);
        peer.Verify();
    }

    [Fact]
    public async Task RefusedCreationDoesNotStartASequence()
    {
        var peer = new Peer(Register(), Create(status: 10005)); // TOOSMALL
        var error = await Assert.ThrowsAsync<NfsException>(() =>
            NfsV41MetadataSession.ReadTypesAsync(peer, ["export"], CancellationToken.None));
        Assert.Equal(10005u, error.Status);
        peer.Verify();
    }

    [Fact]
    public async Task InsufficientResourcesStillReleaseTheNewSession()
    {
        var peer = new Peer(Register(), Create(maxOperations: 3), Destroy(), Release());
        var error = await Assert.ThrowsAsync<NfsException>(() =>
            NfsV41MetadataSession.ReadTypesAsync(peer, ["export"], CancellationToken.None));
        Assert.Contains("insufficient", error.Message);
        peer.Verify();
    }

    [Fact]
    public async Task SequenceFailureStopsTheBatchAndIsNotMaskedByCleanup()
    {
        var peer = new Peer(Register(), Create(), Type(1, "export", 10052), Destroy(10008));
        var error = await Assert.ThrowsAsync<NfsException>(() =>
            NfsV41MetadataSession.ReadTypesAsync(peer, ["export", "other"], CancellationToken.None));
        Assert.Equal(10052u, error.Status);
        peer.Verify();
    }

    [Fact]
    public async Task RecoveryFlagStopsTheBatchEvenWithNoCallbackPath()
    {
        var peer = new Peer(Register(), Create(), Type(1, "export", flags: 0x101), Destroy(), Release());
        var error = await Assert.ThrowsAsync<NfsException>(() =>
            NfsV41MetadataSession.ReadTypesAsync(peer, ["export", "other"], CancellationToken.None));
        Assert.Contains("status flags", error.InnerException?.Message);
        peer.Verify();
    }

    [Fact]
    public async Task CleanupFailureIsObservableAfterSuccessfulMetadata()
    {
        var peer = new Peer(Register(), Create(), Type(1, "export"), Destroy(10052));
        var error = await Assert.ThrowsAsync<NfsException>(() =>
            NfsV41MetadataSession.ReadTypesAsync(peer, ["export"], CancellationToken.None));
        Assert.Equal(10052u, error.Status);
        peer.Verify();
    }

    [Fact]
    public async Task RejectsAnInvalidBatchBeforeRegistering()
    {
        var peer = new Peer();
        await Assert.ThrowsAsync<ArgumentException>(() =>
            NfsV41MetadataSession.ReadTypesAsync(peer, ["export", "extra/name"], CancellationToken.None));
        peer.Verify();
    }

    [Fact]
    public async Task FreshStateCompletionIsSequencedAndCachedBeforeFileState()
    {
        var complete = Call(53, (r, w) =>
        {
            Assert.Equal(Session, r.FixedBytes(16));
            Assert.Equal(1u, r.UInt());
            Assert.Equal(0u, r.UInt());
            Assert.Equal(0u, r.UInt());
            Assert.True(r.Bool());
            Assert.Equal(58u, r.UInt()); // RECLAIM_COMPLETE
            Assert.False(r.Bool()); // across the server, with nothing to reclaim
            w.FixedBytes(Session);
            w.UInt(1);
            w.UInt(0); w.UInt(0); w.UInt(0); w.UInt(0);
            w.UInt(58); w.UInt(0);
        }, resultCount: 2, requestCount: 2);

        var peer = new Peer(Register(), Create(), complete, Type(2, "export"), Destroy(), Release());
        var session = await NfsV41Session.OpenAsync(peer, CancellationToken.None);
        var result = await session.CompoundAsync("fresh", CancellationToken.None, (NfsV4Op.ReclaimComplete, w => w.Bool(false)));
        Assert.Equal(NfsV4Op.ReclaimComplete, Assert.Single(result.Results).Op);
        await session.CompoundAsync("type", CancellationToken.None,
            (NfsV4Op.PutRootFh, null), (NfsV4Op.Lookup, w => w.Str("export")),
            (NfsV4Op.GetAttr, w => NfsV4Bitmap.Of(NfsV4Attr.Type).Encode(w)));
        await session.CloseAsync(CancellationToken.None);
        peer.Verify();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task MissingWriteReplyRetiresTheSessionWithoutRepeatingTheCompound(bool timeout)
    {
        Exception missing = timeout
            ? new NfsException("RPC command timed out.", new TimeoutException())
            : new IOException("The test stream closed before the reply.");
        byte[] handle = [1, 2, 3];
        byte[] stateOther = [.. Enumerable.Range(0, 12).Select(i => (byte)i)];
        byte[] data = "ordinary test file"u8.ToArray();
        var write = Call(53, (r, _) =>
        {
            Assert.Equal(Session, r.FixedBytes(16));
            Assert.Equal(1u, r.UInt());
            Assert.Equal(0u, r.UInt());
            Assert.Equal(0u, r.UInt());
            Assert.True(r.Bool());
            Assert.Equal(22u, r.UInt()); // PUTFH
            Assert.Equal(handle, r.Opaque(128));
            Assert.Equal(38u, r.UInt()); // WRITE
            Assert.Equal(1u, r.UInt());
            Assert.Equal(stateOther, r.FixedBytes(12));
            Assert.Equal(0UL, r.ULong());
            Assert.Equal(2u, r.UInt()); // FILE_SYNC4
            Assert.Equal(data, r.Opaque(128));
            Assert.Equal(5u, r.UInt()); // COMMIT
            Assert.Equal(0UL, r.ULong());
            Assert.Equal((uint)data.Length, r.UInt());
            Assert.Equal(0, r.Remaining);
            throw missing;
        });
        var peer = new Peer(Register(), Create(), write);
        var session = await NfsV41Session.OpenAsync(peer, CancellationToken.None);

        var error = await Assert.ThrowsAsync<NfsException>(() => session.CompoundAsync("write", CancellationToken.None,
            (NfsV4Op.Putfh, w => w.Opaque(handle)),
            (NfsV4Op.Write, w => { w.UInt(1); w.FixedBytes(stateOther); w.ULong(0); w.UInt(2); w.Opaque(data); }),
            (NfsV4Op.Commit, w => { w.ULong(0); w.UInt((uint)data.Length); })));
        Assert.Contains("completion is unknown", error.Message);
        Assert.Same(missing, error.InnerException);
        Assert.True(session.IsRetired);
        var retired = await Assert.ThrowsAsync<NfsException>(() =>
            session.CompoundAsync("later", CancellationToken.None, (NfsV4Op.PutRootFh, null)));
        Assert.Contains("slot retired", retired.Message);
        peer.Verify();
    }
}
