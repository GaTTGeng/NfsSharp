using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Logging;
using NfsSharp.Client;
using NfsSharp.Protocol;

namespace NfsSharp.Tests;

/// <summary>
/// RPCSEC_GSS credential layout, per-attempt sequence numbers, and reply-verifier fail-closed checks.
/// Uses a deterministic fake mechanism whose MIC depends on both data and QOP.
/// </summary>
public partial class RpcSecGssTests
{
    [Fact]
    public void Session_DisposesConfiguredMechanismAfterOwnershipIsAcquired()
    {
        var mechanism = new FakeGssMechanism();
        var session = new RpcSecGssSession(new NfsClientOptions { GssMechanism = mechanism });

        session.Dispose();
        Assert.Equal(0, mechanism.DisposeCount);

        var ownedSession = new RpcSecGssSession(new NfsClientOptions { GssMechanism = mechanism });
        ownedSession.OwnConfiguredMechanism();
        ownedSession.Dispose();
        ownedSession.Dispose();

        Assert.Equal(1, mechanism.DisposeCount);
    }

    [Fact]
    public void Session_DoesNotAcquireConfiguredMechanismOwnershipAfterDisposal()
    {
        var mechanism = new FakeGssMechanism();
        var session = new RpcSecGssSession(new NfsClientOptions { GssMechanism = mechanism });

        session.Dispose();
        session.OwnConfiguredMechanism();
        session.Dispose();

        Assert.Equal(0, mechanism.DisposeCount);
    }

    [Fact]
    public async Task DisposedSession_PreventsAuthenticationDowngradeAndContextReuse()
    {
        var mechanism = new FakeGssMechanism();
        var options = new NfsClientOptions { GssMechanism = mechanism };
        var session = CreateEstablishedSession(mechanism);
        var stream = new ContextReplyStream();
        await using var rpc = new RpcClient(stream, options, session);

        session.Dispose();
        await Assert.ThrowsAsync<NfsException>(() => rpc.CallAsync(100003, 3, 1, [], CancellationToken.None));

        Assert.True(session.RequiresGss);
        Assert.False(session.IsEstablished);
        Assert.Empty(stream.Written);
        Assert.Throws<NfsException>(() => session.InstallContext(NewContext(mechanism, RpcSecGssService.Integrity)));
        session.Dispose();
        Assert.Equal(1, mechanism.DisposeCount);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public async Task HeaderMicFailure_IsRedactedAndRetiresContextWithoutRetry(int error)
    {
        const string secret = "sensitive-token-credential-payload";
        var mechanism = new FakeGssMechanism
        {
            MicException = error switch
            {
                0 => new IOException(secret),
                1 => new ObjectDisposedException(secret),
                2 => new OperationCanceledException(secret),
                _ => new NfsException(secret),
            },
            DisposeException = new InvalidOperationException(secret),
        };
        var logger = new SecurityTestLogger();
        var options = new NfsClientOptions { GssMechanism = mechanism, Logger = logger, MaxRetries = 3 };
        var session = new RpcSecGssSession(options);
        session.InstallContext(NewContext(mechanism, RpcSecGssService.Integrity));
        var stream = new ContextReplyStream();
        await using var rpc = new RpcClient(stream, options, session);

        var exception = await Assert.ThrowsAsync<NfsException>(
            () => rpc.CallAsync(100003, 3, 1, [], CancellationToken.None));

        Assert.Contains("header MIC", exception.Message);
        Assert.DoesNotContain(secret, exception.ToString());
        Assert.All(logger.Messages, message => Assert.DoesNotContain(secret, message));
        Assert.Empty(stream.Written);
        Assert.False(session.IsEstablished);
        Assert.Equal(1, mechanism.DisposeCount);
        await Assert.ThrowsAsync<NfsException>(() => rpc.CallAsync(100003, 3, 1, [], CancellationToken.None));
        Assert.Empty(stream.Written);
    }

    [Theory]
    [InlineData("verifier")]
    [InlineData("envelope")]
    [InlineData("qop")]
    [InlineData("integrity")]
    [InlineData("confidentiality")]
    [InlineData("unwrap")]
    public async Task ReplyProtectionFailure_DisposesContextAndPreventsFurtherSends(string failure)
    {
        var mechanism = new FakeGssMechanism();
        var service = failure is "confidentiality" or "unwrap"
            ? RpcSecGssService.Privacy : RpcSecGssService.Integrity;
        var options = new NfsClientOptions { GssMechanism = mechanism, GssService = service, MaxRetries = 0 };
        var session = CreateEstablishedSession(mechanism, service);
        var reply = new XdrWriter();
        reply.UInt(1);
        reply.UInt(1);
        reply.UInt(0);
        reply.UInt((uint)RpcSecGssFlavor.Gss);
        reply.Opaque(failure == "verifier" ? [0] : FakeGssMechanism.Mac(UIntBytes(1), 0));
        reply.UInt(0);
        var data = new XdrWriter();
        data.UInt(1);
        data.UInt(42);
        if (service == RpcSecGssService.Privacy)
            reply.Opaque(failure == "unwrap" ? [0] : mechanism.WrapPrivacy(data.ToArray(), 0).Data);
        else
        {
            reply.Opaque(data.ToArray());
            reply.Opaque(failure == "integrity" ? [0] : FakeGssMechanism.Mac(data.ToArray(), 0));
        }
        // Alter the returned protection state after producing a well-formed protected fixture.
        mechanism.ReportedMicQopOffset = failure == "qop" ? 1u : 0u;
        mechanism.ReportUnwrapConfidentiality = failure != "confidentiality";
        var stream = new ContextReplyStream(failure == "envelope" ? UIntBytes(1) : reply.ToArray());
        await using var rpc = new RpcClient(stream, options, session);

        await Assert.ThrowsAsync<NfsException>(() => rpc.CallAsync(100003, 3, 1, [], CancellationToken.None));
        var sent = stream.Written.Length;
        await Assert.ThrowsAsync<NfsException>(() => rpc.CallAsync(100003, 3, 1, [], CancellationToken.None));

        Assert.False(session.IsEstablished);
        Assert.True(session.RequiresGss);
        Assert.Equal(1, mechanism.DisposeCount);
        Assert.Equal(sent, stream.Written.Length);
        Assert.Equal(0, rpc.PendingCallCountForTesting);
    }

    [Fact]
    public async Task MechanismFactoryFailure_IsRedactedAndLeavesSessionClosed()
    {
        var options = new NfsClientOptions
        {
            GssMechanismFactory = () => throw new IOException("secret-factory-token"),
        };
        var session = new RpcSecGssSession(options);
        await using var rpc = new RpcClient(new ContextReplyStream(), options, session);

        var exception = await Assert.ThrowsAsync<NfsException>(
            () => session.EstablishAsync("server.example", rpc, CancellationToken.None));

        Assert.DoesNotContain("secret-factory-token", exception.ToString());
        Assert.True(session.RequiresGss);
        Assert.False(session.IsEstablished);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task InitiationCancellation_RedactsMechanismDetailsAndDisposes(bool callerCanceled)
    {
        using var cancellation = new CancellationTokenSource();
        var mechanism = new FakeGssMechanism
        {
            InitiationAction = () =>
            {
                if (callerCanceled)
                    // The callback runs synchronously before the awaited establishment call completes.
                    // ReSharper disable once AccessToDisposedClosure
                    cancellation.Cancel();
                throw new OperationCanceledException("secret-cancellation-token");
            },
            DisposeException = new IOException("secret-cleanup-token"),
        };
        var options = new NfsClientOptions { GssMechanism = mechanism };
        var session = new RpcSecGssSession(options);
        await using var rpc = new RpcClient(new ContextReplyStream(), options, session);

        var exception = await Record.ExceptionAsync(
            () => session.EstablishAsync("server.example", rpc, cancellation.Token));

        Assert.NotNull(exception);
        if (callerCanceled)
            Assert.Equal(cancellation.Token, Assert.IsType<OperationCanceledException>(exception).CancellationToken);
        else
            Assert.IsType<NfsException>(exception);
        Assert.DoesNotContain("secret-", exception.ToString());
        Assert.Equal(1, mechanism.DisposeCount);
        Assert.False(session.IsEstablished);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TerminalReconnectFailure_DisposesAuthenticatedContext(bool cancelReconnect)
    {
        using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var logger = new SecurityTestLogger
        {
            OnMessage = message =>
            {
                if (cancelReconnect && message.StartsWith("Reconnecting", StringComparison.Ordinal))
                    // Logging runs synchronously inside the awaited reconnect before this token is disposed.
                    // ReSharper disable once AccessToDisposedClosure
                    cancellation.Cancel();
            },
        };
        var mechanism = new FakeGssMechanism();
        var options = new NfsClientOptions
        {
            GssMechanism = mechanism, Logger = logger, UsePrivilegedSourcePort = false, MaxRetries = 0,
        };
        var session = CreateEstablishedSession(mechanism);
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        await using var rpc = new RpcClient(new RpcTransport(IPAddress.Loopback, options), options,
            new NfsRetryPolicy(options), session, []);
        await rpc.ConnectAsync(port, cancellation.Token);
        using var server = await listener.AcceptTcpClientAsync(cancellation.Token);
        listener.Stop();
        await rpc.DisposeActiveConnectionForTestingAsync();

        var exception = await Record.ExceptionAsync(
            () => rpc.CallAsync(100003, 3, 1, [], cancellation.Token));

        Assert.NotNull(exception);
        if (cancelReconnect)
            Assert.IsAssignableFrom<OperationCanceledException>(exception);
        else
            Assert.IsType<SocketException>(exception);
        Assert.Equal(1, mechanism.DisposeCount);
        Assert.False(session.IsEstablished);
        Assert.True(session.RequiresGss);
    }

    [Fact]
    public async Task CancellationDuringFinalVerification_DoesNotPublishContext()
    {
        using var cancellation = new CancellationTokenSource();
        var mechanism = new FakeGssMechanism { VerificationAction = cancellation.Cancel };
        var options = new NfsClientOptions { GssMechanism = mechanism };
        var session = new RpcSecGssSession(options);
        var reply = ContextReply(1, (uint)RpcSecGssFlavor.Gss, FakeGssMechanism.Mac(UIntBytes(16), 0),
            ContextHandle, 0, 0, 16, []);
        await using var rpc = new RpcClient(new ContextReplyStream(reply), options, session);

        await Assert.ThrowsAsync<OperationCanceledException>(
            () => session.EstablishAsync("server.example", rpc, cancellation.Token));

        Assert.False(session.IsEstablished);
        Assert.True(session.RequiresGss);
        Assert.Equal(1, mechanism.DisposeCount);
    }

    [Fact]
    public async Task AuthenticatedRpcError_DoesNotRetireValidContext()
    {
        var mechanism = new FakeGssMechanism();
        var options = new NfsClientOptions { GssMechanism = mechanism, MaxRetries = 0 };
        var session = CreateEstablishedSession(mechanism);
        var reply = new XdrWriter();
        reply.UInt(1);
        reply.UInt(1);
        reply.UInt(0);
        reply.UInt((uint)RpcSecGssFlavor.Gss);
        reply.Opaque(FakeGssMechanism.Mac(UIntBytes(1), 0));
        reply.UInt(3); // PROC_UNAVAIL is authenticated but has no protected result body.
        await using var rpc = new RpcClient(new ContextReplyStream(reply.ToArray()), options, session);

        var exception = await Assert.ThrowsAsync<NfsException>(
            () => rpc.CallAsync(100003, 3, 1, [], CancellationToken.None));

        Assert.Contains("procedure unavailable", exception.Message);
        Assert.True(session.IsEstablished);
        Assert.Equal(0, mechanism.DisposeCount);
        session.Dispose();
    }

    [Fact]
    public async Task SessionDisposal_WaitsForInFlightMechanismOperation()
    {
        var mechanism = new FakeGssMechanism();
        var session = CreateEstablishedSession(mechanism);
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await session.MechanismLock.WaitAsync();
        Task cleanup;
        try
        {
            cleanup = Task.Run(() =>
            {
                started.SetResult();
                session.Dispose();
            });
            await started.Task.WaitAsync(TimeSpan.FromSeconds(10));
            Assert.False(cleanup.IsCompleted);
            Assert.Equal(0, mechanism.DisposeCount);
        }
        finally
        {
            session.MechanismLock.Release();
        }
        await cleanup.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(1, mechanism.DisposeCount);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ConnectAsync_RedactsCapabilityGetterFailuresBeforeNetworkAccess(bool protectionCapability)
    {
        var failure = new IOException("secret-capability-token");
        var mechanism = new FakeGssMechanism
        {
            MicCapabilityException = protectionCapability ? null : failure,
            ProtectionCapabilityException = protectionCapability ? failure : null,
        };
        var options = new NfsClientOptions { GssMechanism = mechanism, GssService = RpcSecGssService.Integrity };

        var exception = await Assert.ThrowsAsync<NfsException>(() => NfsV3Client.ConnectAsync(
            "must-not-resolve.invalid", "/export", options, CancellationToken.None));

        Assert.Contains("capability", exception.Message);
        Assert.DoesNotContain("secret-capability-token", exception.ToString());
        Assert.Equal(0, mechanism.DisposeCount);
        mechanism.Dispose();
    }

    [Fact]
    public void LegacyMechanism_RejectsNonDefaultQopBeforeCallingLegacyOperations()
    {
        using var mechanism = new LegacyGssMechanism();
        Assert.NotEmpty(RpcSecGssMechanism.GetMic(mechanism, [1], 0));
        Assert.True(RpcSecGssMechanism.VerifyMic(mechanism, [1], [2], 0));
        Assert.Throws<NfsException>(() => RpcSecGssMechanism.GetMic(mechanism, [1], 7));
        Assert.Throws<NfsException>(() => RpcSecGssMechanism.VerifyMic(mechanism, [1], [2], 7));
        Assert.Equal(2, mechanism.OperationCount);
    }

    private const uint Xid = 0x1111_2222;
    private static readonly byte[] ContextHandle = [0x10, 0x20, 0x30, 0x40];

    [Fact]
    public void Dispose_ReleasesEstablishedSessionMechanism()
    {
        var mechanism = new FakeGssMechanism();
        var session = CreateEstablishedSession(mechanism);

        session.Dispose();

        Assert.True(mechanism.Disposed);
    }

    [Theory]
    [InlineData(3u, RpcSecGssService.None)]
    [InlineData(4u, RpcSecGssService.None)]
    [InlineData(4u, RpcSecGssService.Integrity)]
    [InlineData(4u, RpcSecGssService.Privacy)]
    public async Task DestroyAsync_SendsAuthenticatedDestroyBeforeDisposingMechanism(
        uint version, RpcSecGssService service)
    {
        var mechanism = new FakeGssMechanism();
        var options = new NfsClientOptions
        {
            GssMechanism = mechanism,
            GssService = service,
            MaxRetries = 0,
        };
        var session = CreateEstablishedSession(mechanism, service, version);
        var reply = new XdrWriter();
        reply.UInt(1); // XID
        reply.UInt(1); // REPLY
        reply.UInt(0); // MSG_ACCEPTED
        reply.UInt((uint)RpcSecGssFlavor.Gss);
        reply.Opaque(FakeGssMechanism.Mac(UIntBytes(1), RpcSecGssConstants.DefaultQop));
        reply.UInt(0); // SUCCESS
        var stream = new ContextReplyStream(reply.ToArray());
        await using var rpc = new RpcClient(stream, options, session);

        await session.DestroyAsync(rpc, CancellationToken.None);

        var frame = ReadCallFrames(stream.Written).Single();
        for (var i = 0; i < 3; i++)
            frame.UInt();
        Assert.Equal(100003u, frame.UInt());
        Assert.Equal(version, frame.UInt());
        Assert.Equal(0u, frame.UInt());
        Assert.Equal((uint)RpcSecGssFlavor.Gss, frame.UInt());
        var credential = new XdrReader(frame.Opaque());
        Assert.Equal(RpcSecGssConstants.Version, credential.UInt());
        Assert.Equal((uint)RpcSecGssProc.Destroy, credential.UInt());
        Assert.Equal(1u, credential.UInt());
        Assert.Equal((uint)RpcSecGssService.None, credential.UInt());
        Assert.Equal(ContextHandle, credential.Opaque());
        Assert.Equal(0, credential.Remaining);
        Assert.Equal((uint)RpcSecGssFlavor.Gss, frame.UInt());
        Assert.NotEmpty(frame.Opaque());
        Assert.Empty(frame.ReadRemainingBytes());
        Assert.True(mechanism.Disposed);
    }

    [Theory]
    [InlineData(RpcSecGssService.Integrity)]
    [InlineData(RpcSecGssService.Privacy)]
    public void V42OrdinaryNullAndCompoundKeepTheEstablishedSecurityService(RpcSecGssService service)
    {
        using var mechanism = new FakeGssMechanism();
        var session = CreateEstablishedSession(mechanism, service, 4);
        Assert.Equal(service, session.BeginDataCall(1, 100003, 4, 0).Service);
        Assert.Equal(service, session.BeginDataCall(2, 100003, 4, 1).Service);
    }

    [Fact]
    public void CallRecord_SeqNumNetworkOrder_IsBigEndian()
    {
        var record = NewRecord(seqNum: 0x0102_0304);

        Assert.Equal(new byte[] { 0x01, 0x02, 0x03, 0x04 }, record.SeqNumNetworkOrder());
    }

    [Fact]
    public void CallRecord_CopiesContextHandleOnInputAndOutput()
    {
        var source = (byte[])ContextHandle.Clone();
        var record = new RpcSecGssCallRecord(
            xid: Xid,
            seqNum: 1,
            service: RpcSecGssService.Integrity,
            qop: 0,
            contextGeneration: 1,
            program: 100003,
            version: 3,
            procedure: 1,
            gssProc: RpcSecGssProc.Data,
            contextHandle: source);

        // Mutating the construction buffer must not change the record identity.
        source[0] ^= 0xFF;
        Assert.Equal(ContextHandle, record.ContextHandle);

        // Mutating the returned array must not change the stored identity either.
        var exposed = record.ContextHandle;
        exposed[1] ^= 0xFF;
        Assert.Equal(ContextHandle, record.ContextHandle);
    }

    [Theory]
    [InlineData(0u)]
    [InlineData(0x8000_0000u)]
    public void CallRecord_RejectsOutOfRangeSequenceNumbers(uint seqNum)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => NewRecord(seqNum));
    }

    [Fact]
    public void WriteCredential_EncodesRfc2203VersionedLayout()
    {
        var mechanism = new FakeGssMechanism();
        var session = CreateEstablishedSession(mechanism);
        var record = session.BeginDataCall(xid: 7, program: 100003, version: 3, procedure: 1);

        var writer = new XdrWriter();
        session.WriteCredential(writer, record);

        var reader = new XdrReader(writer.ToArray());
        var body = reader.Opaque();
        Assert.Equal(0, reader.Remaining);

        var cred = new XdrReader(body);
        Assert.Equal(RpcSecGssConstants.Version, cred.UInt());
        Assert.Equal((uint)RpcSecGssProc.Data, cred.UInt());
        Assert.Equal(record.SeqNum, cred.UInt());
        Assert.Equal((uint)RpcSecGssService.Integrity, cred.UInt());
        Assert.Equal(ContextHandle, cred.Opaque());
        Assert.Equal(0, cred.Remaining);
    }

    [Fact]
    public void BeginDataCall_AllocatesStrictlyIncreasingSequenceNumbersPerAttempt()
    {
        var session = CreateEstablishedSession(new FakeGssMechanism());

        var first = session.BeginDataCall(1, 100003, 3, 1);
        var retry = session.BeginDataCall(1, 100003, 3, 1);
        var next = session.BeginDataCall(2, 100003, 3, 1);

        Assert.Equal(1u, first.SeqNum);
        Assert.Equal(2u, retry.SeqNum);
        Assert.Equal(3u, next.SeqNum);
        // A retry that reuses the RPC XID must still get a fresh sequence number.
        Assert.Equal(first.Xid, retry.Xid);
        Assert.NotEqual(first.SeqNum, retry.SeqNum);
        Assert.NotEqual(first.SeqNumNetworkOrder(), retry.SeqNumNetworkOrder());
    }

    [Fact]
    public void CreateHeaderVerifier_MicCoversHeaderThroughCredential()
    {
        var mechanism = new FakeGssMechanism();
        var session = CreateEstablishedSession(mechanism);
        var record = session.BeginDataCall(Xid, 100003, 3, 4);

        var header = new XdrWriter();
        header.UInt(Xid);
        header.UInt(0);
        header.UInt(2);
        header.UInt(100003);
        header.UInt(3);
        header.UInt(4);
        header.UInt((uint)RpcSecGssFlavor.Gss);
        session.WriteCredential(header, record);
        var headerBytes = header.ToArray();

        var verifier = session.CreateHeaderVerifier(headerBytes, record);

        Assert.Equal(FakeGssMechanism.Mac(headerBytes, record.Qop), verifier);
        // One-bit change to the sealed header must change the MIC.
        var tampered = (byte[])headerBytes.Clone();
        tampered[0] ^= 0x01;
        Assert.NotEqual(verifier, FakeGssMechanism.Mac(tampered, record.Qop));
    }

    [Theory]
    [InlineData(13u)]
    [InlineData(14u)]
    public void CreateHeaderVerifier_RejectsRecordAfterContextInvalidation(uint authStatus)
    {
        var session = CreateEstablishedSession(new FakeGssMechanism());
        var record = session.BeginDataCall(Xid, 100003, 3, 4);
        session.RejectContext(authStatus);

        var exception = Assert.Throws<NfsException>(
            () => session.CreateHeaderVerifier([], record));

        Assert.Equal(authStatus, exception.RpcAuthStatus);
    }

    [Fact]
    public void VerifyReply_AcceptsValidSequenceMic()
    {
        var mechanism = new FakeGssMechanism();
        var session = CreateEstablishedSession(mechanism);
        var record = session.BeginDataCall(Xid, 100003, 3, 1);
        var reply = ParseAcceptedReply(record, FakeGssMechanism.Mac(record.SeqNumNetworkOrder(), record.Qop));

        session.VerifyReply(reply, record);
    }

    [Fact]
    public void VerifyReply_RejectsBitFlippedVerifier()
    {
        var mechanism = new FakeGssMechanism();
        var session = CreateEstablishedSession(mechanism);
        var record = session.BeginDataCall(Xid, 100003, 3, 1);
        var mic = FakeGssMechanism.Mac(record.SeqNumNetworkOrder(), record.Qop);
        mic[0] ^= 0x01;
        var reply = ParseAcceptedReply(record, mic);

        var ex = Assert.Throws<NfsException>(() => session.VerifyReply(reply, record));
        Assert.Contains("sequence number MIC mismatch", ex.Message);
    }

    [Fact]
    public void VerifyReply_RejectsWrongFlavorAndEmptyVerifier()
    {
        var session = CreateEstablishedSession(new FakeGssMechanism());
        var record = session.BeginDataCall(Xid, 100003, 3, 1);

        var wrongFlavor = ParseAcceptedReply(
            record,
            FakeGssMechanism.Mac(record.SeqNumNetworkOrder(), record.Qop),
            verifierFlavor: (uint)RpcSecGssFlavor.Sys);
        var flavorEx = Assert.Throws<NfsException>(() => session.VerifyReply(wrongFlavor, record));
        Assert.Contains("expected flavor RPCSEC_GSS", flavorEx.Message);

        var empty = ParseAcceptedReply(record, [], verifierFlavor: (uint)RpcSecGssFlavor.Gss);
        var emptyEx = Assert.Throws<NfsException>(() => session.VerifyReply(empty, record));
        Assert.Contains("verifier body is empty", emptyEx.Message);
    }

    [Fact]
    public void VerifyReply_RejectsMicOfDifferentSequenceOrQop()
    {
        var session = CreateEstablishedSession(new FakeGssMechanism());
        var record = session.BeginDataCall(Xid, 100003, 3, 1);
        var wrongSeqBytes = new byte[] { 0, 0, 0, (byte)(record.SeqNum + 1) };

        var wrongSeq = ParseAcceptedReply(record, FakeGssMechanism.Mac(wrongSeqBytes, record.Qop));
        Assert.Throws<NfsException>(() => session.VerifyReply(wrongSeq, record));

        var wrongQop = ParseAcceptedReply(record, FakeGssMechanism.Mac(record.SeqNumNetworkOrder(), record.Qop + 1));
        Assert.Throws<NfsException>(() => session.VerifyReply(wrongQop, record));
    }

    [Fact]
    public void VerifyReply_RejectsMechanismReportedQopMismatchWithoutLeakingMechanismErrors()
    {
        var mechanism = new FakeGssMechanism { ReportedMicQopOffset = 1 };
        var session = CreateEstablishedSession(mechanism);
        var record = session.BeginDataCall(Xid, 100003, 3, 1);
        var reply = ParseAcceptedReply(record, FakeGssMechanism.Mac(record.SeqNumNetworkOrder(), record.Qop));

        var qopException = Assert.Throws<NfsException>(() => RpcSecGssMechanism.VerifyMic(
            mechanism,
            record.SeqNumNetworkOrder(),
            reply.Verifier,
            record.Qop));
        Assert.Contains("requested QOP", qopException.Message);

        mechanism.ReportedMicQopOffset = 0;
        mechanism.VerificationException = new InvalidOperationException("secret-token-and-mic");
        var failure = Assert.Throws<NfsException>(() => session.VerifyReply(reply, record));
        Assert.Null(failure.InnerException);
        Assert.DoesNotContain("secret-token-and-mic", failure.ToString());
    }

    [Fact]
    public void MicVerificationResult_DefaultValueFailsClosed()
    {
        var mechanism = new FakeGssMechanism { ReturnDefaultMicResult = true };

        var exception = Assert.Throws<NfsException>(() => RpcSecGssMechanism.VerifyMic(
            mechanism,
            [1, 2, 3],
            [0xAA],
            qop: 0));

        Assert.Equal(RpcSecGssMicVerificationStatus.Failed, default(RpcSecGssMicVerificationResult).Status);
        Assert.Contains("failed to verify the MIC", exception.Message);
    }

    [Fact]
    public void ProtectArguments_IntegrityEncodesSequenceAndMicOverDatabody()
    {
        var mechanism = new FakeGssMechanism();
        var session = CreateEstablishedSession(mechanism);
        var record = session.BeginDataCall(Xid, 100003, 3, 1);
        var arguments = new XdrWriter();
        arguments.UInt(0x0102_0304);
        arguments.UInt(7);

        var protectedArguments = session.ProtectArguments(arguments.ToArray(), record);
        var envelope = new XdrReader(protectedArguments);
        var databody = envelope.Opaque();
        var checksum = envelope.Opaque();
        Assert.Equal(0, envelope.Remaining);

        var expected = new XdrWriter();
        expected.UInt(record.SeqNum);
        expected.Raw(arguments.ToArray());
        Assert.Equal(expected.ToArray(), databody);
        Assert.Equal(FakeGssMechanism.Mac(databody, record.Qop), checksum);
    }

    [Fact]
    public void UnprotectReplyBody_IntegrityVerifiesBeforeReturningResult()
    {
        var mechanism = new FakeGssMechanism();
        var session = CreateEstablishedSession(mechanism);
        var record = session.BeginDataCall(Xid, 100003, 3, 1);
        var result = new XdrWriter();
        result.UInt(0x1234);
        result.UInt(0x5678);
        var databody = new XdrWriter();
        databody.UInt(record.SeqNum);
        databody.Raw(result.ToArray());
        var envelope = new XdrWriter();
        envelope.Opaque(databody.ToArray());
        envelope.Opaque(FakeGssMechanism.Mac(databody.ToArray(), record.Qop));

        var reply = ParseAcceptedReply(record, FakeGssMechanism.Mac(record.SeqNumNetworkOrder(), record.Qop), body: envelope.ToArray());
        var unprotected = session.UnprotectReplyBody(reply, record);
        Assert.Equal(result.ToArray(), unprotected.ReadRemainingBytes());

        var tampered = envelope.ToArray();
        tampered[8] ^= 1; // Change protected result bytes while retaining the original MIC.
        var badReply = ParseAcceptedReply(record, FakeGssMechanism.Mac(record.SeqNumNetworkOrder(), record.Qop), body: tampered);
        var exception = Assert.Throws<NfsException>(() => session.UnprotectReplyBody(badReply, record));
        Assert.Contains("MIC verification failed", exception.Message);
    }

    [Fact]
    public void ProtectAndUnprotectArguments_PrivacyRequiresConfidentialityAndMatchingQop()
    {
        var mechanism = new FakeGssMechanism();
        var session = CreateEstablishedSession(mechanism, RpcSecGssService.Privacy);
        var record = session.BeginDataCall(Xid, 100003, 3, 1);
        var arguments = new XdrWriter();
        arguments.UInt(0x0102_0304);
        var expected = new XdrWriter();
        expected.UInt(record.SeqNum);
        expected.Raw(arguments.ToArray());

        var protectedArguments = session.ProtectArguments(arguments.ToArray(), record);
        var envelope = new XdrReader(protectedArguments);
        var wrapped = envelope.Opaque();
        Assert.Equal(0, envelope.Remaining);
        Assert.Equal(expected.ToArray(), mechanism.UnwrapPrivacy(wrapped, record.Qop).Data);

        var result = new XdrWriter();
        result.UInt(42);
        var replyDatabody = new XdrWriter();
        replyDatabody.UInt(record.SeqNum);
        replyDatabody.Raw(result.ToArray());
        var replyBody = new XdrWriter();
        replyBody.Opaque(mechanism.WrapPrivacy(replyDatabody.ToArray(), record.Qop).Data);
        var reply = ParseAcceptedReply(record, FakeGssMechanism.Mac(record.SeqNumNetworkOrder(), record.Qop), body: replyBody.ToArray());
        Assert.Equal(result.ToArray(), session.UnprotectReplyBody(reply, record).ReadRemainingBytes());

        var tamperedBody = replyBody.ToArray();
        tamperedBody[^1] ^= 0x01;
        reply = ParseAcceptedReply(record, FakeGssMechanism.Mac(record.SeqNumNetworkOrder(), record.Qop), body: tamperedBody);
        Assert.Contains("failed to unwrap", Assert.Throws<NfsException>(() => session.UnprotectReplyBody(reply, record)).Message);

        mechanism.ReportedQopOffset = 1;
        Assert.Throws<NfsException>(() => session.ProtectArguments(arguments.ToArray(), record));
        Assert.Throws<NfsException>(() => session.UnprotectReplyBody(
            ParseAcceptedReply(
                record,
                FakeGssMechanism.Mac(record.SeqNumNetworkOrder(), record.Qop),
                body: replyBody.ToArray()),
            record));
        mechanism.ReportedQopOffset = 0;

        mechanism.ReportConfidentiality = false;
        Assert.Throws<NfsException>(() => session.ProtectArguments(arguments.ToArray(), record));
        Assert.Throws<NfsException>(() => session.UnprotectReplyBody(reply, record));
    }

    [Fact]
    public void UnprotectReplyBody_RejectsSequenceMismatchAndTrailingEnvelopeData()
    {
        var session = CreateEstablishedSession(new FakeGssMechanism());
        var record = session.BeginDataCall(Xid, 100003, 3, 1);
        var wrongSequence = new XdrWriter();
        wrongSequence.UInt(record.SeqNum + 1);
        var integrity = new XdrWriter();
        integrity.Opaque(wrongSequence.ToArray());
        integrity.Opaque(FakeGssMechanism.Mac(wrongSequence.ToArray(), record.Qop));
        var reply = ParseAcceptedReply(record, FakeGssMechanism.Mac(record.SeqNumNetworkOrder(), record.Qop), body: integrity.ToArray());
        var sequenceException = Assert.Throws<NfsException>(() => session.UnprotectReplyBody(reply, record));
        Assert.True(sequenceException.Message.Contains("sequence mismatch", StringComparison.Ordinal), sequenceException.Message);

        var trailing = new XdrWriter();
        trailing.Opaque(wrongSequence.ToArray());
        trailing.Opaque(FakeGssMechanism.Mac(wrongSequence.ToArray(), record.Qop));
        trailing.UInt(0xDEAD_BEEF);
        reply = ParseAcceptedReply(record, FakeGssMechanism.Mac(record.SeqNumNetworkOrder(), record.Qop), body: trailing.ToArray());
        Assert.Contains("trailing data", Assert.Throws<NfsException>(() => session.UnprotectReplyBody(reply, record)).Message);

        reply = ParseAcceptedReply(record, FakeGssMechanism.Mac(record.SeqNumNetworkOrder(), record.Qop), body: "\0\0\0"u8.ToArray());
        Assert.Contains("protected result rejected", Assert.Throws<NfsException>(() => session.UnprotectReplyBody(reply, record)).Message);
    }

    [Fact]
    public void VerifyReply_RejectsReplyFromReplacedContextGeneration()
    {
        var mechanism = new FakeGssMechanism();
        var session = CreateEstablishedSession(mechanism);
        var record = session.BeginDataCall(Xid, 100003, 3, 1);
        // Replace the context so the late reply cannot validate against the new generation.
        session.InstallContext(NewContext(mechanism, RpcSecGssService.Integrity));
        var reply = ParseAcceptedReply(record, FakeGssMechanism.Mac(record.SeqNumNetworkOrder(), record.Qop));

        var ex = Assert.Throws<NfsException>(() => session.VerifyReply(reply, record));
        Assert.Contains("context generation mismatch", ex.Message);
    }

    [Fact]
    public void NoOpMechanism_IsRejectedForEveryClientService()
    {
        foreach (var service in new[] { RpcSecGssService.None, RpcSecGssService.Integrity, RpcSecGssService.Privacy })
        {
            var options = new NfsClientOptions
            {
                GssMechanism = new NoOpGssMechanism(),
                GssService = service,
            };
            var ex = Assert.Throws<NfsException>(options.Validate);
            Assert.Contains("restricted to deterministic protocol tests", ex.Message);
        }
    }

    [Fact]
    public void NegotiateMechanism_IsNotReportedCryptographicallyCapable()
    {
        using var negotiate = new NegotiateGssMechanism();

        Assert.False(RpcSecGssMechanism.ProvidesCryptographicProtection(negotiate));
        Assert.False(negotiate.ProvidesCryptographicProtection);
        Assert.False(RpcSecGssMechanism.CanComputeMic(negotiate));
        Assert.False(negotiate.CanComputeMic);
    }

    [Fact]
    public void NegotiateMechanism_IsRejectedForEveryServiceIncludingNone()
    {
        // Header MICs are mandatory for all data calls; Negotiate cannot produce them at all.
        foreach (var service in new[]
                 {
                     RpcSecGssService.None,
                     RpcSecGssService.Integrity,
                     RpcSecGssService.Privacy
                 })
        {
            var options = new NfsClientOptions
            {
                GssMechanism = new NegotiateGssMechanism(),
                GssService = service,
            };
            var ex = Assert.Throws<NfsException>(options.Validate);
            Assert.Contains("cannot compute the RPCSEC_GSS data-call header verifier", ex.Message);
        }
    }

    [Fact]
    public void RpcSecGssProc_MatchesRfc2203Discriminators()
    {
        Assert.Equal(0u, (uint)RpcSecGssProc.Data);
        Assert.Equal(1u, (uint)RpcSecGssProc.Init);
        Assert.Equal(2u, (uint)RpcSecGssProc.ContinueInit);
        Assert.Equal(3u, (uint)RpcSecGssProc.Destroy);
    }

    [Fact]
    public void RpcSecGssProc_PreservesObsoleteCompatibilityAliases()
    {
#pragma warning disable CS0618 // Compatibility aliases are intentional.
        Assert.Equal((uint)RpcSecGssProc.Data, (uint)RpcSecGssProc.Create);
        Assert.Equal(4u, (uint)RpcSecGssProc.GetMic);
        Assert.Equal(5u, (uint)RpcSecGssProc.Wrap);
#pragma warning restore CS0618
    }

    [Fact]
    public void NegotiateGssMechanism_MicOperationsFailClosed()
    {
        // NegotiateAuthentication cannot bind a verifier to data; accepting one would be dishonest.
        using var mechanism = new NegotiateGssMechanism();

        Assert.Throws<NfsException>(() => mechanism.GetMic([1, 2, 3]));
        Assert.Throws<NfsException>(() => mechanism.VerifyMic([1, 2, 3], [4, 5, 6]));
        Assert.Throws<NfsException>(() => mechanism.GetMic([1, 2, 3], 0));
        Assert.Throws<NfsException>(() => mechanism.VerifyMic([1, 2, 3], [4, 5, 6], 0));
        Assert.Throws<NfsException>(() => mechanism.Wrap([1, 2, 3]));
        Assert.Throws<NfsException>(() => mechanism.Unwrap([4, 5, 6]));
    }

    [Fact]
    public void InstallContext_AcceptsServerSelectedSequenceWindowAboveLocalDefault()
    {
        // RFC 2203 does not cap seq_window at 64; a peer may negotiate 128 or more.
        var session = new RpcSecGssSession(new NfsClientOptions
        {
            GssMechanism = new FakeGssMechanism(),
            GssService = RpcSecGssService.Integrity,
        });

        session.InstallContext(new RpcSecGssContext
        {
            ContextHandle = ContextHandle,
            SeqWindowSize = 128,
            SeqWindow = new byte[8],
            Service = RpcSecGssService.Integrity,
            Mechanism = new FakeGssMechanism(),
        });

        Assert.True(session.IsEstablished);
        Assert.Equal(1u, session.BeginDataCall(Xid, 100003, 3, 1).SeqNum);
    }

    [Theory]
    [InlineData(2u, 8, 2)]
    [InlineData(8u, 2, 2)]
    public async Task CallSlots_RespectNegotiatedAndLocalOutstandingLimits(
        uint sequenceWindow,
        int localLimit,
        int expectedLimit)
    {
        var mechanism = new FakeGssMechanism();
        var options = new NfsClientOptions
        {
            GssMechanism = mechanism,
            GssService = RpcSecGssService.Integrity,
            MaxOutstandingRpcCallsPerConnection = localLimit,
        };
        var session = new RpcSecGssSession(options);
        session.InstallContext(new RpcSecGssContext
        {
            ContextHandle = ContextHandle,
            SeqWindowSize = sequenceWindow,
            SeqWindow = new byte[8],
            Service = RpcSecGssService.Integrity,
            Mechanism = mechanism,
        });

        for (var i = 0; i < expectedLimit; i++)
            await session.AcquireCallSlotAsync(CancellationToken.None);

        var waiting = session.AcquireCallSlotAsync(CancellationToken.None);
        Assert.False(waiting.IsCompleted);

        session.ReleaseCallSlot();
        await waiting;
        for (var i = 0; i < expectedLimit; i++)
            session.ReleaseCallSlot();
    }

    [Theory]
    [InlineData(13u)]
    [InlineData(14u)]
    public async Task RejectedContext_FailsClosedAndRequiresANewClient(uint authStatus)
    {
        var mechanism = new FakeGssMechanism();
        var session = CreateEstablishedSession(mechanism);
        var oldGeneration = session.ContextGeneration;

        session.RejectContext(authStatus);

        Assert.False(session.IsEstablished);
        Assert.Equal(1, mechanism.DisposeCount);
        Assert.True(session.ContextGeneration > oldGeneration);
        var exception = await Assert.ThrowsAsync<NfsException>(
            () => session.AcquireCallSlotAsync(CancellationToken.None));
        Assert.Equal(authStatus, exception.RpcAuthStatus);
        Assert.Contains("establish a new NFS client", exception.Message);
        Assert.Throws<NfsException>(() => session.BeginDataCall(Xid, 100003, 3, 1));
    }

    [Fact]
    public async Task RpcClient_InvalidatesRejectedGssContextWithoutReplaying()
    {
        var mechanism = new FakeGssMechanism();
        var options = new NfsClientOptions
        {
            GssMechanism = mechanism,
            GssService = RpcSecGssService.None,
            MaxOutstandingRpcCallsPerConnection = 2,
            MaxRetries = 0,
        };
        var session = new RpcSecGssSession(options);
        var stream = new GssMultiplexingStream(sequenceWindow: 2) { RejectAuthStatus = 14 };
        await using var rpc = new RpcClient(stream, options, session);
        await session.EstablishAsync("server.example", rpc, CancellationToken.None);

        var rejectedCall = rpc.CallAsync(100003, 3, 1, UIntBytes(303), CancellationToken.None);
        await stream.WaitForFirstDataCallAsync();
        var rejection = await Assert.ThrowsAsync<NfsException>(() => rejectedCall);

        Assert.Equal(14u, rejection.RpcAuthStatus);
        Assert.Contains("auth_stat=14", rejection.Message);
        Assert.False(session.IsEstablished);
        var sendsBeforeRetry = stream.DataCallCount;
        var nextCall = await Assert.ThrowsAsync<NfsException>(
            () => rpc.CallAsync(100003, 3, 1, UIntBytes(404), CancellationToken.None));
        Assert.Equal(14u, nextCall.RpcAuthStatus);
        Assert.Equal(sendsBeforeRetry, stream.DataCallCount);
    }

    [Fact]
    public async Task RpcClient_UsesAuthSysForMountdEvenWhenNfsGssContextIsEstablished()
    {
        var mechanism = new FakeGssMechanism();
        var options = new NfsClientOptions
        {
            GssMechanism = mechanism,
            GssService = RpcSecGssService.None,
            MaxRetries = 0,
        };
        var session = CreateEstablishedSession(mechanism, RpcSecGssService.None);
        await using var stream = new MemoryStream();
        await using var rpc = new RpcClient(stream, options, session);
        await using var mountd = new RpcFixtureServer(1, call =>
            RpcFixtureServer.AcceptedReply(call.Xid, RpcFixtureServer.Success, writer => writer.UInt(1)));

        var result = await rpc.CallWithOwnedConnectionAsync(
            mountd.Port,
            NfsRpcConstants.ProgMount,
            NfsRpcConstants.VerMount,
            NfsRpcConstants.MountUmnt,
            [],
            CancellationToken.None);

        Assert.Equal(1u, result.UInt());
        await mountd.WaitForRequestsAsync();
    }

    [Fact]
    public async Task RpcClient_UsesAuthSysBeforeGssContextEstablishment()
    {
        var options = new NfsClientOptions
        {
            GssMechanism = new FakeGssMechanism(),
            GssService = RpcSecGssService.None,
            MaxRetries = 0,
        };
        var session = new RpcSecGssSession(options);
        var reply = new XdrWriter();
        reply.UInt(1); // XID
        reply.UInt(1); // REPLY
        reply.UInt(0); // MSG_ACCEPTED
        reply.UInt((uint)RpcSecGssFlavor.None);
        reply.Opaque([]);
        reply.UInt(0); // SUCCESS
        reply.UInt(123); // procedure result
        var stream = new ContextReplyStream(reply.ToArray());
        await using var rpc = new RpcClient(stream, options, session);

        var result = await rpc.CallAsync(100000, 2, 3, [], CancellationToken.None);

        Assert.Equal(123u, result.UInt());
        Assert.False(session.RequiresGss);
        var call = ReadCallFrames(stream.Written).Single();
        for (var i = 0; i < 6; i++)
            call.UInt();
        Assert.Equal((uint)RpcSecGssFlavor.Sys, call.UInt());
    }

    [Fact]
    public async Task RpcClient_MatchesOutOfOrderGssRepliesToTheirAttemptRecords()
    {
        var mechanism = new FakeGssMechanism();
        var options = new NfsClientOptions
        {
            GssMechanism = mechanism,
            GssService = RpcSecGssService.None,
            MaxOutstandingRpcCallsPerConnection = 2,
            MaxRetries = 0,
        };
        var session = new RpcSecGssSession(options);
        var stream = new GssMultiplexingStream(sequenceWindow: 2);
        await using var rpc = new RpcClient(stream, options, session);
        await session.EstablishAsync("server.example", rpc, CancellationToken.None);

        var first = rpc.CallAsync(100003, 3, 1, UIntBytes(101), CancellationToken.None);
        var second = rpc.CallAsync(100003, 3, 1, UIntBytes(202), CancellationToken.None);
        await stream.WaitForDataCallsAsync(2);
        await stream.ReplyInReverseOrderAsync();

        Assert.Equal(101u, (await first).UInt());
        Assert.Equal(202u, (await second).UInt());
        Assert.Equal(new uint[] { 1, 2 }, stream.SequenceNumbers);
        Assert.Equal(2, rpc.PendingCallHighWaterMarkForTesting);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RpcClient_RetryDropsLateReplyAndVerifiesRetrySequence(bool useOldVerifier)
    {
        using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var mechanism = new FakeGssMechanism();
        var options = new NfsClientOptions
        {
            GssMechanism = mechanism, GssService = RpcSecGssService.None,
            MaxRetries = 1, RetryDelay = TimeSpan.Zero, UsePrivilegedSourcePort = false,
        };
        var session = CreateEstablishedSession(mechanism, RpcSecGssService.None);
        await using var rpc = new RpcClient(new RpcTransport(IPAddress.Loopback, options), options,
            new NfsRetryPolicy(options), session, []);
        await rpc.ConnectAsync(((IPEndPoint)listener.LocalEndpoint).Port, cancellation.Token);

        var peer = ServeAsync(listener, useOldVerifier, cancellation.Token);

        var call = rpc.CallAsync(100003, 3, 1, UIntBytes(42), cancellation.Token);
        if (useOldVerifier)
        {
            var exception = await Assert.ThrowsAsync<NfsException>(() => call);
            Assert.Contains("sequence number MIC mismatch", exception.Message);
            Assert.False(session.IsEstablished);
        }
        else
            Assert.Equal(222u, (await call).UInt());

        var (first, retry) = await peer;
        Assert.NotEqual(first.xid, retry.xid);
        Assert.Equal(first.sequence + 1, retry.sequence);

        static async Task<((uint xid, uint sequence), (uint xid, uint sequence))> ServeAsync(
            TcpListener peerListener, bool oldVerifier, CancellationToken token)
        {
            (uint xid, uint sequence) firstAttempt;
            using (var firstSocket = await peerListener.AcceptSocketAsync(token))
            await using (var firstStream = new NetworkStream(firstSocket, ownsSocket: false))
                firstAttempt = ReadAttempt(await RpcRecordStream.ReceiveAsync(firstStream, token));

            using var retrySocket = await peerListener.AcceptSocketAsync(token);
            await using var retryStream = new NetworkStream(retrySocket, ownsSocket: false);
            var retryAttempt = ReadAttempt(await RpcRecordStream.ReceiveAsync(retryStream, token));
            // A delayed first reply must not complete the waiter on the replacement connection.
            await RpcTransport.SendRecordAsync(retryStream, Reply(firstAttempt.xid, firstAttempt.sequence, 111), token);
            await RpcTransport.SendRecordAsync(retryStream,
                Reply(retryAttempt.xid, oldVerifier ? firstAttempt.sequence : retryAttempt.sequence, 222), token);
            return (firstAttempt, retryAttempt);
        }

        static (uint xid, uint sequence) ReadAttempt(byte[] request)
        {
            var reader = new XdrReader(request);
            var xid = reader.UInt();
            for (var i = 0; i < 5; i++) reader.UInt();
            Assert.Equal((uint)RpcSecGssFlavor.Gss, reader.UInt());
            var credential = new XdrReader(reader.Opaque());
            credential.UInt();
            Assert.Equal((uint)RpcSecGssProc.Data, credential.UInt());
            return (xid, credential.UInt());
        }

        static byte[] Reply(uint xid, uint sequence, uint value)
        {
            var reply = new XdrWriter();
            reply.UInt(xid);
            reply.UInt(1);
            reply.UInt(0);
            reply.UInt((uint)RpcSecGssFlavor.Gss);
            reply.Opaque(FakeGssMechanism.Mac(UIntBytes(sequence), 0));
            reply.UInt(0);
            reply.UInt(value);
            return reply.ToArray();
        }
    }

    [Fact]
    public void NoOpMechanism_HasDeterministicFixtureMicButNoSecurityCapability()
    {
        var mechanism = new NoOpGssMechanism();
        Assert.NotEmpty(mechanism.GetMic([1, 2, 3]));
        Assert.False(RpcSecGssMechanism.ProvidesCryptographicProtection(mechanism));
    }

    [Fact]
    public void DecodeAccepted_PreservesVerifierOnAcceptFailures()
    {
        // RFC 2203 still supplies the reply verifier on accepted RPC errors.
        var fixture = new XdrWriter();
        fixture.UInt(0x20);
        fixture.UInt(1);
        fixture.UInt(0);
        fixture.UInt((uint)RpcSecGssFlavor.Gss);
        fixture.Opaque([0xAA, 0xBB]);
        fixture.UInt(4); // GARBAGE_ARGS

        var reply = RpcReplyParser.DecodeAccepted(fixture.ToArray(), 0x20);

        Assert.False(reply.IsSuccess);
        Assert.Equal(4u, reply.AcceptStatus);
        Assert.Equal((uint)RpcSecGssFlavor.Gss, reply.VerifierFlavor);
        Assert.Equal(new byte[] { 0xAA, 0xBB }, reply.Verifier);
        Assert.Contains("garbage arguments", reply.AcceptFailureMessage);

        Assert.Throws<NfsException>(() => RpcReplyParser.ThrowIfAcceptFailed(reply));
    }

    [Fact]
    public void VerifyReply_RejectsVerifierEvenWhenAcceptStatIsNotSuccess()
    {
        var session = CreateEstablishedSession(new FakeGssMechanism());
        var record = session.BeginDataCall(Xid, 100003, 3, 1);
        var mic = FakeGssMechanism.Mac(record.SeqNumNetworkOrder(), record.Qop);
        mic[0] ^= 0x01;

        var fixture = new XdrWriter();
        fixture.UInt(Xid);
        fixture.UInt(1);
        fixture.UInt(0);
        fixture.UInt((uint)RpcSecGssFlavor.Gss);
        fixture.Opaque(mic);
        fixture.UInt(4); // GARBAGE_ARGS
        var reply = RpcReplyParser.DecodeAccepted(fixture.ToArray(), Xid);

        var ex = Assert.Throws<NfsException>(() => session.VerifyReply(reply, record));
        Assert.Contains("sequence number MIC mismatch", ex.Message);
    }

    [Theory]
    [InlineData(3u)]
    [InlineData(4u)]
    public async Task EstablishAsync_SendsRfc2203InitAndVerifiesSeqWindowMic(uint version)
    {
        var mechanism = new FakeGssMechanism();
        var seqWindow = 16u;
        var stream = new ContextReplyStream(ContextReply(
            xid: 1,
            verifierFlavor: (uint)RpcSecGssFlavor.Gss,
            verifier: FakeGssMechanism.Mac(UIntBytes(seqWindow), 0),
            handle: ContextHandle,
            majorStatus: 0,
            minorStatus: 0,
            seqWindow,
            token: []));
        var options = new NfsClientOptions
        {
            GssMechanism = mechanism,
            GssService = RpcSecGssService.None,
        };
        await using var rpc = new RpcClient(stream, options);
        var session = new RpcSecGssSession(options, version);

        await session.EstablishAsync("server.example", rpc, CancellationToken.None);

        Assert.True(session.IsEstablished);
        Assert.Equal(RpcSecGssService.None, mechanism.ServiceAtInitiation);
        Assert.Equal(1u, session.BeginDataCall(2, 100003, version, 0).SeqNum);
        var call = ReadCallFrames(stream.Written).Single();
        Assert.Equal(1u, call.UInt()); // XID
        Assert.Equal(0u, call.UInt()); // CALL
        Assert.Equal(2u, call.UInt()); // RPC version
        Assert.Equal(100003u, call.UInt());
        Assert.Equal(version, call.UInt());
        Assert.Equal(0u, call.UInt());
        Assert.Equal((uint)RpcSecGssFlavor.Gss, call.UInt());
        var credential = new XdrReader(call.Opaque());
        Assert.Equal(RpcSecGssConstants.Version, credential.UInt());
        Assert.Equal((uint)RpcSecGssProc.Init, credential.UInt());
        Assert.Equal(0u, credential.UInt());
        Assert.Equal((uint)RpcSecGssService.None, credential.UInt());
        Assert.Empty(credential.Opaque());
        Assert.Equal(0, credential.Remaining);
        Assert.Equal((uint)RpcSecGssFlavor.None, call.UInt());
        Assert.Empty(call.Opaque());
        Assert.Equal(new byte[] { 0x01 }, call.Opaque());
        Assert.Equal(0, call.Remaining);
    }

    [Theory]
    [InlineData(3u)]
    [InlineData(4u)]
    public async Task EstablishAsync_ContinuesWithReturnedHandleAndToken(uint version)
    {
        var mechanism = new FakeGssMechanism
        {
            IsEstablished = false,
            EstablishOnContinueCall = 2,
            RequireEstablishedForVerification = true,
        };
        var seqWindow = 32u;
        var stream = new ContextReplyStream(
            ContextReply(
                xid: 1,
                verifierFlavor: (uint)RpcSecGssFlavor.None,
                verifier: [],
                handle: ContextHandle,
                majorStatus: 1,
                minorStatus: 0,
                seqWindow,
                token: [0xA1]),
            ContextReply(
                xid: 2,
                verifierFlavor: (uint)RpcSecGssFlavor.Gss,
                verifier: FakeGssMechanism.Mac(UIntBytes(seqWindow), 0),
                handle: ContextHandle,
                majorStatus: 0,
                minorStatus: 0,
                seqWindow,
                token: []));
        var options = new NfsClientOptions
        {
            GssMechanism = mechanism,
            GssService = RpcSecGssService.None,
            CommandTimeout = TimeSpan.FromSeconds(2),
        };
        await using var rpc = new RpcClient(stream, options);
        var session = new RpcSecGssSession(options, version);

        await session.EstablishAsync("server.example", rpc, CancellationToken.None);

        Assert.Equal(new byte[] { 0xA1 }, mechanism.ServerTokens[0]);
        Assert.Empty(mechanism.ServerTokens[1]);
        var calls = ReadCallFrames(stream.Written);
        Assert.Equal(2, calls.Count);
        for (var i = 0; i < 4; i++)
            calls[0].UInt();
        Assert.Equal(version, calls[0].UInt());
        var continuation = calls[1];
        Assert.Equal(2u, continuation.UInt()); // XID
        Assert.Equal(0u, continuation.UInt()); // CALL
        Assert.Equal(2u, continuation.UInt()); // RPC version
        Assert.Equal(100003u, continuation.UInt());
        Assert.Equal(version, continuation.UInt());
        Assert.Equal(0u, continuation.UInt()); // NULLPROC
        Assert.Equal((uint)RpcSecGssFlavor.Gss, continuation.UInt());
        var credential = new XdrReader(continuation.Opaque());
        Assert.Equal(RpcSecGssConstants.Version, credential.UInt());
        Assert.Equal((uint)RpcSecGssProc.ContinueInit, credential.UInt());
        Assert.Equal(0u, credential.UInt());
        Assert.Equal((uint)RpcSecGssService.None, credential.UInt());
        Assert.Equal(ContextHandle, credential.Opaque());
        Assert.Equal(0, credential.Remaining);
        Assert.Equal((uint)RpcSecGssFlavor.None, continuation.UInt());
        Assert.Empty(continuation.Opaque());
        Assert.Equal(new byte[] { 0x02 }, continuation.Opaque());
    }

    [Fact]
    public async Task EstablishAsync_DisposesMechanismWhenFinalVerifierIsInvalid()
    {
        var mechanism = new FakeGssMechanism();
        var stream = new ContextReplyStream(ContextReply(
            xid: 1,
            verifierFlavor: (uint)RpcSecGssFlavor.Gss,
            verifier: [0xFF],
            handle: ContextHandle,
            majorStatus: 0,
            minorStatus: 0,
            seqWindow: 16,
            token: []));
        var options = new NfsClientOptions
        {
            GssMechanism = mechanism,
            GssService = RpcSecGssService.None,
        };
        await using var rpc = new RpcClient(stream, options);
        var session = new RpcSecGssSession(options);

        var exception = await Assert.ThrowsAsync<NfsException>(
            () => session.EstablishAsync("server.example", rpc, CancellationToken.None));

        Assert.Contains("MIC mismatch", exception.Message);
        Assert.True(mechanism.Disposed);
        Assert.False(session.IsEstablished);
    }

    [Fact]
    public async Task EstablishAsync_RedactsMechanismFailureAndDisposesContext()
    {
        var mechanism = new FakeGssMechanism
        {
            VerificationException = new InvalidOperationException("secret-token-and-mic"),
        };
        Span<byte> seqWindowBytes = stackalloc byte[sizeof(uint)];
        BinaryPrimitives.WriteUInt32BigEndian(seqWindowBytes, 16);
        var stream = new ContextReplyStream(ContextReply(
            xid: 1,
            verifierFlavor: (uint)RpcSecGssFlavor.Gss,
            verifier: FakeGssMechanism.Mac(seqWindowBytes.ToArray(), RpcSecGssConstants.DefaultQop),
            handle: ContextHandle,
            majorStatus: 0,
            minorStatus: 0,
            seqWindow: 16,
            token: []));
        var options = new NfsClientOptions
        {
            GssMechanism = mechanism,
            GssService = RpcSecGssService.None,
        };
        await using var rpc = new RpcClient(stream, options);
        var session = new RpcSecGssSession(options);

        var exception = await Assert.ThrowsAsync<NfsException>(
            () => session.EstablishAsync("server.example", rpc, CancellationToken.None));

        Assert.Null(exception.InnerException);
        Assert.DoesNotContain("secret-token-and-mic", exception.ToString());
        Assert.True(mechanism.Disposed);
        Assert.False(session.IsEstablished);
    }

    [Fact]
    public async Task EstablishAsync_RejectsMissingFinalVerifierAndEmptyContextHandle()
    {
        var missingVerifierMechanism = new FakeGssMechanism();
        var missingVerifierStream = new ContextReplyStream(ContextReply(
            xid: 1,
            verifierFlavor: (uint)RpcSecGssFlavor.None,
            verifier: [],
            handle: ContextHandle,
            majorStatus: 0,
            minorStatus: 0,
            seqWindow: 16,
            token: []));
        var missingVerifierOptions = new NfsClientOptions
        {
            GssMechanism = missingVerifierMechanism,
            GssService = RpcSecGssService.None,
        };
        await using (var rpc = new RpcClient(missingVerifierStream, missingVerifierOptions))
        {
            var session = new RpcSecGssSession(missingVerifierOptions);
            var exception = await Assert.ThrowsAsync<NfsException>(
                () => session.EstablishAsync("server.example", rpc, CancellationToken.None));
            Assert.Contains("expected flavor RPCSEC_GSS", exception.Message);
            Assert.False(session.IsEstablished);
        }
        Assert.True(missingVerifierMechanism.Disposed);

        var emptyHandleMechanism = new FakeGssMechanism();
        var emptyHandleStream = new ContextReplyStream(ContextReply(
            xid: 1,
            verifierFlavor: (uint)RpcSecGssFlavor.Gss,
            verifier: FakeGssMechanism.Mac(UIntBytes(16), 0),
            handle: [],
            majorStatus: 0,
            minorStatus: 0,
            seqWindow: 16,
            token: []));
        var emptyHandleOptions = new NfsClientOptions
        {
            GssMechanism = emptyHandleMechanism,
            GssService = RpcSecGssService.None,
        };
        await using (var rpc = new RpcClient(emptyHandleStream, emptyHandleOptions))
        {
            var session = new RpcSecGssSession(emptyHandleOptions);
            var exception = await Assert.ThrowsAsync<NfsException>(
                () => session.EstablishAsync("server.example", rpc, CancellationToken.None));
            Assert.Contains("empty context handle", exception.Message);
            Assert.False(session.IsEstablished);
        }
        Assert.True(emptyHandleMechanism.Disposed);
    }

    [Fact]
    public async Task EstablishAsync_RejectsNonNullContinuationVerifier()
    {
        var mechanism = new FakeGssMechanism { IsEstablished = false };
        var stream = new ContextReplyStream(ContextReply(
            xid: 1,
            verifierFlavor: (uint)RpcSecGssFlavor.Gss,
            verifier: [0xAA],
            handle: ContextHandle,
            majorStatus: 1,
            minorStatus: 0,
            seqWindow: 16,
            token: [0xA1]));
        var options = new NfsClientOptions
        {
            GssMechanism = mechanism,
            GssService = RpcSecGssService.None,
        };
        await using var rpc = new RpcClient(stream, options);
        var session = new RpcSecGssSession(options);

        var exception = await Assert.ThrowsAsync<NfsException>(
            () => session.EstablishAsync("server.example", rpc, CancellationToken.None));

        Assert.Contains("empty AUTH_NONE verifier", exception.Message);
        Assert.True(mechanism.Disposed);
        Assert.False(session.IsEstablished);
    }

    private static RpcSecGssCallRecord NewRecord(uint seqNum = 1) =>
        new(
            xid: Xid,
            seqNum: seqNum,
            service: RpcSecGssService.Integrity,
            qop: 0,
            contextGeneration: 1,
            program: 100003,
            version: 3,
            procedure: 1,
            gssProc: RpcSecGssProc.Data,
            contextHandle: ContextHandle);

    private static RpcSecGssContext NewContext(IRpcSecGssMechanism mechanism, RpcSecGssService service) =>
        new()
        {
            ContextHandle = ContextHandle,
            SeqWindowSize = 16,
            SeqWindow = new byte[8],
            Service = service,
            Mechanism = mechanism,
        };

    private static RpcSecGssSession CreateEstablishedSession(
        FakeGssMechanism mechanism,
        RpcSecGssService service = RpcSecGssService.Integrity,
        uint version = 3)
    {
        var options = new NfsClientOptions
        {
            GssMechanism = mechanism,
            GssService = service,
        };
        var session = new RpcSecGssSession(options, version);
        session.InstallContext(NewContext(mechanism, service));
        return session;
    }

    private static RpcReply ParseAcceptedReply(
        RpcSecGssCallRecord record,
        byte[] verifier,
        uint verifierFlavor = (uint)RpcSecGssFlavor.Gss,
        byte[]? body = null)
    {
        var fixture = new XdrWriter();
        fixture.UInt(record.Xid);
        fixture.UInt(1); // REPLY
        fixture.UInt(0); // MSG_ACCEPTED
        fixture.UInt(verifierFlavor);
        fixture.Opaque(verifier);
        fixture.UInt(0); // SUCCESS
        if (body is not null)
            fixture.Raw(body);
        return RpcReplyParser.DecodeAccepted(fixture.ToArray(), record.Xid);
    }

    [Fact]
    public async Task PrivateV42AuthenticatesBeforeOpeningAndDestroysNfsBeforeGss()
    {
        var mechanism = new FakeGssMechanism();
        var options = PrivateV42Options(mechanism);
        var sessionId = new byte[16];
        const uint window = 16;
        using var stream = new ContextReplyStream(
            ContextReply(1, (uint)RpcSecGssFlavor.Gss, FakeGssMechanism.Mac(UIntBytes(window), 0),
                ContextHandle, 0, 0, window, []),
            Secured(2, "ExchangeId", (42u, w =>
            {
                w.ULong(7); w.UInt(1); w.UInt(0x10000); w.UInt(0);
                w.ULong(0); w.Opaque([]); w.Opaque([]); w.UInt(0);
            })),
            Secured(3, "CreateSession", (43u, w =>
            {
                w.FixedBytes(sessionId); w.UInt(1); w.UInt(0);
                for (var channel = 0; channel < 2; channel++)
                    foreach (var word in new uint[] { 0, 65536, 65536, 4096, 16, 1, 0 })
                        w.UInt(word);
            })),
            Secured(4, "fresh-client", (53u, w =>
            {
                w.FixedBytes(sessionId);
                foreach (var word in new uint[] { 1, 0, 0, 0, 0 })
                    w.UInt(word);
            }), (58u, _ => { })),
            Secured(5, "DestroySession", (44u, _ => { })),
            Secured(6, "DestroyClientId", (57u, _ => { })),
            Secured(7, null));

        var session = await NfsV42AuthenticatedSession.OpenAsync("server.example", stream, options, CancellationToken.None);
        await session.DisposeAsync();
        await session.DisposeAsync();
        Assert.True(mechanism.Disposed);

        var frames = ReadCallFrames(stream.Written);
        Assert.Equal(7, frames.Count);
        uint[] firstOps = [0, 42, 43, 53, 44, 57, 0];
        for (var i = 0; i < frames.Count; i++)
        {
            var call = frames[i];
            Assert.Equal((uint)i + 1, call.UInt());
            Assert.Equal(0u, call.UInt());
            Assert.Equal(2u, call.UInt());
            Assert.Equal(100003u, call.UInt());
            Assert.Equal(4u, call.UInt());
            Assert.Equal(i is 0 or 6 ? 0u : 1u, call.UInt());
            Assert.Equal((uint)RpcSecGssFlavor.Gss, call.UInt());
            var credential = new XdrReader(call.Opaque());
            Assert.Equal(1u, credential.UInt());
            Assert.Equal((uint)(i == 0 ? RpcSecGssProc.Init : i == 6 ? RpcSecGssProc.Destroy : RpcSecGssProc.Data),
                credential.UInt());
            call.UInt(); call.SkipOpaque();
            if (i is > 0 and < 6)
            {
                call.Str();
                Assert.Equal(2u, call.UInt());
                Assert.InRange(call.UInt(), 1u, 2u);
                Assert.Equal(firstOps[i], call.UInt());
            }
        }

        static byte[] Secured(uint xid, string? tag, params (uint Number, Action<XdrWriter> Encode)[] ops)
        {
            var writer = new XdrWriter();
            writer.UInt(xid); writer.UInt(1); writer.UInt(0);
            writer.UInt((uint)RpcSecGssFlavor.Gss);
            writer.Opaque(FakeGssMechanism.Mac(UIntBytes(xid - 1), 0));
            writer.UInt(0);
            if (tag is not null)
            {
                writer.UInt(0);
                writer.Str(tag.PadRight((tag.Length + 3) & ~3));
                writer.UInt((uint)ops.Length);
                foreach (var op in ops)
                {
                    writer.UInt(op.Number); writer.UInt(0); op.Encode(writer);
                }
            }
            return writer.ToArray();
        }
    }

    [Fact]
    public async Task PrivateV42FailedGssSetupSendsNoNfsOperations()
    {
        var mechanism = new FakeGssMechanism();
        using var stream = new ContextReplyStream(ContextReply(1, (uint)RpcSecGssFlavor.Gss,
            [0x11], ContextHandle, 0, 0, 16, []));
        await Assert.ThrowsAnyAsync<NfsException>(() => NfsV42AuthenticatedSession.OpenAsync(
            "server.example", stream, PrivateV42Options(mechanism), CancellationToken.None));
        Assert.Single(ReadCallFrames(stream.Written));
        Assert.True(mechanism.Disposed);
    }

    private static NfsClientOptions PrivateV42Options(FakeGssMechanism mechanism) =>
        new()
        {
            EnableExperimentalNfsV42 = true,
            PortmapPort = 0,
            GssMechanism = mechanism,
            GssService = RpcSecGssService.None,
            CommandTimeout = TimeSpan.FromSeconds(2)
        };

    private static byte[] ContextReply(
        uint xid,
        uint verifierFlavor,
        byte[] verifier,
        byte[] handle,
        uint majorStatus,
        uint minorStatus,
        uint seqWindow,
        byte[] token)
    {
        var reply = new XdrWriter();
        reply.UInt(xid);
        reply.UInt(1); // REPLY
        reply.UInt(0); // MSG_ACCEPTED
        reply.UInt(verifierFlavor);
        reply.Opaque(verifier);
        reply.UInt(0); // SUCCESS
        reply.Opaque(handle);
        reply.UInt(majorStatus);
        reply.UInt(minorStatus);
        reply.UInt(seqWindow);
        reply.Opaque(token);
        return reply.ToArray();
    }

    private static byte[] UIntBytes(uint value)
    {
        var bytes = new byte[sizeof(uint)];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, value);
        return bytes;
    }

    private static byte[] Frame(byte[] message)
    {
        var framed = new byte[sizeof(uint) + message.Length];
        BinaryPrimitives.WriteUInt32BigEndian(framed.AsSpan(0, sizeof(uint)), 0x8000_0000u | (uint)message.Length);
        message.CopyTo(framed, sizeof(uint));
        return framed;
    }

    private static List<XdrReader> ReadCallFrames(byte[] framed)
    {
        var calls = new List<XdrReader>();
        var offset = 0;
        while (offset < framed.Length)
        {
            var marker = BinaryPrimitives.ReadUInt32BigEndian(framed.AsSpan(offset, sizeof(uint)));
            var length = (int)(marker & 0x7FFF_FFFF);
            calls.Add(new XdrReader(framed.AsSpan(offset + sizeof(uint), length).ToArray()));
            offset += sizeof(uint) + length;
        }

        return calls;
    }

    /// <summary>Captures formatted logs and exception chains for security redaction assertions.</summary>
    private sealed class SecurityTestLogger : ILogger
    {
        public List<string> Messages { get; } = [];
        public Action<string>? OnMessage { get; init; }
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            var message = formatter(state, exception) + exception;
            Messages.Add(message);
            OnMessage?.Invoke(message);
        }
    }

    /// <summary>Legacy extension fixture that counts MIC dispatch without a QOP-aware contract.</summary>
    private sealed class LegacyGssMechanism : IRpcSecGssMechanism
    {
        public int OperationCount { get; private set; }
        public byte[] MechanismOid => [];
        public bool IsEstablished => true;
        public uint MaxMessageSize => 1024;
        public uint NextSeqNum { get; set; }
        public RpcSecGssService NegotiatedService { get; set; }
        public Task<byte[]> InitiateContextAsync(string targetName, GssCredentials? credentials, CancellationToken ct) =>
            Task.FromResult(Array.Empty<byte>());
        public Task<byte[]> ContinueContextAsync(byte[] serverToken, CancellationToken ct) =>
            Task.FromResult(Array.Empty<byte>());
        public byte[] GetMic(byte[] data) { OperationCount++; return [2]; }
        public bool VerifyMic(byte[] data, byte[] mic) { OperationCount++; return true; }
        public byte[] Wrap(byte[] data) => data;
        public byte[] Unwrap(byte[] wrappedData) => wrappedData;
        public void Dispose() { }
    }

    private sealed class ContextReplyStream(params byte[][] replies) : Stream
    {
        private readonly MemoryStream _writes = new();
        private readonly System.Threading.Channels.Channel<byte[]> _replies =
            System.Threading.Channels.Channel.CreateUnbounded<byte[]>();
        private byte[]? _currentReply;
        private int _currentOffset;
        private int _writeCount;

        internal byte[] Written => _writes.ToArray();
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override async Task FlushAsync(CancellationToken cancellationToken)
        {
            var index = Interlocked.Increment(ref _writeCount) - 1;
            if (index < replies.Length)
                await _replies.Writer.WriteAsync(Frame(replies[index]), cancellationToken);
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            while (_currentReply is null || _currentOffset == _currentReply.Length)
            {
                _currentReply = await _replies.Reader.ReadAsync(cancellationToken);
                _currentOffset = 0;
            }

            var count = Math.Min(buffer.Length, _currentReply.Length - _currentOffset);
            _currentReply.AsMemory(_currentOffset, count).CopyTo(buffer);
            _currentOffset += count;
            return count;
        }

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await _writes.WriteAsync(buffer, cancellationToken);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _replies.Writer.TryComplete();
                _writes.Dispose();
            }
            base.Dispose(disposing);
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => _writes.Write(buffer, offset, count);
    }

    private sealed class GssMultiplexingStream(uint sequenceWindow) : Stream
    {
        private readonly MemoryStream _writes = new();
        private readonly System.Threading.Channels.Channel<byte[]> _replies =
            System.Threading.Channels.Channel.CreateUnbounded<byte[]>();
        private readonly List<(uint Xid, uint SeqNum, uint Value)> _dataCalls = [];
        private readonly TaskCompletionSource _oneCall = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _twoCalls = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private byte[]? _currentReply;
        private int _currentOffset;
        private int _writtenOffset;

        internal uint[] SequenceNumbers
        {
            get
            {
                lock (_dataCalls)
                    return _dataCalls.Select(call => call.SeqNum).ToArray();
            }
        }

        internal uint? RejectAuthStatus { get; init; }
        internal int DataCallCount
        {
            get
            {
                lock (_dataCalls)
                    return _dataCalls.Count;
            }
        }

        internal Task WaitForFirstDataCallAsync() => _oneCall.Task.WaitAsync(TimeSpan.FromSeconds(5));

        internal Task WaitForDataCallsAsync(int count) =>
            count <= 2 ? _twoCalls.Task.WaitAsync(TimeSpan.FromSeconds(5)) : Task.FromException(new ArgumentOutOfRangeException(nameof(count)));

        internal async Task ReplyInReverseOrderAsync()
        {
            (uint Xid, uint SeqNum, uint Value)[] calls;
            lock (_dataCalls)
                calls = _dataCalls.AsEnumerable().Reverse().ToArray();
            foreach (var call in calls)
            {
                var reply = new XdrWriter();
                reply.UInt(call.Xid);
                reply.UInt(1);
                reply.UInt(0);
                reply.UInt((uint)RpcSecGssFlavor.Gss);
                reply.Opaque(FakeGssMechanism.Mac(UIntBytes(call.SeqNum), RpcSecGssConstants.DefaultQop));
                reply.UInt(0);
                reply.UInt(call.Value);
                await _replies.Writer.WriteAsync(Frame(reply.ToArray()));
            }
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }

        public override async Task FlushAsync(CancellationToken cancellationToken)
        {
            var bytes = _writes.ToArray();
            var marker = BinaryPrimitives.ReadUInt32BigEndian(bytes.AsSpan(_writtenOffset, sizeof(uint)));
            var length = (int)(marker & 0x7FFF_FFFF);
            var message = bytes.AsSpan(_writtenOffset + sizeof(uint), length).ToArray();
            _writtenOffset += sizeof(uint) + length;
            var call = new XdrReader(message);
            var xid = call.UInt();
            call.UInt(); // CALL
            call.UInt(); // RPC version
            call.UInt(); // program
            call.UInt(); // version
            call.UInt(); // procedure
            call.UInt(); // credential flavor
            var credential = new XdrReader(call.Opaque());
            credential.UInt();
            var gssProc = credential.UInt();

            if (gssProc == (uint)RpcSecGssProc.Init)
            {
                var response = new XdrWriter();
                response.UInt(xid);
                response.UInt(1);
                response.UInt(0);
                response.UInt((uint)RpcSecGssFlavor.Gss);
                response.Opaque(FakeGssMechanism.Mac(UIntBytes(sequenceWindow), RpcSecGssConstants.DefaultQop));
                response.UInt(0);
                response.Opaque(ContextHandle);
                response.UInt(0);
                response.UInt(0);
                response.UInt(sequenceWindow);
                response.Opaque([]);
                await _replies.Writer.WriteAsync(Frame(response.ToArray()), cancellationToken);
                return;
            }

            var seqNum = credential.UInt();
            credential.UInt(); // service
            credential.Opaque(); // context handle
            call.UInt(); // RPCSEC_GSS verifier flavor
            call.Opaque(); // RPCSEC_GSS header MIC
            var value = call.UInt();
            lock (_dataCalls)
            {
                _dataCalls.Add((xid, seqNum, value));
                _oneCall.TrySetResult();
                if (_dataCalls.Count >= 2)
                    _twoCalls.TrySetResult();
            }
            if (RejectAuthStatus is { } authStatus)
            {
                var denied = new XdrWriter();
                denied.UInt(xid);
                denied.UInt(1);
                denied.UInt(1); // MSG_DENIED
                denied.UInt(1); // AUTH_ERROR
                denied.UInt(authStatus);
                await _replies.Writer.WriteAsync(Frame(denied.ToArray()), cancellationToken);
            }
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            while (_currentReply is null || _currentOffset == _currentReply.Length)
            {
                _currentReply = await _replies.Reader.ReadAsync(cancellationToken);
                _currentOffset = 0;
            }

            var count = Math.Min(buffer.Length, _currentReply.Length - _currentOffset);
            _currentReply.AsMemory(_currentOffset, count).CopyTo(buffer);
            _currentOffset += count;
            return count;
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            _writes.WriteAsync(buffer, cancellationToken);

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _replies.Writer.TryComplete();
                _writes.Dispose();
            }
            base.Dispose(disposing);
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => _writes.Write(buffer, offset, count);
    }

    /// <summary>
    /// Deterministic fake GSS mechanism. The MIC is a function of both the data bytes and the QOP,
    /// so a no-op or QOP-blind verifier cannot accidentally pass negative fixtures.
    /// </summary>
    private sealed class FakeGssMechanism : IRpcSecGssMechanism, IRpcSecGssQopMechanism,
        IRpcSecGssMicResultMechanism,
        IRpcSecGssMechanismCapabilities, IRpcSecGssPrivacyMechanism
    {
        public byte[] MechanismOid { get; init; } = [0x2A];
        public bool IsEstablished { get; set; } = true;
        public int EstablishOnContinueCall { get; init; } = 1;
        public bool RequireEstablishedForVerification { get; init; }
        public bool Disposed { get; private set; }
        public int DisposeCount { get; private set; }
        public List<byte[]> ServerTokens { get; } = [];
        private int _continueCalls;
        public uint MaxMessageSize => 64 * 1024;
        public uint NextSeqNum { get; set; } = 1;
        public RpcSecGssService NegotiatedService { get; set; }
        public RpcSecGssService ServiceAtInitiation { get; private set; }
        public Exception? MicCapabilityException { get; init; }
        public Exception? ProtectionCapabilityException { get; init; }
        public bool ProvidesCryptographicProtection => ProtectionCapabilityException is { } failure ? throw failure : true;
        public bool CanComputeMic => MicCapabilityException is { } failure ? throw failure : true;
        public bool ReportConfidentiality { get; set; } = true;
        public bool ReportUnwrapConfidentiality { get; set; } = true;
        public Exception? MicException { get; init; }
        public Exception? DisposeException { get; init; }
        public Action? InitiationAction { get; init; }
        public Action? VerificationAction { get; init; }
        public uint ReportedQopOffset { get; set; }
        public uint ReportedMicQopOffset { get; set; }
        public Exception? VerificationException { get; set; }
        public bool ReturnDefaultMicResult { get; init; }

        public Task<byte[]> InitiateContextAsync(string targetName, GssCredentials? credentials, CancellationToken ct)
        {
            InitiationAction?.Invoke();
            ServiceAtInitiation = NegotiatedService;
            return Task.FromResult(new byte[] { 0x01 });
        }

        public Task<byte[]> ContinueContextAsync(byte[] serverToken, CancellationToken ct)
        {
            ServerTokens.Add((byte[])serverToken.Clone());
            if (Interlocked.Increment(ref _continueCalls) >= EstablishOnContinueCall)
                IsEstablished = true;
            return Task.FromResult(new byte[] { 0x02 });
        }

        public byte[] GetMic(byte[] data) => Mac(data, 0);
        public bool VerifyMic(byte[] data, byte[] mic) => VerifyMic(data, mic, 0);
        public byte[] Wrap(byte[] data) => data;
        public byte[] Unwrap(byte[] wrappedData) => wrappedData;
        public byte[] GetMic(byte[] data, uint qop)
        {
            if (MicException is not null)
                throw MicException;
            return Mac(data, qop);
        }
        public bool VerifyMic(byte[] data, byte[] mic, uint qop)
        {
            if (RequireEstablishedForVerification && !IsEstablished)
                throw new InvalidOperationException("The GSS context is not established.");
            return Mac(data, qop).AsSpan().SequenceEqual(mic);
        }
        public RpcSecGssMicVerificationResult VerifyMicWithResult(byte[] data, byte[] mic, uint qop)
        {
            VerificationAction?.Invoke();
            if (ReturnDefaultMicResult)
                return default;
            if (VerificationException is not null)
                throw VerificationException;
            var valid = VerifyMic(data, mic, qop);
            return new RpcSecGssMicVerificationResult(
                valid ? RpcSecGssMicVerificationStatus.Verified : RpcSecGssMicVerificationStatus.Invalid,
                qop + ReportedMicQopOffset);
        }
        public byte[] Wrap(byte[] data, uint qop) => data;
        public byte[] Unwrap(byte[] wrappedData, uint qop) => wrappedData;
        public RpcSecGssPrivacyResult WrapPrivacy(byte[] data, uint qop)
        {
            var checksum = Mac(data, qop);
            var wrapped = new byte[data.Length + checksum.Length];
            data.CopyTo(wrapped, 0);
            checksum.CopyTo(wrapped, data.Length);
            return new RpcSecGssPrivacyResult(wrapped, qop + ReportedQopOffset, ReportConfidentiality);
        }

        public RpcSecGssPrivacyResult UnwrapPrivacy(byte[] wrappedData, uint qop)
        {
            if (wrappedData.Length < 8)
                throw new NfsException("Invalid fake privacy token.");
            var data = wrappedData.AsSpan(0, wrappedData.Length - 8).ToArray();
            var checksum = wrappedData.AsSpan(wrappedData.Length - 8).ToArray();
            if (!VerifyMic(data, checksum, qop))
                throw new NfsException("Invalid fake privacy MIC.");
            return new RpcSecGssPrivacyResult(data, qop + ReportedQopOffset,
                ReportConfidentiality && ReportUnwrapConfidentiality);
        }
        public void Dispose()
        {
            Disposed = true;
            DisposeCount++;
            if (DisposeException is not null)
                throw DisposeException;
        }

        internal static byte[] Mac(byte[] data, uint qop)
        {
            // Simple keyed checksum: depends on every data byte and on the QOP.
            var mic = new byte[8];
            uint state = 0x811C_9DC5 ^ qop;
            foreach (var b in data)
            {
                state ^= b;
                state *= 0x0100_0193;
            }

            BinaryPrimitives.WriteUInt32BigEndian(mic.AsSpan(0, 4), state);
            BinaryPrimitives.WriteUInt32BigEndian(mic.AsSpan(4, 4), qop);
            return mic;
        }
    }
}
