using System.Net;
using System.Diagnostics;
using Microsoft.Extensions.Logging;
using NfsSharp.Protocol;

namespace NfsSharp.Client;

/// <summary>Issues ONC RPC CALLs and returns the decoded procedure result.</summary>
internal interface IRpcCallClient
{
    /// <summary>Send one RPC CALL and return the procedure result payload.</summary>
    Task<XdrReader> CallAsync(
        uint program,
        uint version,
        uint procedure,
        byte[] arguments,
        CancellationToken ct);
}

/// <summary>ONC RPC CALL/REPLY client multiplexing outstanding calls over one TCP connection.</summary>
internal sealed class RpcClient : IRpcCallClient, IAsyncDisposable
{
    private readonly RpcTransport _transport;
    private readonly NfsClientOptions _options;
    private readonly NfsRetryPolicy _retryPolicy;
    private readonly RpcSecGssSession _gssSession;
    private readonly byte[] _authSysBody;
    private readonly ILogger? _logger;
    private readonly SemaphoreSlim _gssMechanismLock;
    private readonly SemaphoreSlim _connectionStateLock = new(1, 1);
    private readonly CancellationTokenSource _stopSource = new();

    private RpcConnection? _activeConnection;
    private int _activePort;
    private int _xid;
    private int _stopping;

    private readonly record struct RpcCallReply(RpcReply Reply, XdrReader Body);

    internal RpcClient(
        RpcTransport transport,
        NfsClientOptions options,
        NfsRetryPolicy retryPolicy,
        RpcSecGssSession gssSession,
        byte[] authSysBody)
    {
        _transport = transport;
        _options = options;
        _retryPolicy = retryPolicy;
        _gssSession = gssSession;
        _gssMechanismLock = gssSession.MechanismLock;
        _authSysBody = authSysBody;
        _logger = options.Logger;
    }

    /// <summary>Wrap an already-connected stream instead of opening a socket.</summary>
    internal RpcClient(Stream stream, NfsClientOptions options)
        : this(stream, options, new RpcSecGssSession(options)) { }

    /// <summary>Wrap a stream with an explicit security session for deterministic protocol fixtures.</summary>
    internal RpcClient(Stream stream, NfsClientOptions options, RpcSecGssSession gssSession)
        : this(
            new RpcTransport(IPAddress.Loopback, options),
            options,
            new NfsRetryPolicy(options),
            gssSession,
            RpcAuthSysCredentials.Encode(options))
    {
        _activeConnection = new RpcConnection(
            stream,
            maxOutstandingCalls: options.MaxOutstandingRpcCallsPerConnection,
            logger: options.Logger,
            recordCompletionTimeout: options.CommandTimeout);
    }

    /// <summary>Connect to <paramref name="port"/> and install the connection as the active one.</summary>
    internal async Task ConnectAsync(int port, CancellationToken ct)
    {
        var connection = await _transport.OpenAsync(port, ct);
        // Publish the new generation atomically; dispose whatever it replaced afterwards.
        var previous = Interlocked.Exchange(ref _activeConnection, connection);
        _activePort = port;
        if (previous is not null)
            await previous.DisposeAsync();
    }

    /// <summary>Send one RPC CALL on the active connection and return the procedure result payload.</summary>
    public async Task<XdrReader> CallAsync(
        uint program,
        uint version,
        uint procedure,
        byte[] arguments,
        CancellationToken ct)
    {
        // Resolve a healthy connection up front so the first attempt never starts on a dead generation.
        var connection = await RequireHealthyConnectionAsync(ct);
        for (var attempt = 1; attempt <= _retryPolicy.MaxAttempts; attempt++)
        {
            try
            {
                return await CallOnceAsync(connection, program, version, procedure, arguments, ct);
            }
            catch (Exception ex) when (NfsRetryPolicy.IsTransient(ex) &&
                                       attempt < _retryPolicy.MaxAttempts &&
                                       NfsRetryPolicy.CanRetry(program, version, procedure) &&
                                       program == NfsRpcConstants.ProgNfs &&
                                       version == NfsRpcConstants.VerNfs)
            {
                // A failed CALL may leave the shared stream unusable; retry only
                // retry-safe NFSv3 procedures, and do so on a fresh connection.
                _logger?.LogWarning(
                    ex,
                    "RPC call failed transiently (attempt {Attempt}/{MaxAttempts}, prog={Program}, proc={Procedure})",
                    attempt,
                    _retryPolicy.MaxAttempts,
                    program,
                    procedure);
                // First retry-safe attempt after reconnect; non-idempotent procedures never replay.
                connection = await ReconnectAsync(connection, ct) ?? connection;
                await _retryPolicy.DelayAsync(ct);
            }
            catch (Exception ex) when (NfsRetryPolicy.IsTransient(ex) && attempt < _retryPolicy.MaxAttempts)
            {
                // Transient but not retry-safe: surface the failure rather than replaying a mutation.
                _logger?.LogWarning(
                    ex,
                    "RPC call failed transiently without automatic retry because the procedure is not retry-safe (prog={Program}, proc={Procedure})",
                    program,
                    procedure);
                throw;
            }
            catch (OperationCanceledException ex) when (!ct.IsCancellationRequested &&
                                                         !_stopSource.IsCancellationRequested &&
                                                         _options.CommandTimeout > TimeSpan.Zero)
            {
                // Command timeout (not caller/stop cancellation) is reported as a domain error.
                _logger?.LogError(
                    ex,
                    "RPC call timed out after {Timeout} (prog={Program}, proc={Procedure})",
                    _options.CommandTimeout,
                    program,
                    procedure);
                throw new NfsException($"RPC call timed out after {_options.CommandTimeout}.", ex);
            }
        }

        throw new NfsException("RPC call failed after all retry attempts.");
    }

    /// <summary>Run one RPC on a dedicated short-lived connection (portmap/MOUNT setup calls).</summary>
    internal async Task<XdrReader> CallWithOwnedConnectionAsync(
        int port,
        uint program,
        uint version,
        uint procedure,
        byte[] arguments,
        CancellationToken ct)
    {
        for (var attempt = 1; attempt <= _retryPolicy.MaxAttempts; attempt++)
        {
            // Each attempt owns a fresh short-lived connection; setup calls must not share the NFS stream.
            RpcConnection? connection = null;
            try
            {
                connection = await _transport.OpenAsync(port, ct);
                return await CallOnceAsync(connection, program, version, procedure, arguments, ct);
            }
            catch (Exception ex) when (NfsRetryPolicy.IsTransient(ex) &&
                                       attempt < _retryPolicy.MaxAttempts &&
                                       NfsRetryPolicy.CanRetry(program, version, procedure))
            {
                _logger?.LogWarning(
                    ex,
                    "RPC call failed transiently (attempt {Attempt}/{MaxAttempts}, prog={Program}, proc={Procedure})",
                    attempt,
                    _retryPolicy.MaxAttempts,
                    program,
                    procedure);
                await _retryPolicy.DelayAsync(ct);
            }
            catch (Exception ex) when (NfsRetryPolicy.IsTransient(ex) && attempt < _retryPolicy.MaxAttempts)
            {
                _logger?.LogWarning(
                    ex,
                    "RPC call failed transiently without automatic retry because the procedure is not retry-safe (prog={Program}, proc={Procedure})",
                    program,
                    procedure);
                throw;
            }
            catch (OperationCanceledException ex) when (!ct.IsCancellationRequested &&
                                                         !_stopSource.IsCancellationRequested &&
                                                         _options.CommandTimeout > TimeSpan.Zero)
            {
                _logger?.LogError(
                    ex,
                    "RPC call timed out after {Timeout} (prog={Program}, proc={Procedure})",
                    _options.CommandTimeout,
                    program,
                    procedure);
                throw new NfsException($"RPC call timed out after {_options.CommandTimeout}.", ex);
            }
            finally
            {
                // Always release the per-attempt connection, success or failure.
                if (connection is not null)
                    await connection.DisposeAsync();
            }
        }

        throw new NfsException("RPC call failed after all retry attempts.");
    }

    /// <summary>Send one RPC CALL without retries (for non-idempotent setup exchanges).</summary>
    internal async Task<XdrReader> CallRawAsync(
        uint program,
        uint version,
        uint procedure,
        byte[] arguments,
        CancellationToken ct) =>
        (await CallOnceReplyAsync(
            await RequireHealthyConnectionAsync(ct),
            program,
            version,
            procedure,
            arguments,
            ct,
            controlProcedure: null,
            controlContextHandle: null)).Body;

    /// <summary>Send one RFC 2203 context-creation call and preserve its RPC reply verifier.</summary>
    internal async Task<RpcReply> CallRpcSecGssContextAsync(
        RpcSecGssProc controlProcedure,
        byte[] contextHandle,
        byte[] arguments,
        CancellationToken ct,
        uint nfsMajorVersion)
    {
        if (nfsMajorVersion is not (3 or 4))
            throw new ArgumentOutOfRangeException(nameof(nfsMajorVersion));
        if (controlProcedure == RpcSecGssProc.Destroy)
        {
            if (arguments.Length != 0)
                throw new ArgumentException("RPCSEC_GSS_DESTROY has no procedure arguments.", nameof(arguments));

            var destroyed = await CallOnceReplyAsync(
                await RequireHealthyConnectionAsync(ct),
                NfsRpcConstants.ProgNfs,
                nfsMajorVersion,
                procedure: 0,
                arguments,
                ct,
                controlProcedure: null,
                controlContextHandle: null,
                dataGssProcedure: RpcSecGssProc.Destroy);
            if (nfsMajorVersion == 4 && destroyed.Body.Remaining != 0)
                throw new NfsException("Unexpected body in the authenticated RPCSEC_GSS_DESTROY reply.");
            return destroyed.Reply;
        }

        if (controlProcedure is not (RpcSecGssProc.Init or RpcSecGssProc.ContinueInit))
            throw new ArgumentOutOfRangeException(nameof(controlProcedure));

        return (await CallOnceReplyAsync(
            await RequireHealthyConnectionAsync(ct),
            NfsRpcConstants.ProgNfs,
            nfsMajorVersion,
            procedure: 0,
            arguments,
            ct,
            controlProcedure,
            contextHandle,
            dataGssProcedure: null)).Reply;
    }

    internal void EnsureDedicatedConnectionForBackchannel()
    {
        EnsureCallbackAuthSys();
        if (_activePort != 0 || _options.MaxRetries != 0 ||
            _options.MaxOutstandingRpcCallsPerConnection != 1 || !RequireActiveConnection().IsHealthy)
            throw new NfsException("NFS callbacks require one healthy dedicated stream without RPC retries or reconnect.");
    }

    /// <summary>Attach an AUTH_SYS callback handler to the current connection only, without reconnecting.</summary>
    internal void EnableCallbackHandler(Func<ReadOnlyMemory<byte>, byte[]> handler,
        int maxCallRecordBytes, int maxReplyRecordBytes)
    {
        EnsureCallbackAuthSys();

        var connection = Volatile.Read(ref _activeConnection);
        if (Volatile.Read(ref _stopping) != 0 || connection is null)
            throw new NfsException("NFS connection is not established.");
        connection.EnableCallbackHandler(handler, maxCallRecordBytes, maxReplyRecordBytes);

        // Connection replacement may race this setup, but the handler belongs to
        // the observed generation and is never installed on another connection.
        if (!ReferenceEquals(connection, Volatile.Read(ref _activeConnection)) || !connection.IsHealthy ||
            Volatile.Read(ref _stopping) != 0)
            throw new NfsException("The RPC connection changed while enabling callbacks.");
    }

    internal void EnsureFlexFixtureIdentity(uint userId, uint groupId)
    {
        EnsureDedicatedConnectionForBackchannel();
        if (_options.UserId != userId || _options.GroupId != groupId || _options.AuxiliaryGroups.Count != 0)
            throw new NfsException("The pNFS fixture connection does not use its preapproved AUTH_SYS identity.");
    }

    internal (uint Generation, RpcSecGssService Service) RequireProtectedV4Kerberos() =>
        _gssSession.RequireProtectedV4Kerberos();

    private void EnsureCallbackAuthSys()
    {
        if (_options.GssMechanism is not null || _options.GssMechanismFactory is not null ||
            _options.RequiresLinuxGssMechanism || _gssSession.RequiresGss)
            throw new NfsException("An RPC callback handler is available only for AUTH_SYS.");
    }

    internal async ValueTask DisposeActiveConnectionForTestingAsync() =>
        await RequireActiveConnection().DisposeAsync();

    internal int PendingCallCountForTesting => _activeConnection?.PendingCallCount ?? 0;
    internal int PendingCallHighWaterMarkForTesting => _activeConnection?.PendingCallHighWaterMark ?? 0;

    internal async ValueTask CloseActiveConnectionAsync()
    {
        var connection = Interlocked.Exchange(ref _activeConnection, null);
        if (connection is not null)
            await connection.DisposeAsync();
    }

    internal async ValueTask StopAndCloseActiveConnectionAsync()
    {
        await _connectionStateLock.WaitAsync();
        RpcConnection? connection;
        try
        {
            // Block concurrent reconnects before tearing the connection down.
            Volatile.Write(ref _stopping, 1);
            connection = Interlocked.Exchange(ref _activeConnection, null);
        }
        finally
        {
            _connectionStateLock.Release();
        }

        if (connection is not null)
            await connection.DisposeAsync();
    }

    public async ValueTask DisposeAsync()
    {
        // Cancellation callbacks must complete synchronously before the connection is closed.
        // ReSharper disable once MethodHasAsyncOverload
        _stopSource.Cancel();
        await StopAndCloseActiveConnectionAsync();
    }

    /// <summary>Decode a REPLY envelope, annotating failures with the CALL's program/procedure.</summary>
    internal static RpcReply DecodeReplyWithContext(
        byte[] reply,
        uint xid,
        uint program,
        uint version,
        uint procedure)
    {
        try
        {
            return RpcReplyParser.DecodeAccepted(reply, xid);
        }
        catch (NfsException ex)
        {
            throw new NfsException(
                $"RPC call failed (prog={program}, vers={version}, proc={procedure}): {ex.Message}",
                ex);
        }
    }

    /// <summary>Throw when an accepted reply is not SUCCESS, annotating the CALL's program/procedure.</summary>
    internal static void EnsureAcceptSuccess(RpcReply reply, uint program, uint version, uint procedure)
    {
        try
        {
            RpcReplyParser.ThrowIfAcceptFailed(reply);
        }
        catch (NfsException ex)
        {
            throw new NfsException(
                $"RPC call failed (prog={program}, vers={version}, proc={procedure}): {ex.Message}",
                ex);
        }
    }

    /// <summary>Build, send, and await a single CALL, correlating the REPLY by XID.</summary>
    private async Task<XdrReader> CallOnceAsync(
        RpcConnection connection,
        uint program,
        uint version,
        uint procedure,
        byte[] arguments,
        CancellationToken ct)
        => (await CallOnceReplyAsync(
            connection,
            program,
            version,
            procedure,
            arguments,
            ct,
            controlProcedure: null,
            controlContextHandle: null)).Body;

    private async Task<RpcCallReply> CallOnceReplyAsync(
        RpcConnection connection,
        uint program,
        uint version,
        uint procedure,
        byte[] arguments,
        CancellationToken ct,
        RpcSecGssProc? controlProcedure,
        byte[]? controlContextHandle,
        RpcSecGssProc? dataGssProcedure = null)
    {
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct, _stopSource.Token);
        var token = linkedCts.Token;
        var queuedAt = Stopwatch.GetTimestamp();
        await connection.WaitForCallSlotAsync(token);
        var queueDelay = Stopwatch.GetElapsedTime(queuedAt);
        // Setup RPCs run before a context exists; after installation or rejection, never fall back to AUTH_SYS.
        var usesGss = controlProcedure is null &&
                      (_options.GssMechanism is not null || _options.GssMechanismFactory is not null) &&
                      program == NfsRpcConstants.ProgNfs &&
                      _gssSession.RequiresGss;
        var ownsGssSlot = false;
        var gssMechanismLockAcquired = false;
        uint xid = 0;
        TaskCompletionSource<byte[]>? pending = null;
        try
        {
            if (usesGss)
            {
                await _gssSession.AcquireCallSlotAsync(token);
                ownsGssSlot = true;
            }

            using var timeoutCts = CreateCallTimeout(ct, out var callToken);
            // Register the waiter before writing so a fast REPLY cannot arrive unclaimed;
            // a rare XID collision with an in-flight call allocates another XID.
            do
            {
                xid = unchecked((uint)Interlocked.Increment(ref _xid));
            } while (!connection.TryRegister(xid, out pending));

            RpcSecGssCallRecord? gssRecord = null;
            var bytes = await connection.SendAndReceiveAsync(xid, pending, () =>
            {
                // Build the header under the send lock so sequence numbers follow wire order.
                var writer = new XdrWriter();
                writer.UInt(xid);
                writer.UInt(0);
                writer.UInt(2);
                writer.UInt(program);
                writer.UInt(version);
                writer.UInt(procedure);

                if (controlProcedure is { } gssControl)
                {
                    // seq_num and service are undefined for INIT/CONTINUE_INIT (RFC 2203 §5.2.2).
                    var credential = new XdrWriter();
                    credential.UInt(RpcSecGssConstants.Version);
                    credential.UInt((uint)gssControl);
                    credential.UInt(0);
                    credential.UInt((uint)RpcSecGssService.None);
                    credential.Opaque(controlContextHandle ?? []);
                    writer.UInt((uint)RpcSecGssFlavor.Gss);
                    writer.Opaque(credential.ToArray());
                    writer.UInt((uint)RpcSecGssFlavor.None);
                    writer.Opaque([]);
                    writer.Raw(arguments);
                }
                else if (usesGss)
                {
                    // Allocate the sequence once per transmitted attempt, including retries.
                    gssRecord = _gssSession.BeginDataCall(
                        xid,
                        program,
                        version,
                        procedure,
                        dataGssProcedure ?? RpcSecGssProc.Data);
                    // Keep rejection handling out until this validated request has finished writing.
                    _gssMechanismLock.Wait(token);
                    gssMechanismLockAcquired = true;
                    writer.UInt((uint)RpcSecGssFlavor.Gss);
                    _gssSession.WriteCredential(writer, gssRecord);
                    // RFC 2203 §5.3.1: the header MIC covers the RPC header through the credential.
                    _gssSession.ExecuteSecurityOperation(() =>
                    {
                        var headerVerifier = _gssSession.CreateHeaderVerifier(writer.ToArray(), gssRecord);
                        writer.UInt((uint)RpcSecGssFlavor.Gss);
                        writer.Opaque(headerVerifier);
                        writer.Raw(_gssSession.ProtectArguments(arguments, gssRecord));
                        return true;
                    });
                }
                else
                {
                    writer.UInt(1);
                    writer.Opaque(_authSysBody);
                    writer.UInt(0);
                    writer.UInt(0);
                    writer.Raw(arguments);
                }

                return writer.ToArray();
            }, callToken, afterRequestWriteAttempt: () =>
            {
                if (!gssMechanismLockAcquired)
                    return;

                _gssMechanismLock.Release();
                gssMechanismLockAcquired = false;
            });
            _logger?.LogDebug(
                "Sending RPC call (xid={Xid}, prog={Program}, vers={Version}, proc={Procedure}, generation={Generation}, queueMs={QueueMs}, pending={PendingCount}, pendingHighWater={PendingHighWater})",
                xid,
                program,
                version,
                procedure,
                connection.Generation,
                queueDelay.TotalMilliseconds,
                connection.PendingCallCount,
                connection.PendingCallHighWaterMark);
            RpcReply reply;
            try
            {
                reply = DecodeReplyWithContext(bytes, xid, program, version, procedure);
            }
            catch (NfsException ex) when (gssRecord is not null && ex.RpcAuthStatus is 13 or 14)
            {
                // A received auth rejection must invalidate the context even if the caller canceled.
                await _gssMechanismLock.WaitAsync(CancellationToken.None);
                try
                {
                    _gssSession.RejectContext(ex.RpcAuthStatus.Value);
                }
                finally
                {
                    _gssMechanismLock.Release();
                }
                var problem = ex.RpcAuthStatus == 13
                    ? "RPCSEC_GSS_CREDPROBLEM"
                    : "RPCSEC_GSS_CTXPROBLEM";
                throw new NfsException(
                    $"RPCSEC_GSS context rejected by server ({problem}, auth_stat={ex.RpcAuthStatus}); establish a new NFS client before retrying.",
                    ex,
                    ex.RpcAuthStatus.Value);
            }
            catch (NfsException) when (gssRecord is not null)
            {
                // An undecodable envelope cannot authenticate its result or preserve a usable context.
                await _gssMechanismLock.WaitAsync(CancellationToken.None);
                try
                {
                    _gssSession.DisposeUnderMechanismLock();
                }
                finally
                {
                    _gssMechanismLock.Release();
                }
                throw;
            }
            // Fail closed on RPCSEC_GSS verifier problems before any procedure result is exposed,
            // including accepted RPC errors whose verifier RFC 2203 still requires.
            if (gssRecord is not null)
            {
                await _gssMechanismLock.WaitAsync(callToken);
                gssMechanismLockAcquired = true;
                try
                {
                    _gssSession.ExecuteSecurityOperation(() =>
                    {
                        _gssSession.VerifyReply(reply, gssRecord);
                        return true;
                    });
                    // An authenticated RPC error is not a mechanism failure and keeps its context usable.
                    EnsureAcceptSuccess(reply, program, version, procedure);
                    var protectedBody = _gssSession.ExecuteSecurityOperation(
                        () => _gssSession.UnprotectReplyBody(reply, gssRecord));
                    _logger?.LogDebug(
                        "Received RPC reply (xid={Xid}, prog={Program}, vers={Version}, proc={Procedure}, generation={Generation}, pending={PendingCount}, pendingHighWater={PendingHighWater})",
                        xid,
                        program,
                        version,
                        procedure,
                        connection.Generation,
                        connection.PendingCallCount,
                        connection.PendingCallHighWaterMark);
                    return new RpcCallReply(reply, protectedBody);
                }
                finally
                {
                    _gssMechanismLock.Release();
                    gssMechanismLockAcquired = false;
                }
            }
            EnsureAcceptSuccess(reply, program, version, procedure);
            var procedureBody = reply.Body;
            _logger?.LogDebug(
                "Received RPC reply (xid={Xid}, prog={Program}, vers={Version}, proc={Procedure}, generation={Generation}, pending={PendingCount}, pendingHighWater={PendingHighWater})",
                xid,
                program,
                version,
                procedure,
                connection.Generation,
                connection.PendingCallCount,
                connection.PendingCallHighWaterMark);
            return new RpcCallReply(reply, procedureBody);
        }
        finally
        {
            // Unregister the waiter first so the receive loop cannot complete a recycled XID late.
            if (pending is not null)
                connection.RemovePending(xid, pending);
            if (gssMechanismLockAcquired)
                _gssMechanismLock.Release();
            if (ownsGssSlot)
                _gssSession.ReleaseCallSlot();
            connection.ReleaseCallSlot();
        }
    }

    private RpcConnection RequireActiveConnection() =>
        _activeConnection ?? throw new NfsException("NFS connection is not established.");

    /// <summary>Return the active connection, reconnecting first if a receive failure marked it unhealthy.</summary>
    private async Task<RpcConnection> RequireHealthyConnectionAsync(CancellationToken ct)
    {
        var connection = RequireActiveConnection();
        if (connection.IsHealthy)
            return connection;

        // Unhealthy generation: swap in a fresh connection or surface the original failure.
        return await ReconnectAsync(connection, ct)
               ?? throw connection.Failure
                      ?? new NfsException($"RPC connection generation {connection.Generation} is unavailable.");
    }

    /// <summary>Replace a failed connection with a new generation, or return null when stopping.</summary>
    private async Task<RpcConnection?> ReconnectAsync(RpcConnection failedConnection, CancellationToken ct)
    {
        // Serialize reconnects so concurrent failures cannot open competing generations.
        await _connectionStateLock.WaitAsync(ct);
        try
        {
            // Stopping or never-connected clients have nothing to reconnect to.
            if (_activePort <= 0 || Volatile.Read(ref _stopping) != 0)
                return null;

            // Another caller may have already replaced the failed generation; reuse theirs.
            var active = _activeConnection;
            if (active is { IsHealthy: true } && !ReferenceEquals(active, failedConnection))
                return active;

            _logger?.LogInformation("Reconnecting to NFS server (port={Port})", _activePort);
            var previous = Interlocked.Exchange(ref _activeConnection, null);
            if (previous is not null)
            {
                try
                {
                    await previous.DisposeAsync();
                }
                catch
                {
                    // Continue with reconnect after best-effort cleanup.
                }
            }

            using var timeoutCts = CreateCallTimeout(ct, out var token);
            RpcConnection connection;
            try
            {
                connection = await _transport.OpenAsync(_activePort, token);
            }
            catch
            {
                // No usable transport remains. Retire its security state without racing a verifier.
                await _gssMechanismLock.WaitAsync(CancellationToken.None);
                try
                {
                    if (_gssSession.RequiresGss)
                        _gssSession.DisposeUnderMechanismLock();
                }
                finally
                {
                    _gssMechanismLock.Release();
                }
                throw;
            }
            // Install the new generation only after the open succeeds so callers never observe a half-built connection.
            _activeConnection = connection;
            _logger?.LogInformation(
                "Reconnected to NFS server (generation={Generation})",
                connection.Generation);
            return connection;
        }
        finally
        {
            _connectionStateLock.Release();
        }
    }

    private CancellationTokenSource? CreateCallTimeout(CancellationToken outer, out CancellationToken token)
    {
        if (_options.CommandTimeout <= TimeSpan.Zero)
        {
            token = outer;
            return null;
        }

        var source = CancellationTokenSource.CreateLinkedTokenSource(outer);
        source.CancelAfter(_options.CommandTimeout);
        token = source.Token;
        return source;
    }
}
