using System.Buffers.Binary;
using Microsoft.Extensions.Logging;
using NfsSharp.Protocol;

namespace NfsSharp.Client;

/// <summary>Holds RPCSEC_GSS context state and writes CALL credentials/verifiers (RFC 2203).</summary>
internal sealed class RpcSecGssSession
{
    private readonly NfsClientOptions _options;
    private readonly uint _nfsMajorVersion;
    private readonly ILogger? _logger;
    internal SemaphoreSlim MechanismLock { get; } = new(1, 1);
    // ReSharper disable once ChangeFieldTypeToSystemThreadingLock
    private readonly object _stateLock = new();
    private RpcSecGssContext? _context;
    private IRpcSecGssMechanism? _ownedMechanism;
    private SemaphoreSlim _callSlots;
    private uint? _rejectedAuthStatus;
    private uint _contextGeneration;
    private uint _nextSeqNum = 1;
    private bool _disposed;

    internal RpcSecGssSession(NfsClientOptions options, uint nfsMajorVersion = NfsRpcConstants.VerNfs)
    {
        if (nfsMajorVersion is not (3 or 4))
            throw new ArgumentOutOfRangeException(nameof(nfsMajorVersion));
        _nfsMajorVersion = nfsMajorVersion;
        _options = options;
        _logger = options.Logger;
        _callSlots = new SemaphoreSlim(options.MaxOutstandingRpcCallsPerConnection);
    }

    internal void OwnConfiguredMechanism()
    {
        lock (_stateLock)
        {
            if (!_disposed)
                _ownedMechanism ??= _options.GssMechanism;
        }
    }

    internal bool IsEstablished
    {
        get
        {
            lock (_stateLock)
                // Publication already verified establishment; per-message failures retire this state.
                return !_disposed && _rejectedAuthStatus is null && _context is not null;
        }
    }

    /// <summary>Reads the already established protected NFSv4 Kerberos profile without negotiating anything.</summary>
    internal (uint Generation, RpcSecGssService Service) RequireProtectedV4Kerberos()
    {
        RpcSecGssContext context;
        uint generation;
        lock (_stateLock)
        {
            if (_nfsMajorVersion != 4 || _disposed || _rejectedAuthStatus is not null || _context is not
                { Service: RpcSecGssService.Integrity or RpcSecGssService.Privacy } current)
                throw new NfsException("SECINFO_NO_NAME requires an existing protected NFSv4 Kerberos context.");
            context = current;
            generation = _contextGeneration;
        }

        // This method is invoked only by the explicit v4.2 query. Do not
        // execute the caller's mechanism property under the context-state lock.
        if (!NfsV4SecInfoWire.IsKerberosV5Oid(InvokeMechanism(() => context.Mechanism.MechanismOid, "read mechanism OID")))
            throw new NfsException("SECINFO_NO_NAME requires the Kerberos V5 mechanism.");
        lock (_stateLock)
        {
            if (_disposed || _rejectedAuthStatus is not null || _contextGeneration != generation ||
                !ReferenceEquals(_context, context))
                throw new NfsException("The protected Kerberos context changed.");
            return (generation, context.Service);
        }
    }

    /// <summary>Whether RPC data calls must use GSS or fail closed instead of falling back to AUTH_SYS.</summary>
    internal bool RequiresGss
    {
        get
        {
            lock (_stateLock)
                // Releasing keys must never turn an authenticated session into AUTH_SYS.
                return _disposed || _context is not null || _rejectedAuthStatus is not null;
        }
    }

    /// <summary>Generation counter for the active GSS context; bumped whenever a context is published.</summary>
    // Used by session and record validation; keep the accessor for the state contract.
    // ReSharper disable once UnusedMember.Global
    internal uint ContextGeneration => _contextGeneration;

    /// <summary>Install a fully established context. Used by establishment and deterministic tests.</summary>
    internal void InstallContext(RpcSecGssContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (context.ContextHandle is null)
            throw new ArgumentException("Context handle is required.", nameof(context));
        // RFC 2203 does not cap seq_window at 64; only a zero window is protocol-invalid.
        if (context.SeqWindowSize == 0)
            throw new ArgumentException("Sequence window must be greater than zero.", nameof(context));

        lock (_stateLock)
        {
            if (_disposed)
                throw new NfsException("RPCSEC_GSS session is closed; establish a new NFS client.");
            _context = context;
            _rejectedAuthStatus = null;
            _contextGeneration++;
            _nextSeqNum = 1;
            var maxOutstanding = (int)Math.Min(
                context.SeqWindowSize,
                (uint)_options.MaxOutstandingRpcCallsPerConnection);
            _callSlots = new SemaphoreSlim(maxOutstanding);
            SetMechanismService(context.Mechanism, context.Service);
        }
    }

    internal void Dispose()
    {
        // Teardown must serialize with every protection operation, including custom mechanisms.
        MechanismLock.Wait(CancellationToken.None);
        try
        {
            DisposeUnderMechanismLock();
        }
        finally
        {
            MechanismLock.Release();
        }
    }

    internal void DisposeUnderMechanismLock()
    {
        IRpcSecGssMechanism? mechanism;
        lock (_stateLock)
        {
            if (_disposed)
                return;
            _disposed = true;
            _contextGeneration++;
            mechanism = _context?.Mechanism ?? _ownedMechanism;
            _context = null;
            _ownedMechanism = null;
        }

        try
        {
            mechanism?.Dispose();
        }
        catch
        {
            // Cleanup must preserve the original failure and cannot expose mechanism details.
            _logger?.LogWarning("RPCSEC_GSS mechanism cleanup failed; mechanism details were redacted.");
        }
    }

    /// <summary>Retire the context on a protection failure while the caller holds the mechanism lock.</summary>
    internal T ExecuteSecurityOperation<T>(Func<T> operation)
    {
        try
        {
            return operation();
        }
        catch
        {
            DisposeUnderMechanismLock();
            throw;
        }
    }

    /// <summary>Send RPCSEC_GSS_DESTROY while the established context and NFS connection are usable.</summary>
    internal async Task DestroyAsync(RpcClient rpcClient, CancellationToken ct)
    {
        RpcSecGssContext? context;
        lock (_stateLock)
            context = _context;

        try
        {
            if (context is not null)
                await rpcClient.CallRpcSecGssContextAsync(RpcSecGssProc.Destroy, context.ContextHandle, [], ct, _nfsMajorVersion);
        }
        finally
        {
            Dispose();
        }
    }

    /// <summary>Wait for an authenticated request slot bounded by both the peer window and local RPC limit.</summary>
    internal async Task AcquireCallSlotAsync(CancellationToken ct)
    {
        SemaphoreSlim slots;
        lock (_stateLock)
        {
            EnsureContextAvailable();
            slots = _callSlots;
        }

        await slots.WaitAsync(ct);
        lock (_stateLock)
        {
            if (!ReferenceEquals(slots, _callSlots) || _rejectedAuthStatus is not null)
            {
                slots.Release();
                EnsureContextAvailable();
                throw new NfsException("RPCSEC_GSS context changed while waiting for a request slot.");
            }
        }
    }

    /// <summary>Release one authenticated request slot after its reply or failure is handled.</summary>
    internal void ReleaseCallSlot() => _callSlots.Release();

    /// <summary>Mark the session unusable after the server rejects its credential or context.</summary>
    internal void RejectContext(uint authStatus)
    {
        if (authStatus is not (13 or 14))
            throw new ArgumentOutOfRangeException(nameof(authStatus));

        lock (_stateLock)
        {
            _rejectedAuthStatus = authStatus;
            _contextGeneration++;
        }
        DisposeUnderMechanismLock();
    }

    /// <summary>
    /// Allocate the immutable security record for one transmitted attempt.
    /// Each attempt gets a fresh sequence number even when an RPC XID is reused on retry.
    /// </summary>
    internal RpcSecGssCallRecord BeginDataCall(
        uint xid,
        uint program,
        uint version,
        uint procedure,
        RpcSecGssProc gssProc = RpcSecGssProc.Data)
    {
        lock (_stateLock)
        {
            EnsureContextAvailable();
            var context = _context!;
            var seqNum = _nextSeqNum;
            if (seqNum == 0 || seqNum >= RpcSecGssConstants.MaxSeq)
                throw new NfsException($"RPCSEC_GSS sequence space exhausted (seq={seqNum}).");
            _nextSeqNum = seqNum + 1;

            return new RpcSecGssCallRecord(
                xid,
                seqNum,
                AttemptService(context.Service, program, version, procedure, gssProc),
                RpcSecGssConstants.DefaultQop,
                _contextGeneration,
                program,
                version,
                procedure,
                gssProc,
                context.ContextHandle);
        }
    }

    /// <summary>Write the RFC 2203 rpc_gss_cred_t credential body for <paramref name="record"/>.</summary>
    internal void WriteCredential(XdrWriter writer, RpcSecGssCallRecord record)
    {
        ArgumentNullException.ThrowIfNull(writer);
        ArgumentNullException.ThrowIfNull(record);

        // rpc_gss_cred_t is an XDR union switch on version; version 1 body follows.
        var body = new XdrWriter();
        body.UInt(RpcSecGssConstants.Version);
        body.UInt((uint)record.GssProc);
        body.UInt(record.SeqNum);
        body.UInt((uint)record.Service);
        body.Opaque(record.ContextHandle);
        writer.Opaque(body.ToArray());
    }

    /// <summary>
    /// Compute the RPCSEC_GSS request verifier: a GSS MIC over the RPC header up to and
    /// including the credential (RFC 2203 §5.3.1), using the attempt QOP.
    /// Returns the verifier body to place in the opaque_auth after its RPCSEC_GSS flavor.
    /// </summary>
    internal byte[] CreateHeaderVerifier(ReadOnlySpan<byte> headerThroughCredential, RpcSecGssCallRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);

        // Recheck after the caller acquires its mechanism lock: another reply may have
        // invalidated this record while it waited to construct or send the request.
        var context = RequireCallContext(record);

        byte[] mic;
        try
        {
            mic = RpcSecGssMechanism.GetMic(context.Mechanism, headerThroughCredential.ToArray(), record.Qop);
        }
        catch
        {
            // A mechanism IOException is a security failure, not a retryable transport error.
            throw new NfsException($"RPCSEC_GSS mechanism failed to compute the header MIC ({record}); mechanism details were redacted.");
        }
        if (mic.Length == 0)
            throw new NfsException("RPCSEC_GSS mechanism produced an empty header checksum.");
        return mic;
    }

    /// <summary>
    /// Verify an accepted reply's RPCSEC_GSS verifier before any procedure result is exposed.
    /// The verifier must be the MIC of the request sequence number in network byte order (RFC 2203 §5.3.3.2).
    /// </summary>
    internal void VerifyReply(RpcReply reply, RpcSecGssCallRecord record)
    {
        ArgumentNullException.ThrowIfNull(reply);
        ArgumentNullException.ThrowIfNull(record);

        var context = _context ?? throw new NfsException("RPCSEC_GSS context is unavailable.");
        if (record.ContextGeneration != _contextGeneration)
            throw new NfsException(
                $"RPCSEC_GSS reply verifier rejected: context generation mismatch ({record}).");

        if (reply.VerifierFlavor != (uint)RpcSecGssFlavor.Gss)
            throw new NfsException(
                $"RPCSEC_GSS reply verifier rejected: expected flavor RPCSEC_GSS, got {reply.VerifierFlavor} ({record}).");

        if (reply.Verifier.Length == 0)
            throw new NfsException(
                $"RPCSEC_GSS reply verifier rejected: verifier body is empty ({record}).");

        var seqBytes = record.SeqNumNetworkOrder();
        bool verified;
        try
        {
            verified = RpcSecGssMechanism.VerifyMic(context.Mechanism, seqBytes, reply.Verifier, record.Qop);
        }
        catch (Exception)
        {
            throw new NfsException(
                $"RPCSEC_GSS reply verifier rejected: mechanism failed to verify the sequence number MIC ({record}).");
        }

        if (!verified)
            throw new NfsException(
                $"RPCSEC_GSS reply verifier rejected: sequence number MIC mismatch ({record}).");

        _logger?.LogDebug(
            "RPCSEC_GSS reply verifier accepted ({Record})",
            record.ToString());
    }

    /// <summary>Protect procedure arguments according to the attempt's RFC 2203 service.</summary>
    internal byte[] ProtectArguments(byte[] arguments, RpcSecGssCallRecord record)
    {
        ArgumentNullException.ThrowIfNull(arguments);
        ArgumentNullException.ThrowIfNull(record);

        if (record.Service == RpcSecGssService.None)
            return arguments;

        var context = RequireCallContext(record);
        var databody = new XdrWriter();
        databody.UInt(record.SeqNum);
        databody.Raw(arguments);
        var databodyBytes = databody.ToArray();
        var protectedBody = new XdrWriter();

        switch (record.Service)
        {
            case RpcSecGssService.Integrity:
                // RFC 2203 §5.3.2.2 MIC covers the databody bytes, excluding both opaque wrappers.
                byte[] checksum;
                try
                {
                    checksum = RpcSecGssMechanism.GetMic(context.Mechanism, databodyBytes, record.Qop);
                }
                catch
                {
                    throw new NfsException($"RPCSEC_GSS mechanism failed to protect integrity arguments ({record}).");
                }
                if (checksum.Length == 0)
                    throw new NfsException($"RPCSEC_GSS mechanism produced an empty argument MIC ({record}).");
                protectedBody.Opaque(databodyBytes);
                protectedBody.Opaque(checksum);
                break;

            case RpcSecGssService.Privacy:
                // External mechanisms may implement both the base and privacy extension interfaces.
                // ReSharper disable once SuspiciousTypeConversion.Global
                var privacyMechanism = context.Mechanism as IRpcSecGssPrivacyMechanism
                    ?? throw new NfsException(
                        $"RPCSEC_GSS privacy requires a mechanism that reports confidentiality and QOP ({record}).");
                RpcSecGssPrivacyResult wrapped;
                try
                {
                    wrapped = privacyMechanism.WrapPrivacy(databodyBytes, record.Qop);
                }
                catch
                {
                    throw new NfsException($"RPCSEC_GSS mechanism failed to protect privacy arguments ({record}).");
                }
                if (wrapped.Data is null || wrapped.Data.Length == 0)
                    throw new NfsException($"RPCSEC_GSS mechanism produced an empty privacy body ({record}).");
                if (wrapped.Qop != record.Qop || !wrapped.ConfidentialityEstablished)
                    throw new NfsException($"RPCSEC_GSS mechanism did not provide the requested privacy protection ({record}).");
                protectedBody.Opaque(wrapped.Data);
                break;

            default:
                throw new NfsException($"Unsupported RPCSEC_GSS service {record.Service} ({record}).");
        }

        return protectedBody.ToArray();
    }

    /// <summary>Authenticate and unwrap a successful procedure result before exposing it to an NFS decoder.</summary>
    internal XdrReader UnprotectReplyBody(RpcReply reply, RpcSecGssCallRecord record)
    {
        ArgumentNullException.ThrowIfNull(reply);
        ArgumentNullException.ThrowIfNull(record);

        if (record.Service == RpcSecGssService.None)
            return reply.Body;

        var context = RequireCallContext(record);
        try
        {
            byte[] databodyBytes;
            var envelope = new XdrReader(reply.Body.ReadRemainingBytes());
            if (record.Service == RpcSecGssService.Integrity)
            {
                // The first opaque contains seq_num + results; the second carries its MIC.
                databodyBytes = envelope.Opaque();
                var checksum = envelope.Opaque();
                if (envelope.Remaining != 0)
                    throw new NfsException("RPCSEC_GSS integrity result contains trailing data.");
                bool verified;
                try
                {
                    verified = checksum.Length != 0 && RpcSecGssMechanism.VerifyMic(
                        context.Mechanism,
                        databodyBytes,
                        checksum,
                        record.Qop);
                }
                catch
                {
                    throw new NfsException("RPCSEC_GSS mechanism failed to verify the integrity result MIC.");
                }
                if (!verified)
                    throw new NfsException("RPCSEC_GSS integrity result MIC verification failed.");
            }
            else if (record.Service == RpcSecGssService.Privacy)
            {
                var wrapped = envelope.Opaque();
                if (envelope.Remaining != 0)
                    throw new NfsException("RPCSEC_GSS privacy result contains trailing data.");
                // External mechanisms may implement both the base and privacy extension interfaces.
                // ReSharper disable once SuspiciousTypeConversion.Global
                var privacyMechanism = context.Mechanism as IRpcSecGssPrivacyMechanism
                    ?? throw new NfsException("RPCSEC_GSS privacy requires a mechanism that reports confidentiality and QOP.");
                RpcSecGssPrivacyResult unwrapped;
                try
                {
                    unwrapped = privacyMechanism.UnwrapPrivacy(wrapped, record.Qop);
                }
                catch
                {
                    throw new NfsException("RPCSEC_GSS mechanism failed to unwrap the privacy result.");
                }
                if (unwrapped.Data is null || unwrapped.Qop != record.Qop || !unwrapped.ConfidentialityEstablished)
                    throw new NfsException("RPCSEC_GSS privacy result did not provide the requested confidentiality and QOP.");
                databodyBytes = unwrapped.Data;
            }
            else
            {
                throw new NfsException($"Unsupported RPCSEC_GSS service {record.Service}.");
            }

            var data = new XdrReader(databodyBytes);
            var returnedSequence = data.UInt();
            if (returnedSequence != record.SeqNum)
                throw new NfsException(
                    $"RPCSEC_GSS protected result sequence mismatch: expected {record.SeqNum}, got {returnedSequence} ({record}).");

            return new XdrReader(data.ReadRemainingBytes());
        }
        catch (NfsException ex)
        {
            if (ex.Message.Contains(record.ToString(), StringComparison.Ordinal))
                throw;
            throw new NfsException($"RPCSEC_GSS protected result rejected ({record}): {ex.Message}");
        }
        catch (Exception ex)
        {
            throw new NfsException($"RPCSEC_GSS protected result rejected due to {ex.GetType().Name} ({record}).");
        }
    }

    private RpcSecGssContext RequireCallContext(RpcSecGssCallRecord record)
    {
        lock (_stateLock)
        {
            EnsureContextAvailable();
            var context = _context!;
            if (record.ContextGeneration != _contextGeneration ||
                AttemptService(context.Service, record.Program, record.Version, record.Procedure, record.GssProc) !=
                    record.Service)
                throw new NfsException($"RPCSEC_GSS context changed while processing a call ({record}).");
            return context;
        }
    }

    private RpcSecGssService AttemptService(RpcSecGssService service, uint program, uint version,
        uint procedure, RpcSecGssProc operation)
    {
        // RFC 2203 §§5.3 and 5.4: the v4 NULLPROC teardown has no arguments
        // or result. Keep its GSS header and reply MICs, with no payload wrapping.
        // The established service still protects every ordinary data call.
        return _nfsMajorVersion == 4 && version == 4 && program == NfsRpcConstants.ProgNfs &&
               procedure == 0 && operation == RpcSecGssProc.Destroy
            ? RpcSecGssService.None : service;
    }

    private void EnsureContextAvailable()
    {
        if (_rejectedAuthStatus is { } authStatus)
            throw new NfsException(
                $"RPCSEC_GSS context was rejected by the server (auth_stat={authStatus}); establish a new NFS client.",
                inner: null,
                rpcAuthStatus: authStatus);
        if (_disposed || _context is null)
            throw new NfsException("RPCSEC_GSS context is unavailable; establish a new NFS client.");
    }

    /// <summary>Run RPCSEC_GSS context establishment and store the resulting server context handle.</summary>
    internal async Task EstablishAsync(string server, RpcClient rpcClient, CancellationToken ct)
    {
        lock (_stateLock)
        {
            if (_disposed)
                throw new NfsException("RPCSEC_GSS session is closed; establish a new NFS client.");
        }
        // Default target principal follows the conventional nfs/<host> service name.
        var targetName = _options.GssTargetName ?? $"nfs/{server}";
        try
        {
            var mechanism = InvokeMechanism(() => _options.GssMechanismFactory?.Invoke() ?? _options.GssMechanism,
                "create mechanism") ?? throw new InvalidOperationException("A GSS mechanism was not configured.");
            lock (_stateLock)
                _ownedMechanism = mechanism;
            // Header MICs are mandatory for every data call, including rpc_gss_svc_none.
            if (mechanism is NoOpGssMechanism ||
                !InvokeMechanism(() => RpcSecGssMechanism.CanComputeMic(mechanism), "read MIC capability"))
            {
                throw new NfsException(
                    "The configured GSS mechanism cannot compute the RPCSEC_GSS data-call header verifier " +
                    "(NegotiateGssMechanism does not expose GSS_GetMIC) and cannot be used for any service, including none.");
            }

            if (_options.GssService != RpcSecGssService.None &&
                !InvokeMechanism(() => RpcSecGssMechanism.ProvidesCryptographicProtection(mechanism), "read protection capability"))
            {
                throw new NfsException(
                    "The configured GSS mechanism does not provide cryptographic integrity/privacy " +
                    "(NoOpGssMechanism and NegotiateGssMechanism are excluded) and cannot be used with integrity or privacy service.");
            }

            if (_options.GssService == RpcSecGssService.Privacy &&
                mechanism is not IRpcSecGssPrivacyMechanism)
            {
                throw new NfsException(
                    "RPCSEC_GSS privacy requires a mechanism that reports the negotiated QOP and confidentiality state.");
            }

            SetMechanismService(mechanism, _options.GssService);
            var token = await InitiateMechanismAsync(mechanism, targetName, _options.GssCredentials, ct);
            var controlProcedure = RpcSecGssProc.Init;
            byte[] contextHandle = [];
            var clientNeedsFinalToken = !IsMechanismEstablished(mechanism);
            var contextCompleted = false;

            // Each continuation is a non-idempotent context-creation call, so it is sent once.
            for (var round = 0; round < MaxContextCreationRounds; round++)
            {
                var arguments = new XdrWriter();
                arguments.Opaque(token);
                var reply = await rpcClient.CallRpcSecGssContextAsync(
                    controlProcedure,
                    contextHandle,
                    arguments.ToArray(),
                    ct,
                    _nfsMajorVersion);

                // The RPC envelope verifier is part of context establishment and must survive
                // decoding so the final seq_window can be authenticated before publishing state.
                var result = reply.Body;
                var returnedHandle = result.Opaque();
                var majorStatus = result.UInt();
                var minorStatus = result.UInt();
                var returnedSeqWindow = result.UInt();
                var serverToken = result.Opaque();
                if (result.Remaining != 0)
                    throw new NfsException("RPCSEC_GSS context response contains trailing data.");

                if (majorStatus is not (GssComplete or GssContinueNeeded))
                {
                    RequireNullContextVerifier(reply);
                    if (returnedHandle.Length != 0 || serverToken.Length != 0)
                        throw new NfsException("RPCSEC_GSS failed context response returned a handle or token.");
                    throw new NfsException(
                        $"RPCSEC_GSS context establishment failed (gss_major={majorStatus}, gss_minor={minorStatus}).");
                }

                if (returnedHandle.Length == 0)
                    throw new NfsException("RPCSEC_GSS context response returned an empty context handle.");
                if (contextHandle.Length != 0 && !contextHandle.AsSpan().SequenceEqual(returnedHandle))
                    throw new NfsException("RPCSEC_GSS context handle changed during continuation.");
                if (returnedSeqWindow == 0)
                    throw new NfsException("RPCSEC_GSS context response returned an invalid sequence window: 0.");

                contextHandle = returnedHandle;

                if (majorStatus == GssContinueNeeded)
                {
                    RequireNullContextVerifier(reply);
                    token = await ContinueMechanismAsync(mechanism, serverToken, ct);
                    if (token.Length == 0)
                        throw new NfsException("RPCSEC_GSS mechanism returned no token while the server requested continuation.");
                    clientNeedsFinalToken = !IsMechanismEstablished(mechanism);
                    controlProcedure = RpcSecGssProc.ContinueInit;
                    continue;
                }

                if (clientNeedsFinalToken)
                {
                    await ContinueMechanismAsync(mechanism, serverToken, ct);
                }
                if (!IsMechanismEstablished(mechanism))
                    throw new NfsException("RPCSEC_GSS server completed context establishment before the client mechanism.");

                // The mechanism must consume its final server token before it can verify this MIC.
                // GSS_S_COMPLETE authenticates the four-byte network-order seq_window with QOP 0.
                VerifyContextCompletionVerifier(mechanism, reply, returnedSeqWindow);
                ct.ThrowIfCancellationRequested();

                InstallContext(new RpcSecGssContext
                {
                    ContextHandle = contextHandle,
                    SeqWindowSize = returnedSeqWindow,
                    SeqWindow = new byte[8],
                    Service = _options.GssService,
                    Mechanism = mechanism,
                });
                contextCompleted = true;
                break;
            }

            if (!contextCompleted)
                throw new NfsException($"RPCSEC_GSS context establishment exceeded {MaxContextCreationRounds} rounds.");
        }
        catch
        {
            // A failed or cancelled handshake must not leave a partial mechanism usable.
            lock (_stateLock)
                _context = null;
            Dispose();
            throw;
        }

        _logger?.LogInformation(
            "RPCSEC_GSS context established (target={Target}, service={Service}, contextGeneration={ContextGeneration})",
            targetName,
            _options.GssService,
            _contextGeneration);
    }

    private static T InvokeMechanism<T>(Func<T> operation, string description)
    {
        try
        {
            return operation();
        }
        catch
        {
            throw new NfsException($"RPCSEC_GSS mechanism failed to {description}; mechanism details were redacted.");
        }
    }

    private static bool IsMechanismEstablished(IRpcSecGssMechanism mechanism) =>
        InvokeMechanism(() => mechanism.IsEstablished, "read context state");

    private static void SetMechanismService(IRpcSecGssMechanism mechanism, RpcSecGssService service) =>
        InvokeMechanism(() =>
        {
            mechanism.NegotiatedService = service;
            return true;
        }, "set service");

    private const uint GssComplete = 0;
    private const uint GssContinueNeeded = 1;
    private const int MaxContextCreationRounds = 16;

    private static async Task<byte[]> InitiateMechanismAsync(
        IRpcSecGssMechanism mechanism,
        string targetName,
        GssCredentials? credentials,
        CancellationToken ct)
    {
        try
        {
            return await mechanism.InitiateContextAsync(targetName, credentials, ct);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw new OperationCanceledException(ct);
        }
        catch
        {
            throw new NfsException("RPCSEC_GSS mechanism failed during context initiation; mechanism details were redacted.");
        }
    }

    private static async Task<byte[]> ContinueMechanismAsync(
        IRpcSecGssMechanism mechanism,
        byte[] serverToken,
        CancellationToken ct)
    {
        try
        {
            return await mechanism.ContinueContextAsync(serverToken, ct);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw new OperationCanceledException(ct);
        }
        catch
        {
            throw new NfsException("RPCSEC_GSS mechanism failed during context continuation; mechanism details were redacted.");
        }
    }

    private static void RequireNullContextVerifier(RpcReply reply)
    {
        if (reply.VerifierFlavor != (uint)RpcSecGssFlavor.None || reply.Verifier.Length != 0)
            throw new NfsException(
                "RPCSEC_GSS context response verifier must be an empty AUTH_NONE verifier until GSS_S_COMPLETE.");
    }

    private static void VerifyContextCompletionVerifier(
        IRpcSecGssMechanism mechanism,
        RpcReply reply,
        uint seqWindow)
    {
        if (reply.VerifierFlavor != (uint)RpcSecGssFlavor.Gss)
            throw new NfsException(
                $"RPCSEC_GSS completed context verifier rejected: expected flavor RPCSEC_GSS, got {reply.VerifierFlavor}.");
        if (reply.Verifier.Length == 0)
            throw new NfsException("RPCSEC_GSS completed context verifier body is empty.");

        Span<byte> seqWindowBytes = stackalloc byte[sizeof(uint)];
        BinaryPrimitives.WriteUInt32BigEndian(seqWindowBytes, seqWindow);
        bool verified;
        try
        {
            verified = RpcSecGssMechanism.VerifyMic(
                mechanism,
                seqWindowBytes.ToArray(),
                reply.Verifier,
                RpcSecGssConstants.DefaultQop);
        }
        catch (Exception)
        {
            throw new NfsException("RPCSEC_GSS completed context verifier mechanism failed to verify seq_window; mechanism details were redacted.");
        }

        if (!verified)
            throw new NfsException("RPCSEC_GSS completed context verifier MIC mismatch for seq_window.");
    }
}
