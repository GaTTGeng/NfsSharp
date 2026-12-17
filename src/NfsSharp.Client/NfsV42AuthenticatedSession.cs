using NfsSharp.Protocol;

namespace NfsSharp.Client;

/// <summary>
/// Internal bring-up over a caller-provided, exclusive connected stream.
/// No port discovery, fallback, credential lookup, or public routing.
/// </summary>
internal sealed class NfsV42AuthenticatedSession : IAsyncDisposable
{
    private readonly RpcClient _rpc;
    private readonly RpcSecGssSession _gss;
    private NfsV41Session? _nfs;
    private NfsV4Client? _files;
    private int _closed;

    private NfsV42AuthenticatedSession(RpcClient rpc, RpcSecGssSession gss)
    {
        _rpc = rpc;
        _gss = gss;
    }

    internal static async Task<NfsV42AuthenticatedSession> OpenAsync(
        string server, Stream stream, NfsClientOptions options, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(server))
            throw new ArgumentException("Server name is required.", nameof(server));
        options.Validate(allowDirectNfs: true);
        if (!options.EnableExperimentalNfsV42 || options.PortmapPort != 0 ||
            options.GssMechanism is null || options.GssMechanismFactory is not null)
            throw new ArgumentException("An explicit direct v4.2 configuration and GSS mechanism are required.", nameof(options));

        options = options with { MaxRetries = 0, MaxOutstandingRpcCallsPerConnection = 1 };
        var gss = new RpcSecGssSession(options, nfsMajorVersion: 4);
        var session = new NfsV42AuthenticatedSession(new RpcClient(stream, options, gss), gss);
        try
        {
            await gss.EstablishAsync(server, session._rpc, ct);
            if (!gss.IsEstablished)
                throw new NfsException("RPCSEC_GSS context was not established.");
            // The private Kerberos profiles do not advertise operation fencing.
            session._nfs = await NfsV41Session.OpenAsync(
                session._rpc, ct, minorVersion: 2, negotiateFencing: false);
            var reply = await session._nfs.CompoundAsync("fresh-client", ct,
                (NfsV4Op.ReclaimComplete, w => w.Bool(false)));
            if (reply.Status != NfsV4Status.Ok)
                throw new NfsException("RECLAIM_COMPLETE failed.", reply.Status);
            session._files = NfsV4Client.BorrowAuthenticatedV42(options, session._rpc, session._nfs);
            return session;
        }
        catch
        {
            try { await session.DisposeAsync(); }
            catch { /* Preserve the setup failure. */ }
            throw;
        }
    }

    internal Task<int> WriteAndCommitAsync(string path, byte[] data, CancellationToken ct) =>
        Files().OpenWriteCloseAsync(path, 0, data, NfsWriteStableHow.FileSync, ct);

    internal Task<byte[]> ReadAsync(string path, uint count, CancellationToken ct) =>
        Files().ReadAsync(path, 0, count, ct);

    // Explicit advisory query on an already-known current filehandle. This
    // does not select credentials, handle WRONGSEC, or authorize another call.
    internal Task RequireKerberosSecInfoAsync(ReadOnlyMemory<byte> currentFileHandle, CancellationToken ct)
    {
        if (Volatile.Read(ref _closed) != 0 || _nfs is not { } nfs)
            throw new ObjectDisposedException(nameof(NfsV42AuthenticatedSession));
        return nfs.RequireKerberosSecInfoAsync(currentFileHandle, ct);
    }

    // Resolve one known object on the same protected session before querying its handle.
    internal async Task RequireKerberosSecInfoForRootFileAsync(string name, CancellationToken ct)
    {
        if (Volatile.Read(ref _closed) != 0 || _nfs is not { } nfs)
            throw new ObjectDisposedException(nameof(NfsV42AuthenticatedSession));
        NfsPathResolver.ValidateName(name);
        var pinned = _rpc.RequireProtectedV4Kerberos();
        var response = await nfs.CompoundAsync("kerberos-filehandle", ct,
            (NfsV4Op.PutRootFh, null), (NfsV4Op.Lookup, w => w.Str(name)), (NfsV4Op.GetFh, null));
        if (response.Status != NfsV4Status.Ok)
            throw new NfsException("Could not get the protected filehandle for SECINFO_NO_NAME.", response.Status);
        if (_rpc.RequireProtectedV4Kerberos() != pinned)
            throw new NfsException("The protected Kerberos context changed during filehandle lookup.");

        var result = response.Results[^1].Data!;
        var handle = result.Opaque(128);
        if (handle.Length == 0 || result.Remaining != 0)
            throw new NfsException("The protected GETFH did not return one usable filehandle.");
        await RequireKerberosSecInfoAsync(handle, ct);
    }

    private NfsV4Client Files() =>
        Volatile.Read(ref _closed) == 0 && _files is { } files
            ? files
            : throw new ObjectDisposedException(nameof(NfsV42AuthenticatedSession));

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _closed, 1) != 0)
            return;
        try
        {
            using var nfsDeadline = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            if (_nfs is { IsRetired: false })
                await _nfs.CloseAsync(nfsDeadline.Token);
        }
        finally
        {
            try
            {
                if (_gss.IsEstablished)
                {
                    using var gssDeadline = new CancellationTokenSource(TimeSpan.FromSeconds(3));
                    await _gss.DestroyAsync(_rpc, gssDeadline.Token);
                }
            }
            finally
            {
                _gss.Dispose();
                await _rpc.DisposeAsync();
            }
        }
    }
}
