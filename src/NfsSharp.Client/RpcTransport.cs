using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Logging;
using NfsSharp.Protocol;

namespace NfsSharp.Client;

/// <summary>Opens TCP connections to the server and frames RPC messages with record marking.</summary>
internal sealed class RpcTransport
{
    private readonly IPAddress _address;
    private readonly NfsClientOptions _options;
    private long _generation;

    internal RpcTransport(IPAddress address, NfsClientOptions options)
    {
        _address = address;
        _options = options;
    }

    internal static async Task<RpcTransport> CreateAsync(
        string server,
        NfsClientOptions options,
        CancellationToken ct) =>
        new(await ResolveAddressAsync(server, ct), options);

    /// <summary>Connect to <paramref name="port"/> and wrap the socket in a multiplexed RPC connection.</summary>
    internal async Task<RpcConnection> OpenAsync(int port, CancellationToken ct)
    {
        var socket = await ConnectSocketAsync(_address, port, _options.UsePrivilegedSourcePort, ct);
        ApplySocketOptions(socket, _options);
        return new RpcConnection(
            socket,
            Interlocked.Increment(ref _generation),
            _options.MaxOutstandingRpcCallsPerConnection,
            _options.Logger,
            _options.CommandTimeout);
    }

    /// <summary>Write one RPC message as a single last-fragment record (RFC 5531 record marking).</summary>
    internal static async Task SendRecordAsync(Stream stream, ReadOnlyMemory<byte> message, CancellationToken ct)
    {
        if (message.Length > RpcRecordStream.MaxRecordLength)
            throw new NfsException($"RPC record length {message.Length} exceeds the configured limit.");

        // High bit marks the last (only) fragment; the low 31 bits are the length.
        var header = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(header, 0x8000_0000u | (uint)message.Length);
        await stream.WriteAsync(header, ct);
        await stream.WriteAsync(message, ct);
        await stream.FlushAsync(ct);
    }

    internal static Task<byte[]> ReceiveRecordAsync(Stream stream, CancellationToken ct) =>
        RpcRecordStream.ReceiveAsync(stream, ct);

    internal static Task<byte[]> ReceiveRecordAsync(Stream stream, CancellationToken ct, TimeSpan completionTimeout) =>
        RpcRecordStream.ReceiveAsync(stream, ct, completionTimeout);

    /// <summary>Connect a TCP socket, preferring a privileged source port when requested.</summary>
    private static async Task<Socket> ConnectSocketAsync(
        IPAddress address,
        int port,
        bool usePrivilegedSourcePort,
        CancellationToken ct)
    {
        if (usePrivilegedSourcePort)
        {
            // Some insecure NFS exports require a source port below 1024 (the classic
            // "secure port" convention); ports are tried at random to reduce collisions.
            for (var attempt = 0; attempt < 12; attempt++)
            {
                var sourcePort = 1023 - Random.Shared.Next(0, 512);
                var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
                try
                {
                    var any = address.AddressFamily == AddressFamily.InterNetworkV6
                        ? IPAddress.IPv6Any
                        : IPAddress.Any;
                    socket.Bind(new IPEndPoint(any, sourcePort));
                    await socket.ConnectAsync(address, port, ct);
                    return socket;
                }
                catch (SocketException)
                {
                    socket.Dispose();
                }
                catch
                {
                    socket.Dispose();
                    throw;
                }
            }
        }

        var fallback = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            await fallback.ConnectAsync(address, port, ct);
            return fallback;
        }
        catch
        {
            fallback.Dispose();
            throw;
        }
    }

    private static void ApplySocketOptions(Socket socket, NfsClientOptions options)
    {
        if (options.TcpNoDelay)
            socket.NoDelay = true;

        if (!options.TcpKeepAlive)
            return;

        socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true);
        var interval = (int)options.KeepAliveInterval.TotalSeconds;
        if (interval <= 0)
            return;

        try
        {
            socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveInterval, interval);
            socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveTime, interval);
            socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveRetryCount, 3);
        }
        catch (SocketException)
        {
            // Not all platforms support every TCP keepalive option; best-effort.
        }
    }

    private static async Task<IPAddress> ResolveAddressAsync(string server, CancellationToken ct)
    {
        if (IPAddress.TryParse(server, out var direct))
            return direct;

        var addresses = await Dns.GetHostAddressesAsync(server, ct);
        return addresses.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork)
               ?? addresses.FirstOrDefault()
               ?? throw new NfsException($"Unable to resolve NFS server: {server}");
    }
}

/// <summary>One TCP connection multiplexing forward replies and an optional reverse call handler.</summary>
internal sealed class RpcConnection : IAsyncDisposable
{
    private const uint RpcCall = 0;
    private const uint RpcReply = 1;
    private const int DirectionHeaderBytes = 2 * sizeof(uint);
    private const int MinimumCallBytes = 10 * sizeof(uint);
    private const int MinimumReplyBytes = 5 * sizeof(uint);
    private static readonly TimeSpan MaxCallbackReplyTime = TimeSpan.FromSeconds(10);

    private sealed record CallbackHandler(Func<ReadOnlyMemory<byte>, byte[]> Handle,
        int MaxCallBytes, int MaxReplyBytes);

    private readonly Socket? _socket;
    private readonly ILogger? _logger;
    private readonly SemaphoreSlim _inFlightLimit;
    private readonly ConcurrentDictionary<uint, TaskCompletionSource<byte[]>> _pendingCalls = new();
    private readonly SemaphoreSlim _sendLock = new(1, 1);
    private readonly CancellationTokenSource _lifetime = new();
    private readonly TimeSpan _recordCompletionTimeout;
    // ReSharper disable once ChangeFieldTypeToSystemThreadingLock
    private readonly object _receiveSync = new();
    private Task? _receiveLoop;
    private CallbackHandler? _callbackHandler;
    private Exception? _failure;
    private int _disposed;
    private int _pendingCallCount;
    private int _pendingCallHighWaterMark;

    internal RpcConnection(
        Socket socket,
        long generation,
        int maxOutstandingCalls,
        ILogger? logger = null,
        TimeSpan recordCompletionTimeout = default)
    {
        _socket = socket;
        _logger = logger;
        _recordCompletionTimeout = recordCompletionTimeout;
        _inFlightLimit = new SemaphoreSlim(maxOutstandingCalls);
        Stream = new NetworkStream(socket, ownsSocket: false);
        Generation = generation;
    }

    internal RpcConnection(
        Stream stream,
        long generation = 1,
        int maxOutstandingCalls = 32,
        ILogger? logger = null,
        TimeSpan recordCompletionTimeout = default)
    {
        _logger = logger;
        _recordCompletionTimeout = recordCompletionTimeout;
        _inFlightLimit = new SemaphoreSlim(maxOutstandingCalls);
        Stream = stream;
        Generation = generation;
    }

    // Shared with RpcClient and protocol test fixtures.
    // ReSharper disable once MemberCanBePrivate.Global
    internal Stream Stream { get; }
    internal long Generation { get; }
    internal bool IsHealthy => Volatile.Read(ref _disposed) == 0 && Volatile.Read(ref _failure) is null;
    internal Exception? Failure => Volatile.Read(ref _failure);
    internal int PendingCallCount => Volatile.Read(ref _pendingCallCount);
    internal int PendingCallHighWaterMark => Volatile.Read(ref _pendingCallHighWaterMark);

    internal Task WaitForCallSlotAsync(CancellationToken ct) => _inFlightLimit.WaitAsync(ct);
    internal void ReleaseCallSlot() => _inFlightLimit.Release();

    /// <summary>Install a bounded CALL handler on this connection generation only.</summary>
    /// <remarks>The handler validates the RPC and procedure, runs inline, and must not block or issue RPCs.</remarks>
    internal void EnableCallbackHandler(Func<ReadOnlyMemory<byte>, byte[]> handler,
        int maxCallRecordBytes, int maxReplyRecordBytes)
    {
        ArgumentNullException.ThrowIfNull(handler);
        if (maxCallRecordBytes is < MinimumCallBytes or > RpcRecordStream.MaxRecordLength)
            throw new ArgumentOutOfRangeException(nameof(maxCallRecordBytes));
        if (maxReplyRecordBytes is < MinimumReplyBytes or > RpcRecordStream.MaxRecordLength)
            throw new ArgumentOutOfRangeException(nameof(maxReplyRecordBytes));
        if (!IsHealthy)
            throw Failure ?? new NfsException($"RPC connection generation {Generation} is closed.");

        var configuration = new CallbackHandler(handler, maxCallRecordBytes, maxReplyRecordBytes);
        if (Interlocked.CompareExchange(ref _callbackHandler, configuration, null) is not null)
            throw new InvalidOperationException("This RPC connection already has a callback handler.");
    }

    /// <summary>Register a waiter for <paramref name="xid"/>; false means the XID is already in flight.</summary>
    internal bool TryRegister(uint xid, out TaskCompletionSource<byte[]> pending)
    {
        pending = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
        if (Volatile.Read(ref _disposed) != 0 || _failure is not null)
            throw _failure ?? new NfsException($"RPC connection generation {Generation} is closed.");

        if (!_pendingCalls.TryAdd(xid, pending))
            return false;

        UpdateHighWaterMark(Interlocked.Increment(ref _pendingCallCount));

        // Re-check after insert: a concurrent FailConnection must not leave this waiter stranded.
        var failure = _failure;
        if (Volatile.Read(ref _disposed) != 0 || failure is not null)
        {
            TryRemovePending(xid, pending);
            throw failure ?? new NfsException($"RPC connection generation {Generation} is closed.");
        }

        return true;
    }

    private void UpdateHighWaterMark(int count)
    {
        var observed = Volatile.Read(ref _pendingCallHighWaterMark);
        while (count > observed)
        {
            var previous = Interlocked.CompareExchange(ref _pendingCallHighWaterMark, count, observed);
            if (previous == observed)
                return;
            observed = previous;
        }
    }

    private void TryRemovePending(uint xid, TaskCompletionSource<byte[]> pending)
    {
        if (!_pendingCalls.TryRemove(new KeyValuePair<uint, TaskCompletionSource<byte[]>>(xid, pending)))
            return;

        Interlocked.Decrement(ref _pendingCallCount);
    }

    internal void RemovePending(uint xid, TaskCompletionSource<byte[]> pending) =>
        TryRemovePending(xid, pending);

    /// <summary>Write the CALL record and await the matching REPLY for <paramref name="xid"/>.</summary>
    internal async Task<byte[]> SendAndReceiveAsync(
        uint xid,
        TaskCompletionSource<byte[]> pending,
        byte[] request,
        CancellationToken ct) =>
        await SendAndReceiveAsync(xid, pending, () => request, ct);

    /// <summary>Build and send a CALL under the connection send lock, then await its matching REPLY.</summary>
    internal async Task<byte[]> SendAndReceiveAsync(
        uint xid,
        TaskCompletionSource<byte[]> pending,
        Func<byte[]> requestFactory,
        CancellationToken ct,
        Action? afterRequestWriteAttempt = null)
    {
        try
        {
            await _sendLock.WaitAsync(ct);
            try
            {
                ct.ThrowIfCancellationRequested();
                if (_failure is { } failure)
                    throw failure;

                // Once a record write begins, call cancellation must interrupt it. A
                // partial record makes the shared byte stream unusable, so fail the
                // connection before returning the caller's cancellation.
                var request = requestFactory();
                using var sendCts = CancellationTokenSource.CreateLinkedTokenSource(ct, _lifetime.Token);
                try
                {
                    try
                    {
                        await RpcTransport.SendRecordAsync(Stream, request, sendCts.Token);
                    }
                    finally
                    {
                        afterRequestWriteAttempt?.Invoke();
                    }
                    EnsureReceiveLoopStarted();
                }
                catch (OperationCanceledException) when (Volatile.Read(ref _failure) is { } storedFailure)
                {
                    throw storedFailure;
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    FailConnection(new NfsException(
                        $"RPC send was canceled on connection generation {Generation} after the record write began.",
                        new IOException("The RPC record may be incomplete.")));
                    throw;
                }
                catch (Exception ex)
                {
                    var sendFailure = new NfsException(
                        $"RPC send failed on connection generation {Generation}.", ex);
                    FailConnection(sendFailure);
                    throw Volatile.Read(ref _failure) ?? sendFailure;
                }
            }
            finally
            {
                _sendLock.Release();
            }

            return await pending.Task.WaitAsync(ct);
        }
        finally
        {
            TryRemovePending(xid, pending);
        }
    }

    /// <summary>Route REPLY records to their waiters and CALL records only to a configured handler.</summary>
    private async Task ReceiveLoopAsync()
    {
        try
        {
            // Single reader demultiplexing concurrent CALLs; exits only on lifetime cancellation.
            while (!_lifetime.IsCancellationRequested)
            {
                var record = await RpcTransport.ReceiveRecordAsync(
                    Stream,
                    _lifetime.Token,
                    _recordCompletionTimeout);
                if (record.Length < sizeof(uint))
                    throw new NfsException($"RPC reply on connection generation {Generation} is missing its XID.");

                var xid = BinaryPrimitives.ReadUInt32BigEndian(record);
                if (Volatile.Read(ref _callbackHandler) is { } callback)
                {
                    if (record.Length < DirectionHeaderBytes)
                        throw new NfsException($"RPC record on connection generation {Generation} has an incomplete header.");

                    // The directional XID spaces are independent (RFC 5531).
                    var direction = BinaryPrimitives.ReadUInt32BigEndian(record.AsSpan(sizeof(uint)));
                    if (direction == RpcCall)
                    {
                        await ReplyToCallbackAsync(callback, xid, record);
                        continue;
                    }
                    if (direction != RpcReply)
                        throw new NfsException($"RPC record on connection generation {Generation} has an unknown message type.");
                }

                // Without a backchannel the existing reply parser still validates the
                // entire envelope, including the failure path owned by RPCSEC_GSS.
                if (_pendingCalls.TryRemove(xid, out var pending))
                {
                    // Claiming the waiter here also owns the pending-count decrement.
                    Interlocked.Decrement(ref _pendingCallCount);
                    pending.TrySetResult(record);
                }
                else
                {
                    // Unmatched replies are late or duplicate; drop them without failing the connection.
                    _logger?.LogDebug(
                        "Discarded unmatched RPC reply (xid={Xid}, generation={Generation})",
                        xid,
                        Generation);
                }
            }
        }
        catch (OperationCanceledException) when (_lifetime.IsCancellationRequested)
        {
            // Normal connection shutdown.
        }
        catch (Exception ex)
        {
            // Any receive error poisons the shared stream: fail every in-flight call so callers reconnect.
            FailConnection(new NfsException(
                $"RPC receive failed on connection generation {Generation}.", ex));
        }
    }

    private async Task ReplyToCallbackAsync(CallbackHandler callback, uint xid, byte[] record)
    {
        _lifetime.Token.ThrowIfCancellationRequested();
        if (record.Length < MinimumCallBytes || record.Length > callback.MaxCallBytes)
            throw new NfsException("RPC callback request is outside its record bounds.");

        var reply = callback.Handle(record);
        if (reply is null || reply.Length < MinimumReplyBytes || reply.Length > callback.MaxReplyBytes ||
            BinaryPrimitives.ReadUInt32BigEndian(reply) != xid ||
            BinaryPrimitives.ReadUInt32BigEndian(reply.AsSpan(sizeof(uint))) != RpcReply)
            throw new NfsException("RPC callback handler returned an invalid reply envelope.");

        // The reply uses the same writer as forward CALLs, including the connection
        // lifetime token. Time out even if another writer holds the lock.
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(_lifetime.Token);
        var timeout = _recordCompletionTimeout > TimeSpan.Zero && _recordCompletionTimeout < MaxCallbackReplyTime
            ? _recordCompletionTimeout
            : MaxCallbackReplyTime;
        deadline.CancelAfter(timeout);
        try
        {
            await _sendLock.WaitAsync(deadline.Token);
            try
            {
                deadline.Token.ThrowIfCancellationRequested();
                await RpcTransport.SendRecordAsync(Stream, reply, deadline.Token);
            }
            finally
            {
                _sendLock.Release();
            }
        }
        catch (OperationCanceledException ex) when (deadline.IsCancellationRequested && !_lifetime.IsCancellationRequested)
        {
            throw new NfsException("RPC callback reply timed out.", ex);
        }
    }

    private void EnsureReceiveLoopStarted()
    {
        // Lazy single-reader start: the first sent CALL owns demultiplexing for the connection lifetime.
        lock (_receiveSync)
            _receiveLoop ??= ReceiveLoopAsync();
    }

    /// <summary>Poison the connection and fail every pending call with the same cause.</summary>
    private void FailConnection(Exception failure)
    {
        // First failure wins the CAS; later callers keep the original cause for diagnostics.
        if (Interlocked.CompareExchange(ref _failure, failure, null) is not null)
            return;

        // Stop the receive loop and any blocked sends before tearing streams down.
        _lifetime.Cancel();
        try
        {
            Stream.Dispose();
        }
        catch
        {
            // Closing a failed stream is best-effort; the stored failure is authoritative.
        }

        try
        {
            _socket?.Dispose();
        }
        catch
        {
            // Socket disposal is best-effort.
        }

        // Drain every waiter with the same failure so no caller hangs on a reply that will never arrive.
        foreach (var item in _pendingCalls.ToArray())
        {
            if (_pendingCalls.TryRemove(item.Key, out var pending))
            {
                Interlocked.Decrement(ref _pendingCallCount);
                pending.TrySetException(failure);
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;

        FailConnection(new NfsException(
            $"RPC connection generation {Generation} was closed.",
            new IOException("The RPC connection was closed.")));
        try
        {
            await Stream.DisposeAsync();
        }
        catch
        {
            // Disposal is best-effort; the owning RPC layer reports call failures.
        }

        try
        {
            _socket?.Dispose();
        }
        catch
        {
            // Disposal is best-effort.
        }

        try
        {
            var receiveLoop = Volatile.Read(ref _receiveLoop);
            if (receiveLoop is not null)
                await receiveLoop;
        }
        catch
        {
            // The receive loop owns and reports its pending-call failures.
        }

        _lifetime.Dispose();
    }
}
