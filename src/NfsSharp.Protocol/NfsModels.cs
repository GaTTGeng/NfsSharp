using Microsoft.Extensions.Logging;

namespace NfsSharp.Protocol;

/// <summary>NFS file types as defined by RFC 1813 ftype3.</summary>
public enum NfsType
{
    // ReSharper disable once UnusedMember.Global
    // None remains a valid wire value for callers decoding absent or unknown file types.
    None = 0,
    Reg = 1,
    Dir = 2,
    Blk = 3,
    Chr = 4,
    Lnk = 5,
    Sock = 6,
    Fifo = 7
}

/// <summary>Stable write mode used by the NFSv3 WRITE procedure.</summary>
public enum NfsWriteStableHow
{
    Unstable = 0,
    DataSync = 1,
    FileSync = 2
}

/// <summary>ACCESS procedure permission mask.</summary>
[Flags]
public enum NfsAccessMode : uint
{
    None = 0,
    Read = 0x0001,
    Lookup = 0x0002,
    Modify = 0x0004,
    Extend = 0x0008,
    Delete = 0x0010,
    Execute = 0x0020
}

/// <summary>
/// File or directory attributes returned by NFSv3.
/// When decoded from fattr3, all three timestamps are present — including Unix epoch zero.
/// Optional attributes are represented by a null <see cref="NfsFattr"/> (post_op_attr presence flag), not by null timestamps.
/// </summary>
public sealed record NfsFattr(NfsType Type, long Size, DateTime? Mtime)
{
    public uint Mode { get; init; }
    public uint LinkCount { get; init; }
    public uint Uid { get; init; }
    public uint Gid { get; init; }
    // ReSharper disable once UnusedAutoPropertyAccessor.Global
    // Public attribute retained for callers even when this assembly does not read it.
    public ulong Used { get; init; }
    public ulong FileSystemId { get; init; }
    public ulong FileId { get; init; }
    public DateTime? Atime { get; init; }
    public DateTime? Ctime { get; init; }
    /// <summary>Raw NFS access time; preserves nanosecond precision including epoch zero.</summary>
    public NfsTimestamp? AtimeTimestamp { get; init; }
    /// <summary>Raw NFS modification time; preserves nanosecond precision including epoch zero.</summary>
    public NfsTimestamp? MtimeTimestamp { get; init; }
    /// <summary>Raw NFS change time; preserves nanosecond precision including epoch zero.</summary>
    public NfsTimestamp? CtimeTimestamp { get; init; }
}

/// <summary>READDIR entry.</summary>
public sealed record NfsEntry(string Name, ulong FileId);

/// <summary>READDIRPLUS entry with attributes and optional file handle.</summary>
public sealed record NfsEntryPlus(string Name, ulong FileId, NfsFattr? Attr, byte[]? Handle);

/// <summary>LOOKUP/CREATE/MKDIR result containing a file handle and post-operation attributes.</summary>
public sealed record NfsLookup(byte[] Handle, NfsFattr? Attr);

/// <summary>Result of an NFSv3 EXCLUSIVE CREATE. The server can omit the handle and attributes.</summary>
public sealed record NfsExclusiveCreateResult(byte[]? Handle, NfsFattr? Attr);

/// <summary>NFS export advertised by mountd.</summary>
public sealed record NfsExport(string Path, IReadOnlyList<string> Groups);

/// <summary>File system capacity and availability reported by FSSTAT.</summary>
public sealed record NfsFileSystemStat(
    ulong TotalBytes,
    ulong FreeBytes,
    ulong AvailableBytes,
    ulong TotalFiles,
    ulong FreeFiles,
    ulong AvailableFiles,
    TimeSpan InvariantUntil);

/// <summary>Server transfer preferences and feature flags reported by FSINFO.</summary>
public sealed record NfsFileSystemInfo
{
    public uint PreferredReadSize { get; init; }
    public uint MaxReadSize { get; init; }
    public uint ReadMultipleSize { get; init; }
    public uint PreferredWriteSize { get; init; }
    public uint MaxWriteSize { get; init; }
    public uint WriteMultipleSize { get; init; }
    public uint PreferredReaddirSize { get; init; }
    public ulong MaxFileSize { get; init; }
    public TimeSpan TimeDelta { get; init; }
    public uint Properties { get; init; }
}

/// <summary>POSIX path constraints reported by PATHCONF.</summary>
public sealed record NfsPathConf
{
    public uint LinkMax { get; init; }
    public uint NameMax { get; init; }
    public bool NoTrunc { get; init; }
    // ReSharper disable once UnusedAutoPropertyAccessor.Global
    // Public PATHCONF attribute retained for callers even when this assembly does not read it.
    public bool ChownRestricted { get; init; }
    public bool CaseInsensitive { get; init; }
    public bool CasePreserving { get; init; }
}

/// <summary>NFS timestamp preserving raw nfstime3 seconds and nanoseconds precision.</summary>
public readonly record struct NfsTimestamp(uint Seconds, uint Nanoseconds)
{
    /// <summary>Converts to UTC, scaling nanoseconds to 100 ns DateTime ticks.</summary>
    public DateTime ToDateTimeUtc() =>
        DateTimeOffset.FromUnixTimeSeconds(Seconds)
            .AddTicks(Nanoseconds / 100)
            .UtcDateTime;

    /// <summary>Builds a wire timestamp from a DateTime, treating unspecified kinds as UTC.</summary>
    public static NfsTimestamp FromDateTime(DateTime value)
    {
        var utc = value.Kind == DateTimeKind.Unspecified
            ? DateTime.SpecifyKind(value, DateTimeKind.Utc)
            : value.ToUniversalTime();
        var dto = new DateTimeOffset(utc);
        // Reverse the tick scaling: sub-tick precision in the wire nanoseconds is lost.
        return new NfsTimestamp(
            checked((uint)dto.ToUnixTimeSeconds()),
            checked((uint)((dto.Ticks % TimeSpan.TicksPerSecond) * 100)));
    }
}

/// <summary>Optional attributes used by SETATTR/CREATE/MKDIR.</summary>
public sealed record NfsSetAttributes
{
    public uint? Mode { get; init; }
    public uint? Uid { get; init; }
    public uint? Gid { get; init; }
    public ulong? Size { get; init; }
    public DateTime? Atime { get; init; }
    public DateTime? Mtime { get; init; }

    public static NfsSetAttributes FileDefault { get; } = new() { Mode = 0x1A4 };      // 0644
    public static NfsSetAttributes DirectoryDefault { get; } = new() { Mode = 0x1ED }; // 0755
}

/// <summary>Connection and protocol options for the NFS clients.</summary>
public sealed record NfsClientOptions
{
    public static NfsClientOptions Default { get; } = new();

    /// <summary>AUTH_SYS user identifier, encoded as an unsigned 32-bit value.</summary>
    public uint UserId { get; init; }
    /// <summary>AUTH_SYS primary-group identifier, encoded as an unsigned 32-bit value.</summary>
    public uint GroupId { get; init; }
    /// <summary>AUTH_SYS auxiliary groups. At most 16 unsigned 32-bit identifiers are permitted.</summary>
    public IReadOnlyList<uint> AuxiliaryGroups { get; init; } = Array.Empty<uint>();
    public TimeSpan CommandTimeout { get; init; } = TimeSpan.FromSeconds(30);
    public bool UsePrivilegedSourcePort { get; init; } = true;
    public int PortmapPort { get; init; } = 111;
    /// <summary>Legacy option retained for source compatibility. Public direct NFSv4.2 connections no longer require it.</summary>
    public bool EnableExperimentalNfsV42 { get; init; }
    /// <summary>Client cap for NFSv3 READ transfer size.</summary>
    public int MaxReadSize { get; init; } = 128 * 1024;
    /// <summary>Client cap for NFSv3 WRITE transfer size.</summary>
    public int MaxWriteSize { get; init; } = 128 * 1024;
    /// <summary>READDIR/READDIRPLUS dircount hint in bytes.</summary>
    public int ReaddirCount { get; init; } = 32 * 1024;
    /// <summary>Default stable_how value sent with WRITE requests.</summary>
    public NfsWriteStableHow StableHow { get; init; } = NfsWriteStableHow.FileSync;
    /// <summary>Retries after the first attempt for retryable RPC failures.</summary>
    public int MaxRetries { get; init; } = 2;
    /// <summary>Maximum RPCs that may be outstanding on one TCP connection.</summary>
    public int MaxOutstandingRpcCallsPerConnection { get; init; } = 32;
    public TimeSpan RetryDelay { get; init; } = TimeSpan.FromSeconds(1);
    public bool EnableDirectoryCache { get; init; }
    public TimeSpan DirectoryCacheTtl { get; init; } = TimeSpan.FromSeconds(30);
    public bool TcpKeepAlive { get; init; } = true;
    public TimeSpan KeepAliveInterval { get; init; } = TimeSpan.FromSeconds(30);
    public bool TcpNoDelay { get; init; } = true;
    public ILogger? Logger { get; init; }
    /// <summary>Optional GSS mechanism enabling RPCSEC_GSS instead of AUTH_SYS.</summary>
    public IRpcSecGssMechanism? GssMechanism { get; init; }
    /// <summary>Creates an independently owned GSS mechanism for each RPCSEC_GSS session.</summary>
    public Func<IRpcSecGssMechanism>? GssMechanismFactory { get; init; }
    internal bool RequiresLinuxGssMechanism { get; init; }
    /// <summary>RPCSEC_GSS service level requested when a GSS mechanism is configured.</summary>
    public RpcSecGssService GssService { get; init; } = RpcSecGssService.Integrity;
    public GssCredentials? GssCredentials { get; init; }
    public string? GssTargetName { get; init; }

    public void Validate() => Validate(allowDirectNfs: false);

    internal void Validate(bool allowDirectNfs)
    {
        // Hard-fail structural problems first: a null group list would break encoding later.
        if (AuxiliaryGroups is null)
            throw new NfsException("AuxiliaryGroups cannot be null.");
        if (PortmapPort < (allowDirectNfs ? 0 : 1) || PortmapPort > 65535)
            throw new NfsException($"Invalid portmap port: {PortmapPort}.");
        if (CommandTimeout < TimeSpan.Zero)
            throw new NfsException("CommandTimeout cannot be negative.");
        // Transfer-size and readdir caps must be positive or no request could ever make progress.
        if (MaxReadSize <= 0)
            throw new NfsException("MaxReadSize must be greater than zero.");
        if (MaxWriteSize <= 0)
            throw new NfsException("MaxWriteSize must be greater than zero.");
        if (ReaddirCount <= 0)
            throw new NfsException("ReaddirCount must be greater than zero.");
        // Reject undefined enum values instead of sending an unknown stable_how on the wire.
        if (!Enum.IsDefined(typeof(NfsWriteStableHow), StableHow))
            throw new NfsException($"Invalid write stability mode: {StableHow}.");
        // Retry counts may be zero (no retries) but never negative; delays may likewise be zero.
        if (MaxRetries < 0)
            throw new NfsException("MaxRetries cannot be negative.");
        if (MaxOutstandingRpcCallsPerConnection <= 0)
            throw new NfsException("MaxOutstandingRpcCallsPerConnection must be greater than zero.");
        if (RetryDelay < TimeSpan.Zero)
            throw new NfsException("RetryDelay cannot be negative.");
        // Dependent checks: intervals only matter when the feature that uses them is enabled.
        if (EnableDirectoryCache && DirectoryCacheTtl <= TimeSpan.Zero)
            throw new NfsException("DirectoryCacheTtl must be greater than zero when directory caching is enabled.");
        if (TcpKeepAlive && KeepAliveInterval < TimeSpan.Zero)
            throw new NfsException("KeepAliveInterval cannot be negative.");
        // Re-check the AUTH_SYS gids cap here so misconfiguration fails before any RPC is sent.
        if (AuxiliaryGroups.Count > RpcAuthSys.MaxAuxiliaryGroups)
            throw new NfsException($"AUTH_SYS supports at most {RpcAuthSys.MaxAuxiliaryGroups} auxiliary groups.");
        if (GssMechanism is not null && GssMechanismFactory is not null)
            throw new NfsException("Configure either a GSS mechanism or a GSS mechanism factory, not both.");
        if (GssMechanism is NoOpGssMechanism)
            throw new NfsException("NoOpGssMechanism is restricted to deterministic protocol tests and cannot be configured on a client.");

        // Every RPCSEC_GSS data call (including svc_none) needs a header MIC; reject mechanisms
        // that cannot produce one before any call is attempted.
        if (GssMechanism is not null && !RpcSecGssMechanism.CanComputeMic(GssMechanism))
        {
            throw new NfsException(
                "The configured GSS mechanism cannot compute the RPCSEC_GSS data-call header verifier " +
                "(NegotiateGssMechanism does not expose GSS_GetMIC) and cannot be used for any service, including none.");
        }

        // Mechanisms without real GSS integrity/privacy must not claim those services.
        // Applications may provide a mechanism implementing both public extension interfaces.
        // ReSharper disable once SuspiciousTypeConversion.Global
        if (GssMechanism is not null &&
            GssService != RpcSecGssService.None &&
            !RpcSecGssMechanism.ProvidesCryptographicProtection(GssMechanism))
        {
            throw new NfsException(
                "The configured GSS mechanism does not provide cryptographic integrity/privacy " +
                "(NoOpGssMechanism and NegotiateGssMechanism are excluded) and cannot be used with integrity or privacy service.");
        }

        if (GssMechanism is not null &&
            GssService == RpcSecGssService.Privacy &&
            // ReSharper disable once SuspiciousTypeConversion.Global
            GssMechanism is not IRpcSecGssPrivacyMechanism)
        {
            throw new NfsException(
                "RPCSEC_GSS privacy requires a mechanism that reports the negotiated QOP and confidentiality state.");
        }
    }
}

/// <summary>Result of ACCESS procedure — granted access mask.</summary>
// ReSharper disable UnusedType.Global UnusedMember.Global
// This public result record is consumed by SDK callers even though this assembly does not inspect it.
// ReSharper disable once NotAccessedPositionalProperty.Global
// Public protocol result consumed by SDK callers.
public sealed record NfsAccessResult(NfsAccessMode Granted);
// ReSharper restore UnusedType.Global UnusedMember.Global

/// <summary>Result of WRITE procedure — count, committed stability, and write verifier.</summary>
public sealed record NfsWriteResult
{
    // ReSharper disable ReplaceWithFieldKeyword
    // Retain a defensive copy when exposing the verifier to callers.
    private readonly byte[] _writeVerifier;

    public NfsWriteResult(int count, NfsWriteStableHow committed, byte[] writeVerifier)
    {
        // Validate every field before publishing any of them on the immutable record.
        if (count < 0)
            throw new NfsException("WRITE count cannot be negative.");
        if (!Enum.IsDefined(typeof(NfsWriteStableHow), committed))
            throw new NfsException($"Invalid committed write stability mode: {committed}.");
        ArgumentNullException.ThrowIfNull(writeVerifier);
        // Empty is allowed only for local no-op results; a real WRITE always returns 8 verifier bytes.
        if (writeVerifier.Length is not (0 or 8))
            throw new NfsException("WRITE verifier must be empty for local no-op results or exactly 8 bytes.");

        Count = count;
        Committed = committed;
        // Defensive copy so later caller mutation cannot change the stored verifier.
        _writeVerifier = writeVerifier.ToArray();
    }

    public int Count { get; }

    public NfsWriteStableHow Committed { get; }

    /// <summary>Write verifier; a fresh copy per call so callers cannot mutate the stored value.</summary>
    public byte[] WriteVerifier => _writeVerifier.ToArray();
    // ReSharper restore ReplaceWithFieldKeyword
}

/// <summary>Result of COMMIT procedure — write verifier.</summary>
public sealed record NfsCommitResult
{
    // ReSharper disable ReplaceWithFieldKeyword
    // Retain a defensive copy when exposing the verifier to callers.
    private readonly byte[] _writeVerifier;

    public NfsCommitResult(byte[] writeVerifier)
    {
        ArgumentNullException.ThrowIfNull(writeVerifier);
        // COMMIT always returns a full 8-byte verifier on the wire; unlike WRITE there is no empty case.
        if (writeVerifier.Length != 8)
            throw new NfsException("COMMIT verifier must be exactly 8 bytes.");

        // Defensive copy so later caller mutation cannot change the stored verifier.
        _writeVerifier = writeVerifier.ToArray();
    }

    /// <summary>Write verifier; a fresh copy per call so callers cannot mutate the stored value.</summary>
    public byte[] WriteVerifier => _writeVerifier.ToArray();
    // ReSharper restore ReplaceWithFieldKeyword
}

/// <summary>NFS protocol exception with optional nfsstat3/mountstat3 status.</summary>
public sealed class NfsException : Exception
{
    public uint? Status { get; }

    /// <summary>ONC RPC <c>auth_stat</c> value, including RPCSEC_GSS_CREDPROBLEM (13) or CTXPROBLEM (14).</summary>
    public uint? RpcAuthStatus { get; }

    public NfsException(string message) : base(message) { }

    public NfsException(string message, Exception inner) : base(message, inner)
    {
        RpcAuthStatus = inner is NfsException rpcException ? rpcException.RpcAuthStatus : null;
    }

    /// <summary>Creates an RPC authentication failure with its RFC 5531 auth_stat value.</summary>
    /// <param name="message">A redacted failure description.</param>
    /// <param name="inner">The lower-level failure, if any.</param>
    /// <param name="rpcAuthStatus">The RPC auth_stat value.</param>
    public NfsException(string message, Exception? inner, uint rpcAuthStatus) : base(message, inner)
    {
        RpcAuthStatus = rpcAuthStatus;
    }

    public NfsException(string message, uint status) : base(message)
    {
        Status = status;
    }

    /// <summary>True when the NFS status is NOENT (no such file or directory).</summary>
    public bool IsNotFound => Status == NfsV3Status.NoEnt;
}

/// <summary>NFSv3 status values (nfsstat3) defined by RFC 1813.</summary>
// ReSharper disable MemberCanBePrivate.Global
// Status constants are public protocol values for SDK callers.
public static class NfsV3Status
{
    public const uint Ok = 0;
    public const uint Perm = 1;
    public const uint NoEnt = 2;
    public const uint Io = 5;
    public const uint Nxio = 6;
    public const uint Access = 13;
    public const uint Exist = 17;
    public const uint Xdev = 18;
    public const uint NotDir = 20;
    public const uint IsDir = 21;
    public const uint Inval = 22;
    public const uint Fbig = 27;
    public const uint NoSpc = 28;
    public const uint RoFs = 30;
    public const uint Mlink = 31;
    public const uint NamTooLong = 63;
    public const uint NotEmpty = 66;
    public const uint Dquot = 69;
    public const uint Stale = 70;
    public const uint Remote = 71;
    public const uint BadHandle = 10001;
    public const uint NotSync = 10002;
    public const uint BadCookie = 10003;
    public const uint NotSupp = 10004;
    public const uint TooSmall = 10005;
    public const uint ServerFault = 10006;
    public const uint BadType = 10007;
    public const uint Jukebox = 10008;

    public static string Describe(uint status) => status switch
    {
        Ok => "OK",
        Perm => "PERM",
        NoEnt => "NOENT",
        Io => "IO",
        Nxio => "NXIO",
        Access => "ACCESS",
        Exist => "EXIST",
        Xdev => "XDEV",
        NotDir => "NOTDIR",
        IsDir => "ISDIR",
        Inval => "INVAL",
        Fbig => "FBIG",
        NoSpc => "NOSPC",
        RoFs => "ROFS",
        Mlink => "MLINK",
        NamTooLong => "NAMETOOLONG",
        NotEmpty => "NOTEMPTY",
        Dquot => "DQUOT",
        Stale => "STALE",
        Remote => "REMOTE",
        BadHandle => "BADHANDLE",
        NotSync => "NOT_SYNC",
        BadCookie => "BAD_COOKIE",
        NotSupp => "NOTSUPP",
        TooSmall => "TOOSMALL",
        ServerFault => "SERVERFAULT",
        BadType => "BADTYPE",
        Jukebox => "JUKEBOX",
        _ => status.ToString()
    };
}
// ReSharper restore MemberCanBePrivate.Global

/// <summary>mount protocol v3 status values defined by RFC 1813 appendix I.</summary>
// ReSharper disable MemberCanBePrivate.Global
// Status constants are public protocol values for SDK callers.
public static class MountV3Status
{
    public const uint Ok = 0;
    public const uint Perm = 1;
    public const uint NoEnt = 2;
    public const uint Io = 5;
    public const uint Access = 13;
    public const uint NotDir = 20;
    public const uint Inval = 22;
    public const uint NameTooLong = 63;
    public const uint NotSupp = 10004;
    public const uint ServerFault = 10006;

    public static string Describe(uint status) => status switch
    {
        Ok => "OK",
        Perm => "PERM",
        NoEnt => "NOENT",
        Io => "IO",
        Access => "ACCESS",
        NotDir => "NOTDIR",
        Inval => "INVAL",
        NameTooLong => "NAMETOOLONG",
        NotSupp => "NOTSUPP",
        ServerFault => "SERVERFAULT",
        _ => status.ToString()
    };
}
// ReSharper restore MemberCanBePrivate.Global
