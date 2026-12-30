using System.Buffers.Binary;

namespace NfsSharp.Protocol;

/// <summary>NFSv4 operation opcodes (RFC 7530).</summary>
// ReSharper disable UnusedMember.Global
// The enum exposes the complete protocol opcode set, including operations not yet implemented here.
public enum NfsV4Op : uint
{
    Access = 3,
    Close = 4,
    Commit = 5,
    Create = 6,
    DelegPurge = 7,
    DelegReturn = 8,
    GetAttr = 9,
    GetFh = 10,
    Link = 11,
    Lock = 12,
    Lockt = 13,
    Locku = 14,
    Lookup = 15,
    LookupP = 16,
    NVerify = 17,
    Open = 18,
    OpenAttr = 19,
    OpenConfirm = 20,
    OpenDowngrade = 21,
    Putfh = 22,
    PutPubFh = 23,
    PutRootFh = 24,
    Read = 25,
    ReadDir = 26,
    ReadLink = 27,
    Remove = 28,
    Rename = 29,
    Renew = 30,
    RestoreFh = 31,
    SaveFh = 32,
    SecInfo = 33,
    SetAttr = 34,
    SetClientId = 35,
    SetClientIdConfirm = 36,
    Verify = 37,
    Write = 38,
    ReleaseLockOwner = 39,
    // NFSv4.1
    BackchannelCtl = 40,
    BindConnToSession = 41,
    ExchangeId = 42,
    CreateSession = 43,
    DestroySession = 44,
    FreeStateId = 45,
    GetDirDelegation = 46,
    Getdeviceinfo = 47,
    Getdevicelist = 48,
    LayoutCommit = 49,
    LayoutGet = 50,
    LayoutReturn = 51,
    SecInfoNoName = 52,
    Sequence = 53,
    SetSsv = 54,
    TestStateId = 55,
    WantDelegation = 56,
    DestroyClientId = 57,
    ReclaimComplete = 58,
    // NFSv4.2
    Allocate = 59,
    Copy = 60,
    CopyNotify = 61,
    Deallocate = 62,
    IoAdvise = 63,
    LayoutError = 64,
    LayoutStats = 65,
    OffloadCancel = 66,
    OffloadStatus = 67,
    ReadPlus = 68,
    Seek = 69,
    WriteSame = 70,
    Clone = 71,
    Illegal = 10044,
}
// ReSharper restore UnusedMember.Global

/// <summary>NFSv4 status codes (nfsstat4).</summary>
// ReSharper disable MemberCanBePrivate.Global
// Status constants are public protocol values for SDK callers.
public static class NfsV4Status
{
    public const uint Ok = 0;
    public const uint Perm = 1;
    public const uint NoEnt = 2;
    public const uint Io = 5;
    public const uint Nxio = 6;
    public const uint BadType = 10007;
    public const uint Delay = 10008;
    public const uint Same = 10009;
    public const uint Denied = 10010;
    public const uint Expired = 10011;
    public const uint Locked = 10012;
    public const uint Grace = 10013;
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
    public const uint BadHandle = 10001;
    public const uint BadCookie = 10003;
    public const uint NotSupp = 10004;
    public const uint TooSmall = 10005;
    public const uint ServerFault = 10006;
    public const uint FhExpired = 10014;
    public const uint ShareDenied = 10015;
    public const uint WrongSec = 10016;
    public const uint ClidInUse = 10017;
    public const uint Resource = 10018;
    public const uint Moved = 10019;
    public const uint NoFileHandle = 10020;
    public const uint MinorVersMismatch = 10021;
    public const uint StaleClientId = 10022;
    public const uint StaleStateId = 10023;
    public const uint OldStateId = 10024;
    public const uint BadStateId = 10025;
    public const uint BadSeqId = 10026;
    public const uint NotSame = 10027;
    public const uint LockRange = 10028;
    public const uint SymLink = 10029;
    public const uint RestoreFh = 10030;
    public const uint LeaseMoved = 10031;
    public const uint AttrNotSupp = 10032;
    public const uint NoGrace = 10033;
    public const uint ReclaimBad = 10034;
    public const uint ReclaimConflict = 10035;
    public const uint BadXdr = 10036;
    public const uint LocksHeld = 10037;
    public const uint OpenMode = 10038;
    public const uint BadOwner = 10039;
    public const uint BadChar = 10040;
    public const uint BadName = 10041;
    public const uint BadRange = 10042;
    public const uint LockNotSupp = 10043;
    public const uint OpIllegal = 10044;
    public const uint Deadlock = 10045;
    public const uint FileOpen = 10046;
    public const uint AdminRevoked = 10047;
    public const uint CbPathDown = 10048;
    // NFSv4.1 session and recovery statuses (RFC 8881 §15).
    public const uint BadSession = 10052;
    public const uint BadSlot = 10053;
    public const uint SeqMisordered = 10063;
    public const uint RetryUncachedRep = 10068;
    public const uint WrongType = 10083;
    // NFSv4.2 server-to-server and offload statuses (RFC 7863 §2).
    public const uint PartnerNotSupp = 10088;
    public const uint PartnerNoAuth = 10089;
    public const uint UnionNotSupp = 10090;
    public const uint OffloadDenied = 10091;
    public const uint WrongLfs = 10092;
    public const uint BadLabel = 10093;
    public const uint OffloadNoReqs = 10094;

    public static string Describe(uint status) => status switch
    {
        Ok => "OK",
        OffloadNoReqs => "OFFLOAD_NO_REQS",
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
        BadHandle => "BADHANDLE",
        BadCookie => "BAD_COOKIE",
        NotSupp => "NOTSUPP",
        TooSmall => "TOOSMALL",
        ServerFault => "SERVERFAULT",
        BadType => "BADTYPE",
        Delay => "DELAY",
        Same => "SAME",
        Denied => "DENIED",
        Expired => "EXPIRED",
        Locked => "LOCKED",
        Grace => "GRACE",
        FhExpired => "FHEXPIRED",
        ShareDenied => "SHAREDENIED",
        WrongSec => "WRONGSEC",
        ClidInUse => "CLID_INUSE",
        Resource => "RESOURCE",
        Moved => "MOVED",
        NoFileHandle => "NOFILEHANDLE",
        MinorVersMismatch => "MINOR_VERS_MISMATCH",
        StaleClientId => "STALE_CLIENTID",
        BadStateId => "BADSTATEID",
        StaleStateId => "STALE_STATEID",
        OldStateId => "OLD_STATEID",
        BadSeqId => "BAD_SEQID",
        NotSame => "NOT_SAME",
        OpenMode => "OPENMODE",
        BadXdr => "BAD_XDR",
        LockRange => "LOCK_RANGE",
        SymLink => "SYMLINK",
        RestoreFh => "RESTOREFH",
        LeaseMoved => "LEASE_MOVED",
        AttrNotSupp => "ATTRNOTSUPP",
        NoGrace => "NO_GRACE",
        ReclaimBad => "RECLAIM_BAD",
        ReclaimConflict => "RECLAIM_CONFLICT",
        LocksHeld => "LOCKS_HELD",
        BadOwner => "BADOWNER",
        BadChar => "BADCHAR",
        BadName => "BADNAME",
        BadRange => "BAD_RANGE",
        LockNotSupp => "LOCK_NOTSUPP",
        OpIllegal => "OP_ILLEGAL",
        Deadlock => "DEADLOCK",
        FileOpen => "FILE_OPEN",
        AdminRevoked => "ADMIN_REVOKED",
        CbPathDown => "CB_PATH_DOWN",
        BadSession => "BADSESSION",
        BadSlot => "BADSLOT",
        SeqMisordered => "SEQ_MISORDERED",
        RetryUncachedRep => "RETRY_UNCACHED_REP",
        WrongType => "WRONG_TYPE",
        PartnerNotSupp => "PARTNER_NOTSUPP",
        PartnerNoAuth => "PARTNER_NO_AUTH",
        UnionNotSupp => "UNION_NOTSUPP",
        OffloadDenied => "OFFLOAD_DENIED",
        WrongLfs => "WRONG_LFS",
        BadLabel => "BADLABEL",
        _ => status.ToString()
    };
}
// ReSharper restore MemberCanBePrivate.Global

/// <summary>NFSv4 file types.</summary>
// ReSharper disable UnusedMember.Global
// The enum retains all protocol file type values for external decoders.
public enum NfsV4FType : uint
{
    Reg = 1,
    Dir = 2,
    Blk = 3,
    Chr = 4,
    Lnk = 5,
    Sock = 6,
    Fifo = 7,
    AttrDir = 8,
    NamedAttr = 9,
}
// ReSharper restore UnusedMember.Global

/// <summary>NFSv4 bitmap4 for attribute numbers.</summary>
public sealed class NfsV4Bitmap
{
    private readonly uint[] _masks;

    // ReSharper disable MemberCanBePrivate.Global
    // Callers construct bitmaps to compose NFSv4 attribute requests.
    /// <summary>Creates an attribute bitmap from its 32-bit mask words.</summary>
    public NfsV4Bitmap(params uint[] masks)
    {
        ArgumentNullException.ThrowIfNull(masks);
        _masks = masks.ToArray();
    }
    // ReSharper restore MemberCanBePrivate.Global

    /// <summary>Whether the given attribute number is set in the bitmap.</summary>
    public bool HasAttr(uint attrNum)
    {
        var word = attrNum / 32;
        var bit = attrNum % 32;
        return word < _masks.Length && (_masks[word] & (1u << (int)bit)) != 0;
    }

    // ReSharper disable UnusedMember.Global
    // Callers inspect the bitmap words when composing and validating wire requests.
    /// <summary>Copy of the 32-bit mask words.</summary>
    public uint[] Masks => _masks.ToArray();
    // ReSharper restore UnusedMember.Global

    /// <summary>Encodes bitmap4: a word count followed by the big-endian masks.</summary>
    public void Encode(XdrWriter writer)
    {
        writer.UInt((uint)_masks.Length);
        foreach (var mask in _masks)
            writer.UInt(mask);
    }

    /// <summary>Decodes bitmap4: a word count followed by the masks.</summary>
    public static NfsV4Bitmap Decode(XdrReader reader)
    {
        var count = ReadWordCount(reader);
        var masks = new uint[count];
        for (var i = 0; i < count; i++)
            masks[i] = reader.UInt();
        return new NfsV4Bitmap(masks);
    }

    // The implemented minor versions use at most three words. Accept some expansion
    // but check the enclosing record before allocating or iterating over a peer count.
    internal static int ReadWordCount(XdrReader reader)
    {
        var count = reader.UInt();
        if (count > 64 || count > reader.Remaining / 4)
            throw new NfsException($"Invalid NFSv4 bitmap word count: {count}.");
        return (int)count;
    }

    /// <summary>Builds a bitmap from individual attribute numbers.</summary>
    public static NfsV4Bitmap Of(params uint[] attrs)
    {
        ArgumentNullException.ThrowIfNull(attrs);
        if (attrs.Length == 0)
            return new NfsV4Bitmap();

        var masks = new uint[checked((int)(attrs.Max() / 32) + 1)];
        foreach (var attr in attrs)
        {
            var word = checked((int)(attr / 32));
            var bit = attr % 32;
            masks[word] |= 1u << (int)bit;
        }

        return new NfsV4Bitmap(masks);
    }
}

/// <summary>NFSv4 common attribute numbers (RFC 7530 §5.6).</summary>
// ReSharper disable UnusedMember.Global
// Attribute numbers are public protocol constants for callers building bitmap requests.
public static class NfsV4Attr
{
    public const uint SupportedAttrs = 0;
    public const uint Type = 1;
    public const uint FhExpireType = 2;
    public const uint Change = 3;
    public const uint Size = 4;
    public const uint LinkSupport = 5;
    public const uint SymlinkSupport = 6;
    public const uint NamedAttr = 7;
    public const uint Fsid = 8;
    public const uint UniqueHandles = 9;
    public const uint LeaseTime = 10;
    public const uint RdattrError = 11;
    public const uint Acl = 12;
    public const uint Aclsupport = 13;
    public const uint Archive = 14;
    public const uint Cansettime = 15;
    public const uint CaseInsensitive = 16;
    public const uint CasePreserving = 17;
    public const uint ChownRestricted = 18;
    public const uint Filehandle = 19;
    public const uint Fileid = 20;
    public const uint FilesAvail = 21;
    public const uint FilesFree = 22;
    public const uint FilesTotal = 23;
    public const uint FsLocations = 24;
    public const uint Hidden = 25;
    public const uint Homogeneous = 26;
    public const uint Maxfilesize = 27;
    public const uint Maxlink = 28;
    public const uint Maxname = 29;
    public const uint Maxread = 30;
    public const uint Maxwrite = 31;
    public const uint Mimetype = 32;
    public const uint Mode = 33;
    public const uint NoTrunc = 34;
    public const uint Numinlinks = 35;
    public const uint Owner = 36;
    public const uint OwnerGroup = 37;
    public const uint QuotaAvailHard = 38;
    public const uint QuotaAvailSoft = 39;
    public const uint QuotaUsed = 40;
    public const uint Rawdev = 41;
    public const uint SpaceAvail = 42;
    public const uint SpaceFree = 43;
    public const uint SpaceTotal = 44;
    public const uint SpaceUsed = 45;

    /// <summary>The FATTR4_SYSTEM wire identifier (RFC 7531). This constant does not enable typed attribute decoding.</summary>
    public const uint System = 46;

    public const uint TimeAccess = 47;
    public const uint TimeAccessSet = 48;
    public const uint TimeBackup = 49;
    public const uint TimeCreate = 50;
    public const uint TimeDelta = 51;
    public const uint TimeMetadata = 52;
    public const uint TimeModify = 53;
    public const uint TimeModifySet = 54;
    public const uint MountedOnFileid = 55;
    public const uint DirNotifDelay = 56;
    public const uint DirentNotifDelay = 57;
    public const uint Dacl = 58;
    public const uint Sacl = 59;
    public const uint ChangePolicy = 60;
    public const uint FsStatus = 61;
    // NFSv4.1 (RFC 8881 §5.12 and Table 3).
    public const uint FsLayoutType = 62;
    public const uint LayoutHint = 63;
    public const uint LayoutType = 64;
    public const uint LayoutBlksize = 65;
    public const uint LayoutAlignment = 66;
    public const uint FsLocationsInfo = 67;
    public const uint Mdsthreshold = 68;
    public const uint RetentionGet = 69;
    public const uint RetentionSet = 70;
    public const uint RetentevtGet = 71;
    public const uint RetentevtSet = 72;
    public const uint RetentionHold = 73;
    public const uint ModeSetMasked = 74;
    // NFSv4.2 (RFC 7863 §2 and RFC 8276 §8.6).
    public const uint SuppattrExclcreat = 75;
    public const uint FsCharsetCap = 76;
    public const uint CloneBlockSize = 77;
    public const uint SpaceFreed = 78;
    public const uint ChangeAttrType = 79;
    public const uint SecLabel = 80;
    public const uint ModeUmask = 81;
    public const uint XattrSupport = 82;

    // Source-compatible aliases for names published before the registry audit.
    // These aliases are obsolete because their old names described a different wire attribute.
    [Obsolete("Use FsLayoutType. The old name did not describe attribute 62.")]
    public const uint FhPageSize = FsLayoutType;
    [Obsolete("Use LayoutHint. The old name did not describe attribute 63.")]
    public const uint PnfsLayoutType = LayoutHint;
    [Obsolete("Use FsLocationsInfo. The old name did not describe attribute 67.")]
    public const uint LayoutTypes = FsLocationsInfo;
    [Obsolete("SEEK is an operation, not an attribute. Use NfsV4Op.Seek.")]
    public const uint SeekHoleData = CloneBlockSize;
}
// ReSharper restore UnusedMember.Global

/// <summary>NFSv4 COMPOUND request arguments.</summary>
// ReSharper disable PropertyCanBeMadeInitOnly.Global
// Request models remain mutable for serializers and caller-built COMPOUND operations.
public sealed class NfsV4CompoundRequest
{
    // ReSharper disable UnusedAutoPropertyAccessor.Global
    // Callers inspect the tag on request objects after constructing them.
    public string Tag { get; set; } = "";
    // ReSharper restore UnusedAutoPropertyAccessor.Global
    /// <summary>The direct client accepts only minor version zero; later versions require session support.</summary>
    public uint MinorVersion { get; set; }
    public List<NfsV4Operation> Operations { get; set; } = new();
}
// ReSharper restore PropertyCanBeMadeInitOnly.Global

/// <summary>NFSv4 COMPOUND response.</summary>
// ReSharper disable PropertyCanBeMadeInitOnly.Global MemberCanBePrivate.Global AutoPropertyCanBeMadeGetOnly.Global
// Response members are populated during decoding and remain public for SDK consumers.
public sealed class NfsV4CompoundResponse
{
    // ReSharper disable UnusedAutoPropertyAccessor.Global
    // Decoded response tags remain publicly readable by SDK callers.
    public string Tag { get; set; } = "";
    // ReSharper restore UnusedAutoPropertyAccessor.Global
    public uint Status { get; set; }
    public List<NfsV4OperationResult> Results { get; set; } = new();

    /// <summary>Decodes COMPOUND4res: status, tag echo, then the per-operation result array.</summary>
    public static NfsV4CompoundResponse Decode(XdrReader reader) => Decode(reader, null, null);

    internal static NfsV4CompoundResponse Decode(XdrReader reader, string? tag, NfsV4Op[]? expected)
    {
        ArgumentNullException.ThrowIfNull(reader);

        // COMPOUND4res wire order: overall status, echoed tag, then the per-op result array.
        var response = new NfsV4CompoundResponse
        {
            Status = reader.UInt(),
            Tag = reader.Str()
        };

        if (tag is not null && response.Tag != tag)
            throw new NfsException("NFSv4 COMPOUND tag does not match the request.");
        var count = reader.UInt();
        if (count > 4096 || count > reader.Remaining / 8 ||
            (expected is not null && (count > expected.Length ||
                (response.Status == NfsV4Status.Ok && count != expected.Length))))
            throw new NfsException($"Invalid NFSv4 COMPOUND result count: {count}.");

        for (var i = 0; i < count; i++)
        {
            // Every result begins with its operation number and per-op status.
            var op = (NfsV4Op)reader.UInt();
            var status = reader.UInt();
            var last = i == count - 1;
            if (expected is not null && op != expected[i] &&
                !(op == NfsV4Op.Illegal && status == NfsV4Status.OpIllegal))
                throw new NfsException($"NFSv4 COMPOUND op[{i}] expected {expected[i]}, received {op}.");
            if (status != (last ? response.Status : NfsV4Status.Ok))
                throw new NfsException($"NFSv4 COMPOUND op[{i}] {op} status {status} does not match the result prefix.");

            // SETCLIENTID has a clientaddr4 error arm, not a void result.
            if (op == NfsV4Op.SetClientId && status == NfsV4Status.ClidInUse)
            {
                reader.SkipOpaque();
                reader.SkipOpaque();
            }
            response.Results.Add(new NfsV4OperationResult
            {
                Op = op,
                Status = status,
                // SETATTR is a struct, not a success-only union. Its result can report a
                // partially applied attribute bitmap even when the operation fails.
                Data = (op is NfsV4Op.Lock or NfsV4Op.Lockt) && status == NfsV4Status.Denied
                    ? CaptureLockDenied(reader)
                    : op == NfsV4Op.Copy && status == NfsV4Status.OffloadNoReqs
                    ? CaptureCopyRequirements(reader)
                    : status == NfsV4Status.Ok || op == NfsV4Op.SetAttr
                        ? CaptureOperationResult(op, reader, last, expected is not null)
                        : null
            });
        }

        if (expected is not null && reader.Remaining != 0)
            throw new NfsException($"NFSv4 COMPOUND has {reader.Remaining} trailing bytes.");
        return response;
    }

    // The public v4.0 client uses the same table to reject operations it cannot decode.
    internal static bool CanDecodeV40Result(NfsV4Op op) => GetV40ResultCapture(op) is not null;

    private static Action<XdrWriter, XdrReader>? GetV40ResultCapture(NfsV4Op op) => op switch
    {
        NfsV4Op.Lookup or NfsV4Op.Putfh or NfsV4Op.PutRootFh or NfsV4Op.RestoreFh
            or NfsV4Op.SaveFh or NfsV4Op.SetClientIdConfirm => static (_, _) => { },
        NfsV4Op.Access => static (w, r) => { CaptureUInt(w, r); CaptureUInt(w, r); },
        NfsV4Op.Close or NfsV4Op.OpenConfirm => CaptureStateId,
        NfsV4Op.Commit => static (w, r) => CaptureFixedBytes(w, r, 8),
        NfsV4Op.Create => static (w, r) => { CaptureChangeInfo(w, r); CaptureBitmap(w, r); },
        NfsV4Op.GetAttr => CaptureFattr,
        NfsV4Op.GetFh => CaptureOpaque,
        NfsV4Op.Open => CaptureOpenResult,
        NfsV4Op.Read => static (w, r) => { CaptureBool(w, r); CaptureOpaque(w, r); },
        NfsV4Op.ReadDir => CaptureReadDir,
        NfsV4Op.Remove => CaptureChangeInfo,
        NfsV4Op.Rename => static (w, r) => { CaptureChangeInfo(w, r); CaptureChangeInfo(w, r); },
        NfsV4Op.SecInfo => CaptureSecInfo,
        NfsV4Op.SetAttr => CaptureBitmap,
        NfsV4Op.SetClientId => static (w, r) => { CaptureULong(w, r); CaptureFixedBytes(w, r, 8); },
        NfsV4Op.Write => static (w, r) => { CaptureUInt(w, r); CaptureUInt(w, r); CaptureFixedBytes(w, r, 8); },
        _ => null
    };

    /// <summary>
    /// Copies one operation's result payload into a standalone reader while keeping the original
    /// reader positioned at the next operation.
    /// </summary>
    private static XdrReader CaptureOperationResult(NfsV4Op op, XdrReader reader, bool isLast, bool requestKnown)
    {
        var writer = new XdrWriter();
        if (GetV40ResultCapture(op) is { } capture)
        {
            capture(writer, reader);
        }
        else
        {
            // Higher-version layouts used by the standalone decoder and internal sessions
            // do not enable these operations on the public v4.0 client.
            switch (op)
            {
                case NfsV4Op.Clone:
                    break;
                case NfsV4Op.WriteSame:
                    NfsV42WriteSameResult.Decode(reader).Encode(writer);
                    break;
                case NfsV4Op.Copy:
                    CaptureCopyResult(writer, reader);
                    break;
                case NfsV4Op.Sequence when requestKnown:
                    CaptureFixedBytes(writer, reader, 16 + 5 * sizeof(uint));
                    break;
                case NfsV4Op.ReclaimComplete when requestKnown:
                case NfsV4Op.Allocate when requestKnown:
                case NfsV4Op.Deallocate when requestKnown:
                    break;
                case NfsV4Op.OffloadStatus:
                    NfsV42OffloadWire.DecodeStatusSuccess(reader, writer);
                    break;
                case NfsV4Op.CopyNotify:
                    NfsV42OffloadWire.DecodeCopyNotifySuccess(reader, writer);
                    break;
                case NfsV4Op.OffloadCancel:
                    break;
                case NfsV4Op.ReadLink:
                    CaptureOpaque(writer, reader);
                    break;
                case NfsV4Op.Seek:
                    CaptureBool(writer, reader);
                    CaptureULong(writer, reader);
                    break;
                case NfsV4Op.Lock when requestKnown:
                case NfsV4Op.Locku when requestKnown:
                    CaptureStateId(writer, reader);
                    break;
                case NfsV4Op.Lockt when requestKnown:
                case NfsV4Op.FreeStateId when requestKnown:
                    break;
                case NfsV4Op.SecInfoNoName when requestKnown && isLast:
                    NfsV4SecInfoWire.Decode(reader, writer);
                    break;
                case NfsV4Op.SecInfoNoName when requestKnown:
                    throw new NfsException("SECINFO_NO_NAME must be the final operation in this client.");
                case NfsV4Op.Link when requestKnown:
                    CaptureChangeInfo(writer, reader);
                    break;
                case NfsV4Op.ReadPlus when requestKnown:
                    NfsV42ReadPlusResult.Decode(reader, writer);
                    break;
                case NfsV4Op.IoAdvise when requestKnown:
                    CaptureBitmap(writer, reader);
                    break;
                default:
                    // The standalone decoder can preserve opaque data only for the last result.
                    if (!isLast)
                        throw new NfsException($"Cannot decode non-final NFSv4 operation result payload for {op}.");
                    writer.Raw(reader.ReadRemainingBytes());
                    break;
            }
        }

        return new XdrReader(writer.ToArray());
    }

    private static uint CaptureUInt(XdrWriter writer, XdrReader reader)
    {
        var value = reader.UInt();
        writer.UInt(value);
        return value;
    }

    private static void CaptureULong(XdrWriter writer, XdrReader reader)
    {
        var value = reader.ULong();
        writer.ULong(value);
    }

    private static bool CaptureBool(XdrWriter writer, XdrReader reader)
    {
        var value = reader.Bool();
        writer.Bool(value);
        return value;
    }

    private static void CaptureFixedBytes(XdrWriter writer, XdrReader reader, int length) =>
        writer.FixedBytes(reader.FixedBytes(length));

    private static void CaptureOpaque(XdrWriter writer, XdrReader reader) =>
        writer.Opaque(reader.Opaque());

    private static void CaptureString(XdrWriter writer, XdrReader reader) =>
        writer.Str(reader.Str());

    private static void CaptureBitmap(XdrWriter writer, XdrReader reader)
    {
        // bitmap4: word count followed by that many 32-bit words.
        var count = NfsV4Bitmap.ReadWordCount(reader);
        writer.UInt((uint)count);
        for (var i = 0; i < count; i++)
            CaptureUInt(writer, reader);
    }

    private static void CaptureFattr(XdrWriter writer, XdrReader reader)
    {
        // fattr4: attribute bitmap, then the opaque values blob it describes.
        CaptureBitmap(writer, reader);
        CaptureOpaque(writer, reader);
    }

    /// <summary>Captures change_info4: atomic flag, then before/after directory change values.</summary>
    private static void CaptureChangeInfo(XdrWriter writer, XdrReader reader)
    {
        CaptureBool(writer, reader);
        CaptureULong(writer, reader);
        CaptureULong(writer, reader);
    }

    private static XdrReader CaptureLockDenied(XdrReader reader)
    {
        var writer = new XdrWriter();
        NfsV41LockDenied.Decode(reader).Encode(writer);
        return new XdrReader(writer.ToArray());
    }

    private static void CaptureStateId(XdrWriter writer, XdrReader reader)
    {
        // stateid4 is seqid + 12 "other" bytes, re-encoded so the capture stays 16 bytes total.
        CaptureUInt(writer, reader);
        CaptureFixedBytes(writer, reader, 12);
    }

    /// <summary>Captures OPEN4res: stateid, cinfo, rflags, attr bitmap, and delegation.</summary>
    private static void CaptureOpenResult(XdrWriter writer, XdrReader reader)
    {
        CaptureStateId(writer, reader);
        CaptureChangeInfo(writer, reader);
        CaptureUInt(writer, reader); // rflags
        CaptureBitmap(writer, reader);
        CaptureOpenDelegation(writer, reader);
    }

    /// <summary>Captures open_delegation_type4, whose payload varies by delegation type.</summary>
    private static void CaptureOpenDelegation(XdrWriter writer, XdrReader reader)
    {
        var delegationType = CaptureUInt(writer, reader);
        // Payload size varies by delegation type; the type must be known to stay framed.
        switch (delegationType)
        {
            case 0:
                // OPEN_DELEGATE_NONE carries no further fields.
                return;
            case 1:
                // READ delegation: stateid, recall flag, then the ace.
                CaptureStateId(writer, reader);
                CaptureBool(writer, reader);
                CaptureNfsAce(writer, reader);
                return;
            case 2:
                // WRITE delegation adds a space limit before the ace.
                CaptureStateId(writer, reader);
                CaptureBool(writer, reader);
                CaptureSpaceLimit(writer, reader);
                CaptureNfsAce(writer, reader);
                return;
            case 3:
                CaptureOpenNoneDelegation(writer, reader);
                return;
            default:
                throw new NfsException($"Unsupported NFSv4 open delegation type: {delegationType}.");
        }
    }

    /// <summary>Captures OPEN_DELEGATE_NONE; why 1 (space) or 2 (lock) adds a false-warning bool.</summary>
    private static void CaptureOpenNoneDelegation(XdrWriter writer, XdrReader reader)
    {
        var why = CaptureUInt(writer, reader);
        // OPEN_DELEGATE_NONE_EXT reasons 1 (space) and 2 (lock) append a false-warning bool.
        if (why is 1 or 2)
            CaptureBool(writer, reader);
    }

    private static void CaptureSpaceLimit(XdrWriter writer, XdrReader reader)
    {
        var limitBy = CaptureUInt(writer, reader);
        // Discriminate space_limit4: NFILES is one hyper, BYTES_AVAIL is the nbytes hyper.
        switch (limitBy)
        {
            case 1:
                CaptureULong(writer, reader);
                break;
            case 2:
                CaptureUInt(writer, reader);
                CaptureUInt(writer, reader);
                break;
            default:
                throw new NfsException($"Unsupported NFSv4 space limit type: {limitBy}.");
        }
    }

    /// <summary>Captures nfsace4: type, flag, access mask, and who string.</summary>
    private static void CaptureNfsAce(XdrWriter writer, XdrReader reader)
    {
        CaptureUInt(writer, reader);
        CaptureUInt(writer, reader);
        CaptureUInt(writer, reader);
        CaptureString(writer, reader);
    }

    /// <summary>Captures READDIR4res: cookieverf, entries as a true-flagged list, then eof.</summary>
    private static void CaptureReadDir(XdrWriter writer, XdrReader reader)
    {
        CaptureFixedBytes(writer, reader, 8);
        // Entries are a true-flagged list; the terminating false flag carries no entry payload.
        while (CaptureBool(writer, reader))
        {
            CaptureULong(writer, reader);
            CaptureString(writer, reader);
            CaptureFattr(writer, reader);
        }
        CaptureBool(writer, reader); // eof
    }

    /// <summary>Captures SECINFO4res; flavor 6 (RPCSEC_GSS) carries OID, service, and QOP.</summary>
    private static void CaptureSecInfo(XdrWriter writer, XdrReader reader)
    {
        var count = CaptureUInt(writer, reader);
        if (count > 1024 || count > reader.Remaining / 4)
            throw new NfsException($"Invalid NFSv4 SECINFO flavor count: {count}.");
        for (var i = 0; i < count; i++)
        {
            var flavor = CaptureUInt(writer, reader);
            // Only RPCSEC_GSS (flavor 6) appends extra fields; other flavors end at the flavor value.
            if (flavor == 6)
            {
                CaptureOpaque(writer, reader);
                CaptureUInt(writer, reader);
                CaptureUInt(writer, reader);
            }
        }
    }

    private static void CaptureCopyResult(XdrWriter writer, XdrReader reader) =>
        NfsV42CopyResult.Decode(reader).Encode(writer);

    private static XdrReader CaptureCopyRequirements(XdrReader reader)
    {
        var writer = new XdrWriter();
        NfsV42CopyRequirements.Decode(reader).Encode(writer);
        return new XdrReader(writer.ToArray());
    }
}
// ReSharper restore PropertyCanBeMadeInitOnly.Global MemberCanBePrivate.Global AutoPropertyCanBeMadeGetOnly.Global

/// <summary>A single NFSv4 operation in a COMPOUND request.</summary>
// ReSharper disable PropertyCanBeMadeInitOnly.Global
// Operation arguments are mutable so callers can assemble and revise requests.
public sealed class NfsV4Operation
{
    public NfsV4Op Op { get; set; }
    public byte[]? Args { get; set; }
}
// ReSharper restore PropertyCanBeMadeInitOnly.Global

/// <summary>A single NFSv4 operation result in a COMPOUND response.</summary>
// ReSharper disable PropertyCanBeMadeInitOnly.Global
// Results are populated by the decoder and remain public mutable wire models.
public sealed class NfsV4OperationResult
{
    public NfsV4Op Op { get; set; }
    public uint Status { get; set; }
    /// <summary>The operation result payload. Failed SETATTR results carry the attributes-set bitmap.</summary>
    public XdrReader? Data { get; set; }
}
// ReSharper restore PropertyCanBeMadeInitOnly.Global

/// <summary>NFSv4 attributes decoded from a GETATTR result or READDIR entry.</summary>
// ReSharper disable UnusedMember.Global
// Public NFSv4 attribute properties preserve wire data for callers even when this client does not consume it.
// ReSharper disable UnusedAutoPropertyAccessor.Global
// Public wire-model properties are part of the library contract for callers and serializers.
public sealed record NfsV4Fattr
{
    // The direct client decodes attributes in the first two bitmap4 words.
    internal ulong ReturnedAttributeMask { get; init; }

    /// <summary>Whether this reply included the given attribute number.</summary>
    /// <remarks>
    /// This describes only the decoded result, not server capabilities. An object created
    /// by the caller has no reply metadata, so this returns false even for assigned values.
    /// </remarks>
    public bool HasAttribute(uint attributeNumber) =>
        attributeNumber < 64 && (ReturnedAttributeMask & (1UL << (int)attributeNumber)) != 0;

    public NfsV4FType Type { get; init; }
    public ulong Change { get; init; }
    public ulong Size { get; init; }
    public uint LinkSupport { get; init; }
    public uint SymlinkSupport { get; init; }
    public ulong Fileid { get; init; }
    public uint Mode { get; init; }
    public uint Numinlinks { get; init; }
    public string Owner { get; init; } = "";
    public string OwnerGroup { get; init; } = "";
    public ulong SpaceAvail { get; init; }
    public ulong SpaceFree { get; init; }
    public ulong SpaceTotal { get; init; }
    public ulong SpaceUsed { get; init; }
    public ulong Maxfilesize { get; init; }
    public ulong Maxread { get; init; }
    public ulong Maxwrite { get; init; }
    public uint Maxname { get; init; }
    public uint Maxlink { get; init; }
    public DateTime? TimeAccess { get; init; }
    public DateTime? TimeModify { get; init; }
    public DateTime? TimeMetadata { get; init; }
    public uint LeaseTime { get; init; }
    public bool CaseInsensitive { get; init; }
    public bool CasePreserving { get; init; }
    public bool NoTrunc { get; init; }
    public bool ChownRestricted { get; init; }
    public uint[]? SupportedAttrs { get; init; }
    public uint Aclsupport { get; init; }
}
// ReSharper restore UnusedAutoPropertyAccessor.Global
// ReSharper restore UnusedMember.Global

/// <summary>NFSv4 OPEN arguments.</summary>
// ReSharper disable UnusedMember.Global
// Share access values are public protocol options for callers.
public enum NfsV4OpenShareAccess : uint
{
    Read = 1,
    Write = 2,
    Both = 3,
}
// ReSharper restore UnusedMember.Global

/// <summary>NFSv4 OPEN share_deny values.</summary>
// ReSharper disable UnusedMember.Global
// Share-deny values are public protocol options for callers.
[Flags]
public enum NfsV4OpenShareDeny : uint
{
    None = 0,
    Read = 1,
    Write = 2,
    Both = 3,
}
// ReSharper restore UnusedMember.Global

/// <summary>NFSv4 OPEN claim types (open_claim_type4).</summary>
// ReSharper disable UnusedMember.Global
// The enum retains protocol claim values for callers implementing OPEN workflows.
public enum NfsV4OpenClaimType : uint
{
    Null = 0,
    Previous = 1,
    DelegateCur = 2,
    DelegatePrev = 3,
}
// ReSharper restore UnusedMember.Global

/// <summary>NFSv4 CREATE createmode4 values.</summary>
// ReSharper disable UnusedType.Global UnusedMember.Global
// This protocol enum is retained for callers preparing NFSv4 CREATE arguments.
public enum NfsV4CreateMode : uint
{
    Unchecked = 0,
    Guarded = 1,
    Exclusive = 2,
}
// ReSharper restore UnusedType.Global UnusedMember.Global

/// <summary>NFSv4 stateid — 128-bit opaque identifier for file state.</summary>
public sealed class NfsV4StateId
{
    // ReSharper disable once UnusedMember.Global
    // Zero is a public well-known stateid value for callers.
    // ReSharper disable once UseUtf8StringLiteral
    // The byte-array form keeps the exact stateid wire value explicit.
    /// <summary>All-zero stateid used as an explicit "no state" value.</summary>
    public static readonly NfsV4StateId Zero = new([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    // ReSharper disable once UseUtf8StringLiteral
    // The byte-array form keeps the exact stateid wire value explicit.
    /// <summary>Anonymous stateid (all zeros) for share access without an OPEN.</summary>
    public static readonly NfsV4StateId Anonymous = new([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    // ReSharper disable UnusedMember.Global
    // This well-known stateid value is part of the public NFSv4 state model.
    /// <summary>Special stateid (all ones) for operations without explicit state.</summary>
    public static readonly NfsV4StateId Special = new([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
    // ReSharper restore UnusedMember.Global

    private readonly byte[] _data;

    // ReSharper disable UnusedMember.Global
    // Callers encode stateids and inspect the copied opaque bytes.
    /// <summary>Copy of the 16 stateid bytes.</summary>
    public byte[] Data => _data.ToArray();
    // ReSharper restore UnusedMember.Global

    // ReSharper disable MemberCanBePrivate.Global
    // Callers construct stateids from server replies and application state.
    public NfsV4StateId(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);
        if (data.Length != 16)
            throw new ArgumentException("StateId must be exactly 16 bytes.");
        _data = data.ToArray();
    }
    // ReSharper restore MemberCanBePrivate.Global

    /// <summary>Encodes stateid4 as a 32-bit seqid followed by 12 "other" bytes (RFC 7530).</summary>
    public void Encode(XdrWriter writer)
    {
        writer.UInt(BinaryPrimitives.ReadUInt32BigEndian(_data.AsSpan(0, 4)));
        writer.FixedBytes(_data.AsSpan(4, 12));
    }

    /// <summary>Decodes stateid4: 32-bit seqid then 12 "other" bytes (RFC 7530).</summary>
    public static NfsV4StateId Decode(XdrReader reader)
    {
        var data = new byte[16];
        BinaryPrimitives.WriteUInt32BigEndian(data.AsSpan(0, 4), reader.UInt());
        reader.FixedBytes(12).CopyTo(data.AsSpan(4, 12));
        return new NfsV4StateId(data);
    }
}

/// <summary>NFSv4 OPEN result.</summary>
// ReSharper disable UnusedType.Global UnusedMember.Global
// This result model is retained for callers and future NFSv4 client operations.
public sealed class NfsV4OpenResult
{
    public uint Status { get; init; }
    public NfsV4StateId? StateId { get; init; }
    public byte[]? FileHandle { get; init; }
    public NfsV4Fattr? Attributes { get; init; }
    public bool Delegation { get; init; }
}
// ReSharper restore UnusedType.Global UnusedMember.Global

/// <summary>NFSv4 READDIR entry.</summary>
// ReSharper disable UnusedAutoPropertyAccessor.Global
// Public wire-model properties are part of the library contract for callers and serializers.
public sealed class NfsV4DirEntry
{
    public ulong Cookie { get; init; }
    public string Name { get; init; } = "";
    public NfsV4Fattr? Attributes { get; init; }
}
// ReSharper restore UnusedAutoPropertyAccessor.Global

/// <summary>Protocol model only. The direct client does not establish v4.1 or v4.2 sessions.</summary>
// ReSharper disable UnusedType.Global UnusedMember.Global
// Keep the public model available to protocol consumers.
public sealed class NfsV4SessionInfo
{
    public ulong ClientId { get; init; }
    public ulong SequenceId { get; init; }
    public uint SessionId { get; init; }
    public byte[] SessionIdBytes { get; init; } = Array.Empty<byte>();
    public uint[] ChannelAttributes { get; init; } = Array.Empty<uint>();
    public uint LeaseTime { get; init; }
}
// ReSharper restore UnusedType.Global UnusedMember.Global
