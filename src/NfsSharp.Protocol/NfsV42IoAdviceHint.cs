namespace NfsSharp.Protocol;

/// <summary>Bit numbers for RFC 7862 IO_ADVISE; the server may ignore or replace them.</summary>
internal enum NfsV42IoAdviceHint : uint
{
    Normal = 0,
    Sequential = 1,
    SequentialBackwards = 2,
    Random = 3,
    WillNeed = 4,
    WillNeedOpportunistic = 5,
    DontNeed = 6,
    NoReuse = 7,
    Read = 8,
    Write = 9,
    InitializeProximity = 10
}
