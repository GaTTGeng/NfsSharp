namespace NfsSharp.Client;

/// <summary>Server-advertised NFSv4 limits for an object's filesystem, in bytes.</summary>
/// <param name="MaxRead">Maximum bytes returned by a READ, or null when not returned.</param>
/// <param name="MaxWrite">Maximum bytes accepted by a WRITE, or null when not returned.</param>
public sealed record NfsV4IoLimits(ulong? MaxRead, ulong? MaxWrite);
