using NfsSharp.Client;
using NfsSharp.Protocol;

namespace NfsSharp.Tests;

public partial class RpcSecGssTests
{
    private static readonly byte[] FixtureKerberosOid = Convert.FromHexString("2A864886F712010202");
    private static readonly byte[] FixtureSecurityHandle = Convert.FromHexString("FE0123456789ABCD");

    [Theory]
    [InlineData("integrity")]
    [InlineData("privacy")]
    [InlineData("different-oid")]
    [InlineData("different-qop")]
    [InlineData("different-service")]
    [InlineData("auth-sys-only")]
    [InlineData("wrongsec")]
    [InlineData("none-context")]
    [InlineData("different-context")]
    public async Task PrivateV42SecInfoNoNameConfirmsOnlyTheAlreadyProtectedKerberosProfile(string scenario)
    {
        var service = scenario switch
        {
            "privacy" => RpcSecGssService.Privacy,
            "none-context" => RpcSecGssService.None,
            _ => RpcSecGssService.Integrity
        };
        var canQuery = scenario is not ("none-context" or "different-context");
        var mechanism = new FakeGssMechanism
        {
            MechanismOid = scenario == "different-context" ? [0x2a] : FixtureKerberosOid
        };
        var options = PrivateV42Options(mechanism) with { GssService = service };
        var sessionId = Convert.FromHexString("1234123412341234ABCDABCDABCDABCD");
        const uint window = 16;
        var frames = new List<byte[]>
        {
            ContextReply(1, 6, FakeGssMechanism.Mac(UIntBytes(window), 0), ContextHandle, 0, 0, window, []),
            WrapSecInfoReply(2, "ExchangeId", 0, (42u, 0u, w =>
            {
                w.ULong(7); w.UInt(1); w.UInt(0x10000); w.UInt(0);
                w.ULong(0); w.Opaque([]); w.Opaque([]); w.UInt(0);
            })),
            WrapSecInfoReply(3, "CreateSession", 0, (43u, 0u, w =>
            {
                w.FixedBytes(sessionId); w.UInt(1); w.UInt(0);
                for (var channel = 0; channel < 2; channel++)
                    foreach (var word in new uint[] { 0, 65536, 65536, 4096, 16, 1, 0 })
                        w.UInt(word);
            })),
            WrapSecInfoReply(4, "fresh-client", 0, (53u, 0u, w => Sequence(w, 1)), (58u, 0u, _ => { }))
        };
        if (canQuery)
        {
            if (scenario == "wrongsec")
                frames.Add(WrapSecInfoReply(5, "kerberos-secinfo", 10016,
                    (53u, 0u, w => Sequence(w, 2)), (22u, 10016u, _ => { })));
            else
                frames.Add(WrapSecInfoReply(5, "kerberos-secinfo", 0,
                    (53u, 0u, w => Sequence(w, 2)), (22u, 0u, _ => { }), (52u, 0u, WriteSecInfoResult)));
        }
        var destroy = (uint)frames.Count + 1;
        frames.Add(WrapSecInfoReply(destroy, "DestroySession", 0, (44u, 0u, _ => { })));
        frames.Add(WrapSecInfoReply(destroy + 1, "DestroyClientId", 0, (57u, 0u, _ => { })));
        frames.Add(WrapSecInfoReply(destroy + 2, null, 0));
        using var stream = new ContextReplyStream(frames.ToArray());
        var session = await NfsV42AuthenticatedSession.OpenAsync("fixture.example", stream, options, CancellationToken.None);
        if (scenario is "integrity" or "privacy")
            await session.RequireKerberosSecInfoAsync(FixtureSecurityHandle, CancellationToken.None);
        else
        {
            var rejected = await Assert.ThrowsAsync<NfsException>(() =>
                session.RequireKerberosSecInfoAsync(FixtureSecurityHandle, CancellationToken.None));
            if (scenario == "wrongsec")
                Assert.Equal(NfsV4Status.WrongSec, rejected.Status);
        }
        await session.DisposeAsync();

        var sent = ReadCallFrames(stream.Written);
        Assert.Equal(frames.Count, sent.Count);
        if (canQuery)
        {
            var query = sent[4];
            Assert.Equal(5u, query.UInt()); Assert.Equal(0u, query.UInt()); Assert.Equal(2u, query.UInt());
            Assert.Equal(100003u, query.UInt()); Assert.Equal(4u, query.UInt()); Assert.Equal(1u, query.UInt());
            Assert.Equal(6u, query.UInt());
            var cred = new XdrReader(query.Opaque());
            Assert.Equal(1u, cred.UInt()); Assert.Equal(0u, cred.UInt()); // GSS version and DATA procedure
            Assert.Equal(4u, cred.UInt()); Assert.Equal((uint)service, cred.UInt());
            Assert.Equal(ContextHandle, cred.Opaque()); Assert.Equal(0, cred.Remaining);
            Assert.Equal(6u, query.UInt()); Assert.NotEmpty(query.Opaque());
            var envelope = query.Opaque();
            byte[] arguments;
            if (service == RpcSecGssService.Integrity)
            {
                Assert.Equal(FakeGssMechanism.Mac(envelope, 0), query.Opaque());
                arguments = envelope;
            }
            else
                arguments = mechanism.UnwrapPrivacy(envelope, 0).Data!;
            Assert.Equal(0, query.Remaining);
            var body = new XdrReader(arguments);
            Assert.Equal(4u, body.UInt()); // protected RPCSEC_GSS sequence
            Assert.Equal("kerberos-secinfo", body.Str());
            Assert.Equal(2u, body.UInt()); Assert.Equal(3u, body.UInt());
            Assert.Equal(53u, body.UInt()); Assert.Equal(sessionId, body.FixedBytes(16));
            Assert.Equal(2u, body.UInt()); Assert.Equal(0u, body.UInt()); Assert.Equal(0u, body.UInt());
            Assert.False(body.Bool());
            Assert.Equal(22u, body.UInt()); Assert.Equal(FixtureSecurityHandle, body.Opaque());
            Assert.Equal(52u, body.UInt()); Assert.Equal(0u, body.UInt()); // CURRENT_FH and no subsequent operation
            Assert.Equal(0, body.Remaining);
        }

        void Sequence(XdrWriter w, uint slotSequence)
        {
            w.FixedBytes(sessionId);
            w.UInt(slotSequence); w.UInt(0); w.UInt(0); w.UInt(0); w.UInt(0);
        }

        void WriteSecInfoResult(XdrWriter w)
        {
            w.UInt(scenario == "auth-sys-only" ? 1u : 2u);
            w.UInt(1); // AUTH_SYS cannot be selected, even when offered first.
            if (scenario == "auth-sys-only") return;
            w.UInt(6);
            w.Opaque(scenario == "different-oid" ? Convert.FromHexString("2A864886F712010203") : FixtureKerberosOid);
            w.UInt(scenario == "different-qop" ? 1u : 0u);
            w.UInt((uint)(scenario == "different-service" ? RpcSecGssService.None : service));
        }

        byte[] WrapSecInfoReply(uint xid, string? tag, uint status,
            params (uint Op, uint Status, Action<XdrWriter> Encode)[] replies)
        {
            var writer = new XdrWriter();
            var sequence = xid - 1;
            writer.UInt(xid); writer.UInt(1); writer.UInt(0);
            writer.UInt(6); writer.Opaque(FakeGssMechanism.Mac(UIntBytes(sequence), 0)); writer.UInt(0);
            if (tag is null) return writer.ToArray(); // DESTROY has no result body.

            var compound = new XdrWriter();
            if (service != RpcSecGssService.None) compound.UInt(sequence);
            compound.UInt(status);
            compound.Str(tag.PadRight((tag.Length + 3) & ~3));
            compound.UInt((uint)replies.Length);
            foreach (var op in replies)
            {
                compound.UInt(op.Op); compound.UInt(op.Status); op.Encode(compound);
            }
            var data = compound.ToArray();
            switch (service)
            {
                case RpcSecGssService.None:
                    writer.Raw(data);
                    break;
                case RpcSecGssService.Integrity:
                    writer.Opaque(data);
                    writer.Opaque(FakeGssMechanism.Mac(data, 0));
                    break;
                case RpcSecGssService.Privacy:
                    writer.Opaque(mechanism.WrapPrivacy(data, 0).Data!);
                    break;
            }
            return writer.ToArray();
        }
    }

    [Fact]
    public void SecInfoSharedWireKeepsOpaqueFlavorsAndBoundsFlavorCount()
    {
        var literal = new XdrWriter();
        literal.UInt(3); literal.UInt(0); literal.UInt(4242); literal.UInt(6);
        literal.Opaque(FixtureKerberosOid); literal.UInt(0); literal.UInt(2);
        var parsed = NfsV4SecInfoWire.Decode(new XdrReader(literal.ToArray()));
        Assert.Equal([0u, 4242u, 6u], parsed.Select(entry => entry.Flavor).ToArray());
        Assert.True(NfsV4SecInfoWire.ContainsPinnedKerberos(parsed, RpcSecGssService.Integrity));
        Assert.False(NfsV4SecInfoWire.ContainsPinnedKerberos(parsed, RpcSecGssService.Privacy));
        Assert.False(NfsV4SecInfoWire.ContainsPinnedKerberos(parsed, RpcSecGssService.None));
        // A shortened local fixture is diagnosed before allocating or looping over entries.
        Assert.Throws<NfsException>(() =>
            NfsV4SecInfoWire.Decode(new XdrReader([0, 0, 4, 1, 0, 0, 0, 1])));
    }

    [Fact]
    public void StandaloneAndNamedSecInfoKeepTheirPreviousDecodeBehavior()
    {
        var historical = new XdrWriter();
        historical.UInt(1); historical.UInt(6); historical.Opaque(FixtureKerberosOid);
        historical.UInt(98); historical.UInt(99);
        var bytes = historical.ToArray();
        foreach (var op in new[] { NfsV4Op.SecInfo, NfsV4Op.SecInfoNoName })
        {
            var compound = new XdrWriter();
            compound.UInt(0); compound.Str("tag"); compound.UInt(1);
            compound.UInt((uint)op); compound.UInt(0); compound.Raw(bytes);

            Assert.Equal(bytes, NfsV4CompoundResponse.Decode(new XdrReader(compound.ToArray()))
                .Results[0].Data!.ReadRemainingBytes());
            if (op == NfsV4Op.SecInfo)
                Assert.Equal(bytes, NfsV4CompoundResponse.Decode(new XdrReader(compound.ToArray()), "tag", [op])
                    .Results[0].Data!.ReadRemainingBytes());
            else
                Assert.Throws<NfsException>(() =>
                    NfsV4CompoundResponse.Decode(new XdrReader(compound.ToArray()), "tag", [op]));
        }
    }
}
