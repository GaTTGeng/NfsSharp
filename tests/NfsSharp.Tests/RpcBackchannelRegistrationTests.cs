using NfsSharp.Client;
using NfsSharp.Protocol;

namespace NfsSharp.Tests;

public sealed class RpcBackchannelRegistrationTests
{
    [Fact]
    public async Task RegistrationRequiresAnExistingConnectionAndCannotBeReplaced()
    {
        await using var rpc = new RpcClient(new MemoryStream(), NfsClientOptions.Default);

        rpc.EnableCallbackHandler(_ => [], 1024, 1024);
        Assert.Throws<InvalidOperationException>(() => rpc.EnableCallbackHandler(_ => [], 1024, 1024));
        await rpc.CloseActiveConnectionAsync();

        var error = Assert.Throws<NfsException>(() => rpc.EnableCallbackHandler(_ => [], 1024, 1024));
        Assert.Contains("not established", error.Message);
    }

    [Fact]
    public async Task RegistrationDoesNotStartOrAttachToRpcSecGss()
    {
        var options = NfsClientOptions.Default with
        {
            GssMechanismFactory = () => throw new InvalidOperationException("Registration must not start GSS.")
        };
        await using var rpc = new RpcClient(new MemoryStream(), options);

        var error = Assert.Throws<NfsException>(() => rpc.EnableCallbackHandler(_ => [], 1024, 1024));
        Assert.Contains("only for AUTH_SYS", error.Message);
    }
}
