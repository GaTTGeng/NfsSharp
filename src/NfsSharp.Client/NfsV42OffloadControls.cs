using NfsSharp.Protocol;

namespace NfsSharp.Client;

internal enum NfsV42OffloadCancelOutcome { Accepted, NoLongerEligible }
internal readonly record struct NfsV42OffloadProgress(ulong Processed, uint? TerminalStatus);
internal sealed record NfsV42PrivateControlledCopy(Task<ulong> Completion, Task<NfsV42OffloadControls?> Controls);

// Created by the private COPY path for exactly one transfer. This carries
// no public stateid, destination selection, session replacement, or retry.
internal sealed class NfsV42OffloadControls(
    Func<CancellationToken, Task<NfsV42OffloadProgress>> status,
    Func<CancellationToken, Task<NfsV42OffloadCancelOutcome>> cancel)
{
    internal Task<NfsV42OffloadProgress> StatusAsync(CancellationToken ct) => status(ct);
    internal Task<NfsV42OffloadCancelOutcome> CancelAsync(CancellationToken ct) => cancel(ct);
}

internal sealed class NfsV42OffloadControlMailbox
{
    private readonly TaskCompletionSource<NfsV42OffloadControls?> _ready =
        new(TaskCreationOptions.RunContinuationsAsynchronously);

    internal Task<NfsV42OffloadControls?> Ready => _ready.Task;
    internal void TryPublish(NfsV42OffloadControls control) => _ready.TrySetResult(control);
    internal void Finish() => _ready.TrySetResult(null);
}

internal sealed partial class NfsV41Session
{
    private sealed class OffloadControlUnavailableException : Exception;

    private NfsV42OffloadControls CreateOffloadControls(NfsV42OffloadIntent intent,
        NfsV42OffloadInitiator initiator, byte[] destination, NfsV4StateId state)
    {
        return new(StatusAsync, CancelAsync);

        async Task<NfsV42OffloadProgress> StatusAsync(CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            if (!intent.CanQueryStatus)
                throw new NfsException("This COPY no longer owns an active offload to query.");
            try
            {
                NfsV42OffloadProgress progress = default;
                await SendControlAsync(NfsV4Op.OffloadStatus, () => intent.CanQueryStatus, reply =>
                {
                    if (reply.Status != NfsV4Status.Ok)
                        throw new NfsException("OFFLOAD_STATUS was rejected; it does not establish COPY completion.", reply.Status);
                    var report = NfsV42OffloadWire.DecodeStatusSuccess(reply.Results[^1].Data!);
                    var observed = intent.ObserveStatus(initiator.SessionId, destination, state, report);
                    if (observed is not (NfsV42OffloadDisposition.Active or NfsV42OffloadDisposition.TerminalReported))
                        throw new NfsException("OFFLOAD_STATUS did not establish current progress on the owned COPY.");
                    progress = new(report.Count, report.CompletionStatus);
                }, ct);
                return progress;
            }
            catch (OffloadControlUnavailableException)
            {
                throw new NfsException("This COPY no longer owns an active offload to query.");
            }
        }

        async Task<NfsV42OffloadCancelOutcome> CancelAsync(CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            if (!intent.CanRequestCancel) return NfsV42OffloadCancelOutcome.NoLongerEligible;
            try
            {
                var outcome = NfsV42OffloadCancelOutcome.NoLongerEligible;
                await SendControlAsync(NfsV4Op.OffloadCancel, intent.TryBeginCancel, reply =>
                {
                    var observed = intent.RecordCancelReply(initiator.SessionId, destination, state, reply.Status);
                    if (observed == NfsV42OffloadDisposition.Closed) return;
                    if (reply.Status != NfsV4Status.Ok)
                        throw new NfsException("OFFLOAD_CANCEL was rejected; no cancellation or COPY outcome is established.", reply.Status);
                    if (observed != NfsV42OffloadDisposition.Completed)
                        throw new NfsException("OFFLOAD_CANCEL could not be correlated to the owned COPY.");
                    outcome = NfsV42OffloadCancelOutcome.Accepted;
                }, ct);
                return outcome;
            }
            catch (OffloadControlUnavailableException)
            {
                return NfsV42OffloadCancelOutcome.NoLongerEligible;
            }
        }

        Task<NfsV4CompoundResponse> SendControlAsync(NfsV4Op op, Func<bool> claim,
            Action<NfsV4CompoundResponse> report, CancellationToken ct) =>
            CompoundCoreAsync(op == NfsV4Op.OffloadStatus ? "private-offload-status" : "private-offload-cancel",
                ct, null, report, () =>
                {
                    if (!HasPrivateOffloadBackchannel || !claim())
                        throw new OffloadControlUnavailableException();
                }, (NfsV4Op.Putfh, w => w.Opaque(destination)),
                (op, w => NfsV42OffloadWire.EncodeStatusOrCancelArgs(w, state)));
    }
}
