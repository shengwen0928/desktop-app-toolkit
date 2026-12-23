using System.Buffers.Binary;
using System.IO;
using System.Net.WebSockets;
using System.Text.Json;

namespace DesktopToolkit.MultiAiOperator;

public static class OperatorFrameProtocol
{
    public const int Version = 2;
}

/// <summary>A decoded desktop frame. Jpeg references the caller-owned WebSocket message buffer.</summary>
public sealed record OperatorFrame(
    long Sequence,
    int? ProtocolVersion,
    int Width,
    int Height,
    DateTimeOffset? CapturedUtc,
    int? OriginX,
    int? OriginY,
    ReadOnlyMemory<byte> Jpeg,
    long? CaptureTimestampQpcTicks,
    long? CaptureTimestampFrequency,
    long? SurfaceReadbackUs,
    long? JpegEncodeUs,
    long? EncodedBytesReadUs,
    long? HumanInputGeneration,
    bool? CapturedAfterHumanInput);

/// <summary>Acknowledges an actor-scoped stop request at the broker's input boundary.</summary>
public sealed record OperatorStopAcknowledgement(long CancelledGeneration, string Boundary, bool InFlightUiaMayComplete);

/// <summary>Helpers for the operator's binary frame envelope and optional frame ACK.</summary>
public static class FrameProtocolClient
{
    /// <summary>Parses a binary message: 4-byte big-endian JSON header length, header, then JPEG bytes.</summary>
    public static OperatorFrame ParseFrame(ReadOnlyMemory<byte> message)
    {
        if (message.Length < sizeof(int)) throw new InvalidDataException("Frame message is shorter than its header prefix.");
        var headerLength = BinaryPrimitives.ReadInt32BigEndian(message.Span[..sizeof(int)]);
        if (headerLength <= 0 || headerLength > message.Length - sizeof(int))
            throw new InvalidDataException("Frame header length is outside the message bounds.");

        using var header = JsonDocument.Parse(message.Slice(sizeof(int), headerLength));
        var root = header.RootElement;
        if (root.GetProperty("type").GetString() != "frame") throw new InvalidDataException("Binary message is not a frame.");
        var jpegOffset = sizeof(int) + headerLength;
        if (jpegOffset == message.Length) throw new InvalidDataException("Frame has no JPEG payload.");

        return new OperatorFrame(
            root.GetProperty("sequence").GetInt64(),
            root.TryGetProperty("protocolVersion", out var version) ? version.GetInt32() : null,
            root.GetProperty("width").GetInt32(),
            root.GetProperty("height").GetInt32(),
            root.TryGetProperty("capturedUtc", out var capturedUtc) ? capturedUtc.GetDateTimeOffset() : null,
            root.TryGetProperty("originX", out var originX) ? originX.GetInt32() : null,
            root.TryGetProperty("originY", out var originY) ? originY.GetInt32() : null,
            message[jpegOffset..],
            root.TryGetProperty("captureTimestampQpcTicks", out var ticks) ? ticks.GetInt64() : null,
            root.TryGetProperty("captureTimestampFrequency", out var frequency) ? frequency.GetInt64() : null,
            root.TryGetProperty("screenCopyUs", out var copyUs) ? copyUs.GetInt64() : null,
            root.TryGetProperty("jpegEncodeUs", out var encodeUs) ? encodeUs.GetInt64() : null,
            root.TryGetProperty("encodedBytesReadUs", out var bytesReadUs) ? bytesReadUs.GetInt64() : null,
            root.TryGetProperty("humanInputGeneration", out var generation) ? generation.GetInt64() : null,
            root.TryGetProperty("capturedAfterHumanInput", out var capturedAfterHumanInput) ? capturedAfterHumanInput.GetBoolean() : null);
    }

    /// <summary>
    /// Sends an ACK after the caller has finished receiving or processing a frame.
    /// The broker reports capture-to-ACK round-trip time, not one-way network latency.
    /// </summary>
    public static Task AcknowledgeFrameAsync(WebSocket socket, long sequence, CancellationToken cancellationToken = default)
    {
        if (socket.State != WebSocketState.Open) throw new InvalidOperationException("Operator WebSocket is not open.");
        if (sequence <= 0) throw new ArgumentOutOfRangeException(nameof(sequence));
        var message = JsonSerializer.SerializeToUtf8Bytes(new { type = "frame_ack", sequence });
        return socket.SendAsync(message, WebSocketMessageType.Text, true, cancellationToken);
    }

    /// <summary>
    /// Requests cancellation of this actor's not-yet-submitted action events.
    /// Serialize this send with other writes on the same WebSocket. The acknowledgement does not undo an input or UIA call already in flight.
    /// </summary>
    public static Task RequestStopAsync(WebSocket socket, CancellationToken cancellationToken = default)
    {
        if (socket.State != WebSocketState.Open) throw new InvalidOperationException("Operator WebSocket is not open.");
        var message = JsonSerializer.SerializeToUtf8Bytes(new { type = "stop" });
        return socket.SendAsync(message, WebSocketMessageType.Text, true, cancellationToken);
    }

    /// <summary>Parses the broker's actor-scoped stop acknowledgement.</summary>
    public static OperatorStopAcknowledgement ParseStopAcknowledgement(ReadOnlyMemory<byte> message)
    {
        using var document = JsonDocument.Parse(message);
        var root = document.RootElement;
        if (root.GetProperty("type").GetString() != "stopped")
            throw new InvalidDataException("Operator message is not a stop acknowledgement.");
        return new OperatorStopAcknowledgement(
            root.GetProperty("cancelledGeneration").GetInt64(),
            root.GetProperty("boundary").GetString() ?? "unknown",
            root.TryGetProperty("inFlightUiaMayComplete", out var mayComplete) && mayComplete.ValueKind == JsonValueKind.True);
    }
}
