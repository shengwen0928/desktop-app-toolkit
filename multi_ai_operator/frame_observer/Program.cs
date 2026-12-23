using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net.WebSockets;
using System.Text.Json;
using System.Threading.Channels;
using DesktopToolkit.MultiAiOperator;
using Windows.Graphics.Imaging;
using Windows.Media.Ocr;
using Windows.Storage.Streams;

var ocrRegionArgument = args.FirstOrDefault(argument => argument.StartsWith("--ocr-region=", StringComparison.OrdinalIgnoreCase));
var maxOcrAgeArgument = args.FirstOrDefault(argument => argument.StartsWith("--ocr-max-age-ms=", StringComparison.OrdinalIgnoreCase));
var uiaPidArgument = args.FirstOrDefault(argument => argument.StartsWith("--uia-pid=", StringComparison.OrdinalIgnoreCase));
var uiaHwndArgument = args.FirstOrDefault(argument => argument.StartsWith("--uia-hwnd=", StringComparison.OrdinalIgnoreCase));
var uiaMaxNodesArgument = args.FirstOrDefault(argument => argument.StartsWith("--uia-max-nodes=", StringComparison.OrdinalIgnoreCase));
var uiaRefreshArgument = args.FirstOrDefault(argument => argument.StartsWith("--uia-refresh-ms=", StringComparison.OrdinalIgnoreCase));
var enableOcr = args.Contains("--ocr", StringComparer.OrdinalIgnoreCase) || ocrRegionArgument is not null || maxOcrAgeArgument is not null;
var actorId = args.FirstOrDefault(argument => !argument.StartsWith("--", StringComparison.Ordinal)) ?? "AI-01";
var ocrRegion = ParseOcrRegion(ocrRegionArgument);
var maxOcrAgeMs = ParseMaxOcrAge(maxOcrAgeArgument);
var uiaRequest = ParseUiaRequest(uiaPidArgument, uiaHwndArgument, uiaMaxNodesArgument, uiaRefreshArgument);
var maxOcrAgeUs = maxOcrAgeMs is int maxAgeMs ? checked((long)maxAgeMs * 1_000) : (long?)null;
var uiaRequestSequence = 0L;
var latestUiaSnapshotRequestSequence = 0L;
UiaSnapshotData[] recentUiaSnapshots = [];
var uiaRequestSentAt = new ConcurrentDictionary<long, long>();
var configPath = Path.Combine(
    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
    "DesktopAppToolkit", "multi-ai-operator", "actors.json");
if (!File.Exists(configPath)) throw new FileNotFoundException("Operator actor configuration was not found.");

string actorToken;
using (var config = JsonDocument.Parse(await File.ReadAllTextAsync(configPath)))
{
    var actor = config.RootElement.EnumerateArray()
        .FirstOrDefault(item => string.Equals(item.GetProperty("Id").GetString(), actorId, StringComparison.Ordinal));
    if (actor.ValueKind == JsonValueKind.Undefined) throw new InvalidOperationException($"Actor '{actorId}' is not configured.");
    actorToken = actor.GetProperty("Token").GetString() ?? throw new InvalidDataException("Actor token is empty.");
}

using var cancellation = new CancellationTokenSource();
Console.CancelKeyPress += (_, eventArgs) => { eventArgs.Cancel = true; cancellation.Cancel(); };
using var socket = new ClientWebSocket();
await socket.ConnectAsync(new Uri("ws://127.0.0.1:47219/v1/connect"), cancellation.Token);
var auth = JsonSerializer.SerializeToUtf8Bytes(new { type = "auth", actor = actorId, token = actorToken, showCursor = false });
await socket.SendAsync(auth, WebSocketMessageType.Text, true, cancellation.Token);

var receiveBuffer = new byte[64 * 1024];
var readyMessage = await ReceiveMessageAsync(socket, receiveBuffer, cancellation.Token);
if (readyMessage is null || readyMessage.Type != WebSocketMessageType.Text)
    throw new InvalidDataException("Operator did not send a text ready message.");
using var ready = JsonDocument.Parse(readyMessage.Payload);
var readyRoot = ready.RootElement;
if (readyRoot.TryGetProperty("type", out var readyType) && readyType.GetString() == "error")
    throw new InvalidOperationException(readyRoot.TryGetProperty("message", out var error) ? error.GetString() : "Operator rejected the actor.");
if (!readyRoot.TryGetProperty("type", out readyType) || readyType.GetString() != "ready")
    throw new InvalidDataException("Operator response was not ready.");
var acknowledgementsSupported = readyRoot.TryGetProperty("frameAcknowledgements", out var ackFlag) && ackFlag.ValueKind == JsonValueKind.True;
int? negotiatedProtocolVersion = readyRoot.TryGetProperty("protocolVersion", out var versionValue) && versionValue.ValueKind == JsonValueKind.Number
    ? versionValue.GetInt32()
    : null;
bool? takeoverRequired = readyRoot.TryGetProperty("humanTakeoverRequired", out var takeoverFlag) && takeoverFlag.ValueKind is JsonValueKind.True or JsonValueKind.False
    ? takeoverFlag.ValueKind == JsonValueKind.True
    : null;
var takeoverGeneration = 0L;
var ocrEngine = enableOcr ? OcrEngine.TryCreateFromUserProfileLanguages() : null;
var lastOcrOutput = string.Empty;
var lastOcrPrintAt = 0L;
if (enableOcr && ocrEngine is null)
    throw new InvalidOperationException("Windows OCR engine is unavailable for the current user-profile languages.");
Console.WriteLine($"已連線 actor={actorId}；protocol={(negotiatedProtocolVersion?.ToString() ?? "unknown/legacy")}；只接收 frame{(acknowledgementsSupported ? " 並回報 ACK" : "；此 operator 版本未宣告 ACK 支援")}；localOcr={(ocrEngine?.RecognizerLanguage.LanguageTag ?? "off")}；ocrRegion={(ocrRegion is { } region ? $"{region.X},{region.Y},{region.Width},{region.Height}" : "full-frame")}；ocrMaxAgeMs={(maxOcrAgeMs?.ToString(CultureInfo.InvariantCulture) ?? "not-gated")}；uiaSnapshot={(uiaRequest is { } uia ? $"pid={uia.Pid},hwnd={uia.Hwnd},maxNodes={uia.MaxNodes},refreshMs={uia.RefreshIntervalMs}" : "off")}；真人接管狀態={FormatTakeover(takeoverRequired)}。按 Ctrl+C 停止。");
await socket.SendAsync(JsonSerializer.SerializeToUtf8Bytes(new { type = "status" }), WebSocketMessageType.Text, true, cancellation.Token);
if (uiaRequest is not null)
{
    await SendUiaSnapshotAsync();
}

var totalFrames = 0L;
var totalAcks = 0L;
var windowFrames = 0;
var lastSequence = 0L;
var captureAgeSamples = new List<long>(40);
var surfaceReadSamples = new List<long>(40);
var jpegEncodeSamples = new List<long>(40);
var encodedBytesReadSamples = new List<long>(40);
var ocrSamples = new List<long>(40);
var ocrSamplesLock = new object();
var ocrGateSuppressed = 0L;
var ocrCoalescedFrames = 0L;
var ocrInFlight = 0;
var reportAt = Stopwatch.GetTimestamp();
var coalescedFrames = 0L;
var frameMessages = Channel.CreateBounded<ObservedMessage>(new BoundedChannelOptions(1)
{
    FullMode = BoundedChannelFullMode.DropOldest,
    SingleReader = true,
    SingleWriter = true
}, _ => Interlocked.Increment(ref coalescedFrames));
var controlMessages = Channel.CreateUnbounded<ObservedMessage>(new UnboundedChannelOptions
{
    SingleReader = true,
    SingleWriter = true
});
var ocrMessages = Channel.CreateBounded<OperatorFrame>(new BoundedChannelOptions(1)
{
    FullMode = BoundedChannelFullMode.DropOldest,
    SingleReader = true,
    SingleWriter = true
}, _ => Interlocked.Increment(ref ocrCoalescedFrames));
var receivePump = PumpMessagesAsync(socket, receiveBuffer, frameMessages.Writer, controlMessages.Writer, cancellation.Token);
var ocrWorker = ocrEngine is null
    ? Task.CompletedTask
    : Task.Run(() => RunOcrAsync(ocrMessages.Reader, cancellation.Token));
Task<ObservedMessage?>? pendingFrameRead = null;
Task<ObservedMessage?>? pendingControlRead = null;
Task? pendingStatusRefresh = Task.Delay(TimeSpan.FromSeconds(1), cancellation.Token);
Task? pendingUiaRefresh = uiaRequest is null
    ? null
    : Task.Delay(TimeSpan.FromMilliseconds(uiaRequest.Value.RefreshIntervalMs), cancellation.Token);
try
{
    while (!cancellation.IsCancellationRequested)
    {
        pendingFrameRead ??= ReadNextAsync(frameMessages.Reader, cancellation.Token);
        pendingControlRead ??= ReadNextAsync(controlMessages.Reader, cancellation.Token);
        var pendingReads = new List<Task> { pendingControlRead, pendingFrameRead, pendingStatusRefresh! };
        if (pendingUiaRefresh is not null) pendingReads.Add(pendingUiaRefresh);
        var completedRead = await Task.WhenAny(pendingReads);

        if ((pendingControlRead.IsCompletedSuccessfully && pendingControlRead.Result is null) ||
            (pendingFrameRead.IsCompletedSuccessfully && pendingFrameRead.Result is null))
        {
            Console.WriteLine("operator_stream_closed; observer stopping");
            cancellation.Cancel();
            break;
        }

        if (pendingControlRead.IsCompletedSuccessfully && pendingControlRead.Result is { } controlMessage)
        {
            pendingControlRead = null;
            await ProcessMessageAsync(controlMessage, isControlMessage: true);
        }
        else if (pendingStatusRefresh?.IsCompletedSuccessfully == true)
        {
            pendingStatusRefresh = null;
            var elapsed = Stopwatch.GetElapsedTime(reportAt);
            string ocrPercentiles;
            lock (ocrSamplesLock)
            {
                ocrPercentiles = FormatAgePercentiles(ocrSamples);
                ocrSamples.Clear();
            }
            Console.WriteLine($"fps={windowFrames / elapsed.TotalSeconds:F1} frames={totalFrames} seq={lastSequence} coalesced={Interlocked.Read(ref coalescedFrames)} captureToReceiveUs={FormatAgePercentiles(captureAgeSamples)} stagesUs=surface[{FormatAgePercentiles(surfaceReadSamples)}] jpeg[{FormatAgePercentiles(jpegEncodeSamples)}] bytes[{FormatAgePercentiles(encodedBytesReadSamples)}] ocr[{ocrPercentiles}] ocrGateSuppressed={Interlocked.Read(ref ocrGateSuppressed)} ocrCoalesced={Interlocked.Read(ref ocrCoalescedFrames)} ocrWorker={(Volatile.Read(ref ocrInFlight) == 0 ? "idle" : "busy")} acks={totalAcks}");
            await socket.SendAsync(JsonSerializer.SerializeToUtf8Bytes(new { type = "status" }), WebSocketMessageType.Text, true, cancellation.Token);
            windowFrames = 0;
            captureAgeSamples.Clear();
            surfaceReadSamples.Clear();
            jpegEncodeSamples.Clear();
            encodedBytesReadSamples.Clear();
            reportAt = Stopwatch.GetTimestamp();
            pendingStatusRefresh = Task.Delay(TimeSpan.FromSeconds(1), cancellation.Token);
        }
        else if (pendingUiaRefresh?.IsCompletedSuccessfully == true)
        {
            pendingUiaRefresh = null;
            if (uiaRequestSentAt.OrderBy(pair => pair.Key).FirstOrDefault() is { Key: > 0 } activeRequest &&
                Stopwatch.GetElapsedTime(activeRequest.Value).TotalSeconds >= 2 &&
                uiaRequestSentAt.TryRemove(activeRequest.Key, out _))
                Console.WriteLine($"uia_snapshot request={activeRequest.Key} timeout=true thresholdMs=2000");
            await SendUiaSnapshotAsync();
            pendingUiaRefresh = Task.Delay(TimeSpan.FromMilliseconds(uiaRequest!.Value.RefreshIntervalMs), cancellation.Token);
        }
        else if (pendingFrameRead.IsCompletedSuccessfully && pendingFrameRead.Result is { } frameMessage)
        {
            pendingFrameRead = null;
            await ProcessMessageAsync(frameMessage, isControlMessage: false);
        }
        else
        {
            await completedRead;
        }
    }
}
catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { }
finally
{
    ocrMessages.Writer.TryComplete();
    if (socket.State == WebSocketState.Open)
    {
        try { await socket.CloseAsync(WebSocketCloseStatus.NormalClosure, "frame observer stopped", CancellationToken.None); }
        catch (WebSocketException) { }
    }
}
await receivePump;
if (ocrEngine is not null)
{
    var ocrStopped = await Task.WhenAny(ocrWorker, Task.Delay(TimeSpan.FromSeconds(1)));
    if (ocrStopped == ocrWorker) await ocrWorker;
    else Console.WriteLine("ocr_worker_stop_pending=true; OCR operation did not finish within 1 second.");
}

Console.WriteLine($"已停止：frames={totalFrames} ACKs={totalAcks} lastSequence={lastSequence}");

async Task SendUiaSnapshotAsync()
{
    if (uiaRequest is not { } request) return;
    if (uiaRequestSentAt.Count > 0) return;
    var requestSequence = Interlocked.Increment(ref uiaRequestSequence);
    uiaRequestSentAt[requestSequence] = Stopwatch.GetTimestamp();
    try
    {
        await socket.SendAsync(JsonSerializer.SerializeToUtf8Bytes(new
        {
            type = "uia_snapshot",
            requestId = $"frame-observer-readonly-{requestSequence}",
            pid = request.Pid,
            hwnd = request.Hwnd,
            maxNodes = request.MaxNodes
        }), WebSocketMessageType.Text, true, cancellation.Token);
    }
    catch
    {
        uiaRequestSentAt.TryRemove(requestSequence, out _);
        throw;
    }
}

async Task ProcessMessageAsync(ObservedMessage message, bool isControlMessage)
{
    if (isControlMessage)
    {
        using var control = JsonDocument.Parse(message.Payload);
        var controlRoot = control.RootElement;
        if (controlRoot.TryGetProperty("type", out var controlType))
        {
            if (controlType.GetString() == "error")
                Console.WriteLine("operator error: " + (controlRoot.TryGetProperty("message", out var text) ? text.GetString() : "unknown"));
            else if (controlType.GetString() == "human_takeover")
            {
                takeoverRequired = true;
                takeoverGeneration = controlRoot.TryGetProperty("humanInputGeneration", out var generation) ? generation.GetInt64() : takeoverGeneration;
                Console.WriteLine($"真人已接管 generation={takeoverGeneration}；observer 保持只讀並等待外部 actor 明確 resume。");
            }
            else if (controlType.GetString() == "resumed")
            {
                takeoverRequired = false;
                Console.WriteLine("operator 回報 actor 已 resume；observer 仍只接收 frame，不送桌面操作。");
            }
            else if (controlType.GetString() == "uia_snapshot")
            {
                var snapshot = ParseUiaSnapshot(controlRoot);
                if (snapshot is not null && snapshot.RequestSequence >= Interlocked.Read(ref latestUiaSnapshotRequestSequence))
                {
                    var previousSnapshots = Volatile.Read(ref recentUiaSnapshots);
                    Volatile.Write(ref recentUiaSnapshots, previousSnapshots
                        .Append(snapshot)
                        .OrderByDescending(item => item.CapturedUtc)
                        .Take(4)
                        .ToArray());
                    Interlocked.Exchange(ref latestUiaSnapshotRequestSequence, snapshot.RequestSequence);
                    var roundTripUs = uiaRequestSentAt.TryRemove(snapshot.RequestSequence, out var sentAt)
                        ? (long)Stopwatch.GetElapsedTime(sentAt).TotalMicroseconds
                        : (long?)null;
                    Console.WriteLine($"uia_snapshot pid={snapshot.Pid} hwnd={snapshot.Hwnd} request={snapshot.RequestSequence} capturedUtc={snapshot.CapturedUtc:O} nodes={snapshot.Nodes.Length} truncated={snapshot.Truncated} roundTripUs={roundTripUs?.ToString(CultureInfo.InvariantCulture) ?? "n/a"}");
                }
            }
            else if (controlType.GetString() == "uia_snapshot_error")
            {
                if (TryParseUiaRequestSequence(controlRoot, out var failedRequestSequence) &&
                    uiaRequestSentAt.TryRemove(failedRequestSequence, out var sentAt))
                {
                    var roundTripUs = (long)Stopwatch.GetElapsedTime(sentAt).TotalMicroseconds;
                    var errorType = controlRoot.TryGetProperty("error", out var errorValue) ? errorValue.GetString() ?? "unknown" : "unknown";
                    var errorMessage = controlRoot.TryGetProperty("message", out var messageValue) ? messageValue.GetString() ?? "" : "";
                    errorMessage = errorMessage.Replace('\r', ' ').Replace('\n', ' ');
                    Console.WriteLine($"uia_snapshot request={failedRequestSequence} error={errorType} roundTripUs={roundTripUs} message={errorMessage}");
                }
            }
            else if (controlType.GetString() == "status" && controlRoot.TryGetProperty("actors", out var actors))
            {
                var actorStatus = actors.EnumerateArray().FirstOrDefault(item =>
                    item.TryGetProperty("actor", out var id) && string.Equals(id.GetString(), actorId, StringComparison.Ordinal));
                if (actorStatus.ValueKind != JsonValueKind.Undefined)
                {
                    var queueDepth = controlRoot.TryGetProperty("inputQueueDepth", out var queue) ? queue.GetInt32().ToString() : "n/a";
                    var currentInputActor = controlRoot.TryGetProperty("currentInputActor", out var currentActorValue) && currentActorValue.ValueKind == JsonValueKind.String
                        ? currentActorValue.GetString() ?? "n/a"
                        : "n/a";
                    takeoverRequired = actorStatus.TryGetProperty("humanTakeoverRequired", out var paused) && paused.ValueKind is JsonValueKind.True or JsonValueKind.False
                        ? paused.ValueKind == JsonValueKind.True
                        : null;
                    var frameGeneration = ReadLong(actorStatus, "lastFrameHumanInputGeneration");
                    var frameFresh = ReadBool(actorStatus, "lastFrameCapturedAfterHumanInput");
                    Console.WriteLine($"broker actor={actorId} state={FormatTakeover(takeoverRequired)} frameGeneration={frameGeneration} freshAfterHuman={frameFresh} cursorSampleToBrokerUs={ReadLong(actorStatus, "cursorSampleToBrokerUs")} cursorSampleCount={ReadLong(actorStatus, "cursorSampleCount")} sent={ReadLong(actorStatus, "framesSent")} skipped={ReadLong(actorStatus, "framesSkippedBusy")} ackPending={ReadLong(actorStatus, "pendingFrameAckCount")}/{ReadLong(actorStatus, "frameAckWindowCapacity")} captureAgeUs={ReadLong(actorStatus, "lastFrameCaptureAgeUs")} captureToAckUs={ReadLong(actorStatus, "lastFrameCaptureToAckUs")} actionN={ReadLong(actorStatus, "actionLatencySampleCount")} actionBrokerUs={ReadLong(actorStatus, "actionBrokerLatencyP50Us")}/{ReadLong(actorStatus, "actionBrokerLatencyP95Us")}/{ReadLong(actorStatus, "actionBrokerLatencyMaxUs")} actionQueueUs={ReadLong(actorStatus, "actionQueueWaitP50Us")}/{ReadLong(actorStatus, "actionQueueWaitP95Us")}/{ReadLong(actorStatus, "actionQueueWaitMaxUs")} actionExecutorUs={ReadLong(actorStatus, "actionExecutorP50Us")}/{ReadLong(actorStatus, "actionExecutorP95Us")}/{ReadLong(actorStatus, "actionExecutorMaxUs")} idleProbe={ReadLong(controlRoot, "idleGdiProbeCount")} idleProbeCopyTotalUs={ReadLong(controlRoot, "idleGdiProbeCopyTotalUs")} idleProbeChanged={ReadLong(controlRoot, "idleGdiProbeChangedFrames")} idleHeartbeat={ReadLong(controlRoot, "idleGdiHeartbeatFrames")} queue={queueDepth} currentInput={currentInputActor}:{ReadLong(controlRoot, "currentInputSequence")} currentInputElapsedUs={ReadLong(controlRoot, "currentInputElapsedUs")}");
                }
            }
        }
        return;
    }
    if (message.Type != WebSocketMessageType.Binary) return;

    var frame = FrameProtocolClient.ParseFrame(message.Payload);
    if (negotiatedProtocolVersion.HasValue && frame.ProtocolVersion != negotiatedProtocolVersion)
            throw new InvalidDataException($"Ready/frame protocol version mismatch: ready={negotiatedProtocolVersion}, frame={frame.ProtocolVersion}.");
    lastSequence = frame.Sequence;
    if (frame.SurfaceReadbackUs is long surfaceReadUs) surfaceReadSamples.Add(surfaceReadUs);
    if (frame.JpegEncodeUs is long jpegEncodeUs) jpegEncodeSamples.Add(jpegEncodeUs);
    if (frame.EncodedBytesReadUs is long bytesReadUs) encodedBytesReadSamples.Add(bytesReadUs);
    windowFrames++;
    totalFrames++;
    if (frame.CaptureTimestampFrequency == Stopwatch.Frequency && frame.CaptureTimestampQpcTicks is long captureTicks && captureTicks > 0)
        captureAgeSamples.Add((long)Stopwatch.GetElapsedTime(captureTicks).TotalMicroseconds);

    if (acknowledgementsSupported)
    {
        await FrameProtocolClient.AcknowledgeFrameAsync(socket, frame.Sequence, cancellation.Token);
        totalAcks++;
    }
    if (ocrEngine is not null) ocrMessages.Writer.TryWrite(frame);
}

async Task RunOcrAsync(ChannelReader<OperatorFrame> reader, CancellationToken token)
{
    if (ocrEngine is null) return;
    try
    {
        await foreach (var frame in reader.ReadAllAsync(token))
        {
            Interlocked.Exchange(ref ocrInFlight, 1);
            try { await ProcessOcrFrameAsync(frame, ocrEngine); }
            catch (OperationCanceledException) when (token.IsCancellationRequested) { break; }
            catch (Exception ex) { Console.WriteLine($"ocr_error seq={frame.Sequence} type={ex.GetType().Name} message={ex.Message}"); }
            finally { Interlocked.Exchange(ref ocrInFlight, 0); }
        }
    }
    catch (OperationCanceledException) when (token.IsCancellationRequested) { }
}

async Task ProcessOcrFrameAsync(OperatorFrame frame, OcrEngine engine)
{
    if (ocrRegion is { } region && (region.X + region.Width > frame.Width || region.Y + region.Height > frame.Height))
        throw new InvalidDataException($"OCR region {region.X},{region.Y},{region.Width},{region.Height} exceeds frame {frame.Width}x{frame.Height}.");
    var captureAgeAtOcrStartUs = GetCaptureAgeUs(frame.CaptureTimestampQpcTicks, frame.CaptureTimestampFrequency);
    var rejectedBeforeOcr = maxOcrAgeUs.HasValue &&
        (captureAgeAtOcrStartUs is null || captureAgeAtOcrStartUs > maxOcrAgeUs.Value);
    if (rejectedBeforeOcr)
    {
        Interlocked.Increment(ref ocrGateSuppressed);
        lastOcrOutput = string.Empty;
        var gateState = captureAgeAtOcrStartUs is null ? "unknown" : "stale";
        var now = Stopwatch.GetTimestamp();
        if (lastOcrPrintAt == 0 || Stopwatch.GetElapsedTime(lastOcrPrintAt, now) >= TimeSpan.FromSeconds(1))
        {
            Console.WriteLine($"ocr seq={frame.Sequence} capturedUtc={frame.CapturedUtc?.ToString("O", CultureInfo.InvariantCulture) ?? "n/a"} freshness={gateState} captureAgeUs={captureAgeAtOcrStartUs?.ToString(CultureInfo.InvariantCulture) ?? "n/a"} gateMaxAgeUs={maxOcrAgeUs} textSuppressed=true");
            lastOcrPrintAt = now;
        }
        return;
    }

    var ocrStartedAt = Stopwatch.GetTimestamp();
    using var stream = new InMemoryRandomAccessStream();
    using (var writer = new DataWriter(stream))
    {
        writer.WriteBytes(frame.Jpeg.ToArray());
        await writer.StoreAsync();
        writer.DetachStream();
    }
    stream.Seek(0);
    var decoder = await BitmapDecoder.CreateAsync(stream);
    SoftwareBitmap bitmap;
    if (ocrRegion is { } crop)
    {
        var transform = new BitmapTransform
        {
            Bounds = new BitmapBounds { X = (uint)crop.X, Y = (uint)crop.Y, Width = (uint)crop.Width, Height = (uint)crop.Height }
        };
        bitmap = await decoder.GetSoftwareBitmapAsync(BitmapPixelFormat.Bgra8, BitmapAlphaMode.Premultiplied, transform, ExifOrientationMode.IgnoreExifOrientation, ColorManagementMode.DoNotColorManage);
    }
    else
    {
        bitmap = await decoder.GetSoftwareBitmapAsync(BitmapPixelFormat.Bgra8, BitmapAlphaMode.Premultiplied);
    }
    using (bitmap)
    {
        var result = await engine.RecognizeAsync(bitmap);
        var recognizedWords = result.Lines.SelectMany(line => line.Words)
            .Select(word => new OcrWord(
                word.Text,
                Math.Round(word.BoundingRect.X + (ocrRegion?.X ?? 0), 1),
                Math.Round(word.BoundingRect.Y + (ocrRegion?.Y ?? 0), 1),
                frame.OriginX is int originX ? Math.Round(word.BoundingRect.X + (ocrRegion?.X ?? 0) + originX, 1) : null,
                frame.OriginY is int originY ? Math.Round(word.BoundingRect.Y + (ocrRegion?.Y ?? 0) + originY, 1) : null,
                Math.Round(word.BoundingRect.Width, 1),
                Math.Round(word.BoundingRect.Height, 1)))
            .ToArray();
        var ocrUs = (long)Stopwatch.GetElapsedTime(ocrStartedAt).TotalMicroseconds;
        var captureAgeAtOcrDoneUs = GetCaptureAgeUs(frame.CaptureTimestampQpcTicks, frame.CaptureTimestampFrequency);
        var rejectedAfterOcr = maxOcrAgeUs.HasValue &&
            (captureAgeAtOcrDoneUs is null || captureAgeAtOcrDoneUs > maxOcrAgeUs.Value);
        var serializedWords = JsonSerializer.Serialize(recognizedWords);
        lock (ocrSamplesLock) ocrSamples.Add(ocrUs);
        var now = Stopwatch.GetTimestamp();
        if (rejectedAfterOcr)
        {
            Interlocked.Increment(ref ocrGateSuppressed);
            lastOcrOutput = string.Empty;
            if (lastOcrPrintAt == 0 || Stopwatch.GetElapsedTime(lastOcrPrintAt, now) >= TimeSpan.FromSeconds(1))
            {
                var gateState = captureAgeAtOcrDoneUs is null ? "unknown" : "stale";
                Console.WriteLine($"ocr seq={frame.Sequence} capturedUtc={frame.CapturedUtc?.ToString("O", CultureInfo.InvariantCulture) ?? "n/a"} freshness={gateState} captureAgeAtOcrDoneUs={captureAgeAtOcrDoneUs?.ToString(CultureInfo.InvariantCulture) ?? "n/a"} elapsedUs={ocrUs} gateMaxAgeUs={maxOcrAgeUs} textSuppressed=true");
                lastOcrPrintAt = now;
            }
        }
        else if ((maxOcrAgeUs.HasValue || !string.Equals(serializedWords, lastOcrOutput, StringComparison.Ordinal)) &&
            (uiaRequest is not null || lastOcrPrintAt == 0 || Stopwatch.GetElapsedTime(lastOcrPrintAt, now) >= TimeSpan.FromSeconds(1)))
        {
            var outputWords = recognizedWords.Take(80).ToArray();
            var uiaSnapshot = frame.CapturedUtc is DateTimeOffset frameCapturedUtc
                ? Volatile.Read(ref recentUiaSnapshots)
                    .Where(snapshot => snapshot.CapturedUtc <= frameCapturedUtc)
                    .OrderByDescending(snapshot => snapshot.CapturedUtc)
                    .FirstOrDefault()
                : null;
            if (uiaRequest is null)
            {
                Console.WriteLine($"ocr seq={frame.Sequence} capturedUtc={frame.CapturedUtc?.ToString("O", CultureInfo.InvariantCulture) ?? "n/a"} freshness={(maxOcrAgeUs.HasValue ? "fresh" : "not-gated")} captureAgeAtOcrDoneUs={captureAgeAtOcrDoneUs?.ToString(CultureInfo.InvariantCulture) ?? "n/a"} language={engine.RecognizerLanguage.LanguageTag} elapsedUs={ocrUs} wordCount={recognizedWords.Length} truncated={recognizedWords.Length > outputWords.Length} words={JsonSerializer.Serialize(outputWords)}");
            }
            else
            {
                var skewMs = frame.CapturedUtc is DateTimeOffset frameUtc && uiaSnapshot is not null
                    ? Math.Abs((uiaSnapshot.CapturedUtc - frameUtc).TotalMilliseconds)
                    : (double?)null;
                var uiaAgeAtFrameMs = frame.CapturedUtc is DateTimeOffset timestamp && uiaSnapshot is not null
                    ? (timestamp - uiaSnapshot.CapturedUtc).TotalMilliseconds
                    : (double?)null;
                var fusionFreshness = uiaAgeAtFrameMs is null ? "unknown" : uiaAgeAtFrameMs <= 500 ? "fresh" : "stale";
                var correlations = outputWords.Select(word => (
                    Word: word,
                    Candidate: fusionFreshness == "fresh" && word.ScreenX is double sx && word.ScreenY is double sy && uiaSnapshot is not null
                        ? MatchUiaControl(word, sx, sy, uiaSnapshot.Nodes)
                        : null)).ToArray();
                var matchedControls = correlations
                    .Where(item => item.Candidate is not null)
                    .GroupBy(item => item.Candidate!.Path, StringComparer.Ordinal)
                    .Select(group => new
                    {
                        uiaControl = group.First().Candidate,
                        canonicalUiLabel = group.First().Candidate!.Name,
                        canonicalUiLabelSource = "uia_control_name",
                        rawOcrTokens = group.Select(item => item.Word.Text).ToArray(),
                        frameWordBounds = group.Select(item => new[] { item.Word.X, item.Word.Y, item.Word.Width, item.Word.Height }).ToArray(),
                        screenWordBounds = group.Select(item => new[] { item.Word.ScreenX, item.Word.ScreenY, item.Word.Width, item.Word.Height }).ToArray()
                    }).ToArray();
                var matchedControlPaths = matchedControls
                    .Select(control => control.uiaControl!.Path)
                    .ToHashSet(StringComparer.Ordinal);
                var observedWindowScopes = correlations
                    .Where(item => item.Candidate is not null)
                    .Select(item => item.Candidate!.WindowScopePath)
                    .Where(path => !string.IsNullOrWhiteSpace(path))
                    .ToHashSet(StringComparer.Ordinal);
                var activeWindowScopes = observedWindowScopes
                    .Where(scope => !observedWindowScopes.Any(otherScope =>
                        !string.Equals(scope, otherScope, StringComparison.Ordinal) &&
                        otherScope.StartsWith(scope + ".", StringComparison.Ordinal)))
                    .ToHashSet(StringComparer.Ordinal);
                var uiaOnlyNodes = fusionFreshness == "fresh" && uiaSnapshot is not null
                    ? uiaSnapshot.Nodes
                        .Where(node => node.Enabled && !node.Offscreen && !string.IsNullOrWhiteSpace(node.Name) &&
                            node.ControlType != "ControlType.Window" && node.Bounds is not null &&
                            activeWindowScopes.Any(scope => string.Equals(node.Path, scope, StringComparison.Ordinal) || node.Path.StartsWith(scope + ".", StringComparison.Ordinal)) &&
                            !matchedControlPaths.Contains(node.Path))
                        .Select(node => new
                        {
                            source = "uia_only",
                            windowScopePath = activeWindowScopes
                                .Where(scope => string.Equals(node.Path, scope, StringComparison.Ordinal) || node.Path.StartsWith(scope + ".", StringComparison.Ordinal))
                                .OrderByDescending(scope => scope.Length)
                                .FirstOrDefault(),
                            visibilityEvidence = "uia_offscreen_false_occlusion_unknown",
                            path = node.Path,
                            name = node.Name,
                            automationId = node.AutomationId,
                            controlType = node.ControlType,
                            bounds = node.Bounds
                        })
                        .ToArray()
                    : [];
                var unmatchedWords = correlations
                    .Where(item => item.Candidate is null)
                    .Select(item => new
                    {
                        ocrText = item.Word.Text,
                        frameBounds = new[] { item.Word.X, item.Word.Y, item.Word.Width, item.Word.Height },
                        screenBounds = item.Word.ScreenX is double sx && item.Word.ScreenY is double sy
                            ? new[] { sx, sy, item.Word.Width, item.Word.Height }
                            : null
                    }).ToArray();
                var fusion = new
                {
                    type = "perception_fusion",
                    frameSequence = frame.Sequence,
                    frameCapturedUtc = frame.CapturedUtc,
                    ocrCaptureAgeAtDoneUs = captureAgeAtOcrDoneUs,
                    ocrLanguage = engine.RecognizerLanguage.LanguageTag,
                    ocrElapsedUs = ocrUs,
                    ocrWordCount = recognizedWords.Length,
                    ocrWordsTruncated = recognizedWords.Length > outputWords.Length,
                    uiaPid = uiaSnapshot?.Pid,
                    uiaHwnd = uiaSnapshot?.Hwnd,
                    uiaCapturedUtc = uiaSnapshot?.CapturedUtc,
                    uiaFrameSkewMs = skewMs,
                    uiaAgeAtFrameMs,
                    uiaSnapshotSelection = uiaSnapshot is null ? "none_not_after_frame" : "latest_not_after_frame",
                    uiaFreshness = fusionFreshness,
                    uiaTruncated = uiaSnapshot?.Truncated,
                    matchedControlCount = matchedControls.Length,
                    uiaOnlyNodeCount = uiaOnlyNodes.Length,
                    uiaOnlyOcclusionKnown = false,
                    uiaOnlyScopePolicy = "deepest_ocr_observed_window_scopes_only",
                    unmatchedOcrWordCount = unmatchedWords.Length,
                    matchedControls,
                    uiaOnlyNodes,
                    unmatchedWords
                };
                Console.WriteLine("perception_fusion " + JsonSerializer.Serialize(fusion));
            }
            lastOcrOutput = serializedWords;
            lastOcrPrintAt = now;
        }
    }
}

static async Task<ObservedMessage?> ReadNextAsync(ChannelReader<ObservedMessage> reader, CancellationToken cancellationToken)
{
    try { return await reader.ReadAsync(cancellationToken); }
    catch (ChannelClosedException) { return null; }
}

static (int X, int Y, int Width, int Height)? ParseOcrRegion(string? argument)
{
    if (argument is null) return null;
    var values = argument["--ocr-region=".Length..].Split(',');
    if (values.Length != 4 || values.Any(value => !int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out _)))
        throw new ArgumentException("Use --ocr-region=x,y,width,height with integer frame coordinates.");
    var region = (
        int.Parse(values[0], CultureInfo.InvariantCulture),
        int.Parse(values[1], CultureInfo.InvariantCulture),
        int.Parse(values[2], CultureInfo.InvariantCulture),
        int.Parse(values[3], CultureInfo.InvariantCulture));
    if (region.Item1 < 0 || region.Item2 < 0 || region.Item3 <= 0 || region.Item4 <= 0)
        throw new ArgumentOutOfRangeException(nameof(argument), "OCR region must have non-negative origin and positive dimensions.");
    return region;
}

static int? ParseMaxOcrAge(string? argument)
{
    if (argument is null) return null;
    var value = argument["--ocr-max-age-ms=".Length..];
    if (!int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var ageMs) || ageMs <= 0)
        throw new ArgumentException("Use --ocr-max-age-ms=N with a positive integer millisecond limit.");
    return ageMs;
}

static (int Pid, string Hwnd, int MaxNodes, int RefreshIntervalMs)? ParseUiaRequest(
    string? pidArgument,
    string? hwndArgument,
    string? maxNodesArgument,
    string? refreshArgument)
{
    if (pidArgument is null && hwndArgument is null && maxNodesArgument is null && refreshArgument is null) return null;
    if (pidArgument is null || hwndArgument is null)
        throw new ArgumentException("UIA observation requires both --uia-pid=PID and --uia-hwnd=HWND.");
    if (!int.TryParse(pidArgument["--uia-pid=".Length..], NumberStyles.None, CultureInfo.InvariantCulture, out var pid) || pid < 1)
        throw new ArgumentException("--uia-pid must be a positive process ID.");
    var hwnd = hwndArgument["--uia-hwnd=".Length..];
    var isHexHwnd = hwnd.StartsWith("0x", StringComparison.OrdinalIgnoreCase);
    if (string.IsNullOrWhiteSpace(hwnd) || !long.TryParse(
            isHexHwnd ? hwnd[2..] : hwnd,
            isHexHwnd ? NumberStyles.HexNumber : NumberStyles.Integer,
            CultureInfo.InvariantCulture,
            out var hwndValue) || hwndValue == 0)
        throw new ArgumentException("--uia-hwnd must be a nonzero decimal or 0x-prefixed hexadecimal HWND.");
    var maxNodes = 256;
    if (maxNodesArgument is not null &&
        (!int.TryParse(maxNodesArgument["--uia-max-nodes=".Length..], NumberStyles.None, CultureInfo.InvariantCulture, out maxNodes) || maxNodes is < 1 or > 512))
        throw new ArgumentException("--uia-max-nodes must be an integer in the range 1..512.");
    var refreshIntervalMs = 250;
    if (refreshArgument is not null &&
        (!int.TryParse(refreshArgument["--uia-refresh-ms=".Length..], NumberStyles.None, CultureInfo.InvariantCulture, out refreshIntervalMs) || refreshIntervalMs is < 100 or > 5_000))
        throw new ArgumentException("--uia-refresh-ms must be an integer in the range 100..5000.");
    return (pid, isHexHwnd ? $"0x{hwndValue:X}" : hwnd, maxNodes, refreshIntervalMs);
}

static UiaSnapshotData? ParseUiaSnapshot(JsonElement root)
{
    if (!TryParseUiaRequestSequence(root, out var requestSequence) ||
        !root.TryGetProperty("nodes", out var nodesElement) || nodesElement.ValueKind != JsonValueKind.Array)
        return null;
    var nodes = new List<UiaNode>(nodesElement.GetArrayLength());
    foreach (var element in nodesElement.EnumerateArray())
    {
        UiaRect? bounds = null;
        if (element.TryGetProperty("bounds", out var boundsElement) && boundsElement.ValueKind == JsonValueKind.Array && boundsElement.GetArrayLength() == 4)
        {
            var values = boundsElement.EnumerateArray().Select(value => value.GetDouble()).ToArray();
            bounds = new UiaRect(values[0], values[1], values[2], values[3]);
        }
        nodes.Add(new UiaNode(
            element.TryGetProperty("path", out var path) ? path.GetString() ?? string.Empty : string.Empty,
            element.TryGetProperty("name", out var name) ? name.GetString() ?? string.Empty : string.Empty,
            element.TryGetProperty("automationId", out var automationId) ? automationId.GetString() ?? string.Empty : string.Empty,
            element.TryGetProperty("controlType", out var controlType) ? controlType.GetString() ?? string.Empty : string.Empty,
            element.TryGetProperty("enabled", out var enabled) && enabled.ValueKind == JsonValueKind.True,
            element.TryGetProperty("offscreen", out var offscreen) && offscreen.ValueKind == JsonValueKind.True,
            bounds));
    }
    return new UiaSnapshotData(
        requestSequence,
        root.TryGetProperty("pid", out var pid) ? pid.GetInt32() : 0,
        root.TryGetProperty("hwnd", out var hwnd) ? hwnd.GetString() ?? string.Empty : string.Empty,
        root.TryGetProperty("capturedUtc", out var capturedUtc) ? capturedUtc.GetDateTimeOffset() : DateTimeOffset.MinValue,
        nodes.ToArray(),
        root.TryGetProperty("truncated", out var truncated) && truncated.ValueKind == JsonValueKind.True);
}

static bool TryParseUiaRequestSequence(JsonElement root, out long requestSequence)
{
    requestSequence = 0;
    return root.TryGetProperty("requestId", out var requestIdElement) && requestIdElement.ValueKind == JsonValueKind.String &&
        requestIdElement.GetString() is string requestId &&
        requestId.StartsWith("frame-observer-readonly-", StringComparison.Ordinal) &&
        long.TryParse(requestId["frame-observer-readonly-".Length..], NumberStyles.None, CultureInfo.InvariantCulture, out requestSequence) &&
        requestSequence > 0;
}

static UiaControlCandidate? MatchUiaControl(OcrWord word, double screenX, double screenY, UiaNode[] nodes)
{
    var wordArea = word.Width * word.Height;
    if (wordArea <= 0 || !double.IsFinite(wordArea)) return null;
    var containingWindow = nodes
        .Where(node => node.ControlType == "ControlType.Window" && node.Enabled && !node.Offscreen && !string.IsNullOrWhiteSpace(node.Name) && node.Bounds is not null)
        .Select(node => (Node: node, Bounds: node.Bounds!))
        .Where(candidate => screenX + word.Width / 2 >= candidate.Bounds.X && screenX + word.Width / 2 <= candidate.Bounds.X + candidate.Bounds.Width &&
            screenY + word.Height / 2 >= candidate.Bounds.Y && screenY + word.Height / 2 <= candidate.Bounds.Y + candidate.Bounds.Height)
        .OrderBy(candidate => candidate.Bounds.Width * candidate.Bounds.Height)
        .FirstOrDefault();
    var scopePath = containingWindow.Node?.Path;
    var scopedNodes = scopePath is null
        ? nodes
        : nodes.Where(node => string.Equals(node.Path, scopePath, StringComparison.Ordinal) || node.Path.StartsWith(scopePath + ".", StringComparison.Ordinal)).ToArray();
    var candidates = scopedNodes
        .Where(node => node.Enabled && !node.Offscreen && !string.IsNullOrWhiteSpace(node.Name) && node.Bounds is not null)
        .Select(node =>
        {
            var bounds = node.Bounds!;
            var intersectionWidth = Math.Max(0, Math.Min(screenX + word.Width, bounds.X + bounds.Width) - Math.Max(screenX, bounds.X));
            var intersectionHeight = Math.Max(0, Math.Min(screenY + word.Height, bounds.Y + bounds.Height) - Math.Max(screenY, bounds.Y));
            var overlapRatio = intersectionWidth * intersectionHeight / wordArea;
            return (Node: node, OverlapRatio: overlapRatio, BoundsArea: bounds.Width * bounds.Height);
        })
        .Where(candidate => candidate.OverlapRatio >= 0.5)
        .OrderByDescending(candidate => candidate.OverlapRatio)
        .ThenBy(candidate => candidate.BoundsArea)
        .FirstOrDefault();
    return candidates.Node is null
        ? null
        : new UiaControlCandidate("spatial_overlap_candidate", scopePath ?? string.Empty, candidates.Node.Path, candidates.Node.Name, candidates.Node.AutomationId, candidates.Node.ControlType, candidates.OverlapRatio, candidates.Node.Bounds);
}

static long? GetCaptureAgeUs(long? captureTimestampQpcTicks, long? captureTimestampFrequency)
{
    if (captureTimestampFrequency != Stopwatch.Frequency || captureTimestampQpcTicks is not long captureTicks || captureTicks <= 0)
        return null;
    var now = Stopwatch.GetTimestamp();
    if (captureTicks > now) return null;
    return (long)Stopwatch.GetElapsedTime(captureTicks, now).TotalMicroseconds;
}

static async Task PumpMessagesAsync(
    ClientWebSocket socket,
    byte[] receiveBuffer,
    ChannelWriter<ObservedMessage> frameWriter,
    ChannelWriter<ObservedMessage> controlWriter,
    CancellationToken cancellationToken)
{
    try
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            var message = await ReceiveMessageAsync(socket, receiveBuffer, cancellationToken);
            if (message is null) break;
            if (message.Type == WebSocketMessageType.Binary)
                frameWriter.TryWrite(message);
            else
                await controlWriter.WriteAsync(message, cancellationToken);
        }
    }
    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { }
    catch (WebSocketException ex)
    {
        var payload = JsonSerializer.SerializeToUtf8Bytes(new { type = "error", message = "operator receive stopped: " + ex.GetType().Name });
        controlWriter.TryWrite(new ObservedMessage(WebSocketMessageType.Text, payload));
    }
    finally
    {
        frameWriter.TryComplete();
        controlWriter.TryComplete();
    }
}

static async Task<ObservedMessage?> ReceiveMessageAsync(ClientWebSocket socket, byte[] receiveBuffer, CancellationToken cancellationToken)
{
    using var output = new MemoryStream();
    WebSocketMessageType? messageType = null;
    while (true)
    {
        var part = await socket.ReceiveAsync(new ArraySegment<byte>(receiveBuffer), cancellationToken);
        if (part.MessageType == WebSocketMessageType.Close) return null;
        messageType ??= part.MessageType;
        if (part.MessageType != messageType) throw new InvalidDataException("WebSocket message changed type between fragments.");
        if (output.Length + part.Count > 32 * 1024 * 1024) throw new InvalidDataException("Operator message exceeds the 32 MiB observer limit.");
        output.Write(receiveBuffer, 0, part.Count);
        if (part.EndOfMessage)
            return new ObservedMessage(messageType.Value, output.GetBuffer().AsMemory(0, checked((int)output.Length)));
    }
}

static string ReadLong(JsonElement element, string name) =>
    element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Number ? value.GetInt64().ToString() : "n/a";

static string ReadBool(JsonElement element, string name) =>
    element.TryGetProperty(name, out var value) && value.ValueKind is JsonValueKind.True or JsonValueKind.False
        ? value.GetBoolean().ToString().ToLowerInvariant()
        : "unknown";

static string FormatTakeover(bool? takeoverRequired) => takeoverRequired switch
{
    true => "paused",
    false => "ready",
    null => "unknown (operator omits field)"
};

static string FormatAgePercentiles(List<long> samples)
{
    if (samples.Count == 0) return "n/a(samples=0)";
    samples.Sort();
    var p50 = samples[(samples.Count - 1) / 2];
    var p95 = samples[(int)Math.Ceiling(samples.Count * 0.95) - 1];
    return $"p50={p50}/p95={p95}/max={samples[^1]}/n={samples.Count}";
}

internal sealed record ObservedMessage(WebSocketMessageType Type, ReadOnlyMemory<byte> Payload);
internal sealed record OcrWord(string Text, double X, double Y, double? ScreenX, double? ScreenY, double Width, double Height);
internal sealed record UiaRect(double X, double Y, double Width, double Height);
internal sealed record UiaNode(string Path, string Name, string AutomationId, string ControlType, bool Enabled, bool Offscreen, UiaRect? Bounds);
internal sealed record UiaSnapshotData(long RequestSequence, int Pid, string Hwnd, DateTimeOffset CapturedUtc, UiaNode[] Nodes, bool Truncated);
internal sealed record UiaControlCandidate(string Correlation, string WindowScopePath, string Path, string Name, string AutomationId, string ControlType, double OverlapRatio, UiaRect? Bounds);
