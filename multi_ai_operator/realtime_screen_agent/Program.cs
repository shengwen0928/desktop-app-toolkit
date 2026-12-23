using System.Diagnostics;
using System.Net.WebSockets;
using System.Text.Json;
using System.Threading.Channels;
using DesktopToolkit.MultiAiOperator;

const string model = "gpt-realtime-2.1";
var actorId = ReadOption(args, "--actor") ?? "AI-01";
var shareScreen = args.Contains("--share-screen-with-openai", StringComparer.Ordinal);
var allowActions = args.Contains("--allow-actions", StringComparer.Ordinal);
var frameRate = int.TryParse(ReadOption(args, "--max-fps"), out var configuredFps) ? configuredFps : 10;
var maxFrameAgeMs = int.TryParse(ReadOption(args, "--max-frame-age-ms"), out var configuredAgeMs) ? configuredAgeMs : 1_000;
var maxOutputTokens = int.TryParse(ReadOption(args, "--max-output-tokens"), out var configuredOutputTokens) ? configuredOutputTokens : 512;
if (frameRate is < 1 or > 10) throw new ArgumentOutOfRangeException("--max-fps", "The permitted range is 1..10.");
if (maxFrameAgeMs is < 1 or > 5_000) throw new ArgumentOutOfRangeException("--max-frame-age-ms", "The permitted range is 1..5000.");
if (maxOutputTokens is < 64 or > 4_096) throw new ArgumentOutOfRangeException("--max-output-tokens", "The permitted range is 64..4096.");
if (!shareScreen)
    throw new InvalidOperationException("No screen data was sent. To explicitly enable cloud screen sharing, pass --share-screen-with-openai.");
var apiKey = Environment.GetEnvironmentVariable("OPENAI_API_KEY");
if (string.IsNullOrWhiteSpace(apiKey)) throw new InvalidOperationException("Set OPENAI_API_KEY in the environment before starting the explicitly enabled adapter.");

var configPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "DesktopAppToolkit", "multi-ai-operator", "actors.json");
if (!File.Exists(configPath)) throw new FileNotFoundException("Operator actor configuration was not found.");
string actorToken;
using (var config = JsonDocument.Parse(await File.ReadAllTextAsync(configPath)))
{
    var actor = config.RootElement.EnumerateArray().FirstOrDefault(item => string.Equals(item.GetProperty("Id").GetString(), actorId, StringComparison.Ordinal));
    if (actor.ValueKind == JsonValueKind.Undefined) throw new InvalidOperationException($"Actor '{actorId}' is not configured.");
    actorToken = actor.GetProperty("Token").GetString() ?? throw new InvalidDataException("Actor token is empty.");
}

using var cancellation = new CancellationTokenSource();
Console.CancelKeyPress += (_, eventArgs) => { eventArgs.Cancel = true; cancellation.Cancel(); };
using var operatorSocket = new ClientWebSocket();
await operatorSocket.ConnectAsync(new Uri("ws://127.0.0.1:47219/v1/connect"), cancellation.Token);
await SendOperatorEventAsync(operatorSocket, new { type = "auth", actor = actorId, token = actorToken }, cancellation.Token);
var receiveBuffer = new byte[64 * 1024];
var ready = await ReceiveMessageAsync(operatorSocket, receiveBuffer, cancellation.Token);
if (ready is null || ready.Type != WebSocketMessageType.Text) throw new InvalidDataException("Operator did not send ready status.");
var acknowledgementsSupported = false;
var actionProtocolAvailable = false;
var humanTakeoverRequired = false;
using (var readyJson = JsonDocument.Parse(ready.Payload))
{
    var root = readyJson.RootElement;
    if (root.TryGetProperty("type", out var type) && type.GetString() == "error") throw new InvalidOperationException(root.GetProperty("message").GetString());
    if (!root.TryGetProperty("type", out type) || type.GetString() != "ready") throw new InvalidDataException("Operator response was not ready.");
    acknowledgementsSupported = root.TryGetProperty("frameAcknowledgements", out var ackFlag) && ackFlag.ValueKind == JsonValueKind.True;
    humanTakeoverRequired = root.TryGetProperty("humanTakeoverRequired", out var takeoverFlag) && takeoverFlag.ValueKind == JsonValueKind.True;
    if (root.TryGetProperty("capabilities", out var capabilities) && capabilities.ValueKind == JsonValueKind.Array)
    {
        var names = capabilities.EnumerateArray().Where(item => item.ValueKind == JsonValueKind.String).Select(item => item.GetString()).ToHashSet(StringComparer.Ordinal);
        actionProtocolAvailable = names.Contains("human_takeover_resume") && names.Contains("actor_action_stop");
    }
}
if (allowActions && !actionProtocolAvailable)
    throw new InvalidOperationException("Action mode requires broker human_takeover_resume and actor_action_stop capabilities.");
if (allowActions && humanTakeoverRequired)
    throw new InvalidOperationException("Action mode is paused by an existing human takeover; observe and resume through the broker before enabling model actions.");

using var modelSocket = new ClientWebSocket();
modelSocket.Options.SetRequestHeader("Authorization", $"Bearer {apiKey}");
await modelSocket.ConnectAsync(new Uri($"wss://api.openai.com/v1/realtime?model={model}"), cancellation.Token);
var sessionCreated = await ReceiveMessageAsync(modelSocket, new byte[32 * 1024], cancellation.Token);
if (sessionCreated is null || sessionCreated.Type != WebSocketMessageType.Text) throw new InvalidDataException("Realtime API closed before creating a session.");
using (var sessionEvent = JsonDocument.Parse(sessionCreated.Payload))
{
    var type = sessionEvent.RootElement.TryGetProperty("type", out var eventType) ? eventType.GetString() : null;
    if (type == "error") throw new InvalidOperationException(sessionEvent.RootElement.GetProperty("error").GetProperty("message").GetString());
    if (type != "session.created") throw new InvalidDataException($"Expected session.created, received {type ?? "unknown"}.");
}
await SendModelEventAsync(modelSocket, new
{
    type = "session.update",
    session = new
    {
        type = "realtime",
        output_modalities = new[] { "text" },
        instructions = allowActions
            ? "Observe the latest desktop image. You may call desktop_actions for a small batch of reversible navigation or editing inputs when the visual evidence is clear. Never submit, send, purchase, publish, delete data, approve a sensitive operation, or act on unclear targets. If a task requires those actions, describe the needed human step in text instead. Coordinates are integer pixels relative to the supplied frame; vk is a Windows virtual-key code."
            : "Observe the latest desktop image. Describe visible UI state and text concisely. Do not claim to have acted or request actions. State uncertainty when text or controls are unclear."
    }
}, cancellation.Token);
var sessionUpdated = await ReceiveMessageAsync(modelSocket, new byte[32 * 1024], cancellation.Token);
if (sessionUpdated is null || sessionUpdated.Type != WebSocketMessageType.Text)
    throw new InvalidDataException("Realtime API closed before confirming session.update.");
using (var sessionUpdatedJson = JsonDocument.Parse(sessionUpdated.Payload))
{
    var updateType = sessionUpdatedJson.RootElement.TryGetProperty("type", out var type) ? type.GetString() : null;
    if (updateType == "error") throw new InvalidOperationException(sessionUpdatedJson.RootElement.GetProperty("error").GetProperty("message").GetString());
    if (updateType != "session.updated") throw new InvalidDataException($"Expected session.updated, received {updateType ?? "unknown"}.");
}

long coalescedFrames = 0;
var latestFrames = Channel.CreateBounded<ScreenFrame>(new BoundedChannelOptions(1)
{
    FullMode = BoundedChannelFullMode.DropOldest,
    SingleReader = true,
    SingleWriter = true
}, _ => Interlocked.Increment(ref coalescedFrames));
var modelSignals = Channel.CreateBounded<ModelSignal>(new BoundedChannelOptions(4)
{
    FullMode = BoundedChannelFullMode.Wait,
    SingleReader = true,
    SingleWriter = true
});
var operatorSignals = Channel.CreateBounded<OperatorSignal>(new BoundedChannelOptions(64)
{
    FullMode = BoundedChannelFullMode.Wait,
    SingleReader = true,
    SingleWriter = true
});
using var operatorSendGate = new SemaphoreSlim(1, 1);
var sendInterval = TimeSpan.FromSeconds(1d / frameRate);
var sender = SendLatestFramesAsync(latestFrames.Reader, modelSignals.Reader, operatorSignals.Reader, operatorSocket, operatorSendGate, modelSocket, allowActions, maxOutputTokens, sendInterval, TimeSpan.FromMilliseconds(maxFrameAgeMs), () => Interlocked.Read(ref coalescedFrames), cancellation.Token);
_ = sender.ContinueWith(task =>
{
    Console.Error.WriteLine("realtime_sender_stopped " + task.Exception?.GetBaseException().Message);
    cancellation.Cancel();
}, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
var modelReader = ReadModelEventsAsync(modelSocket, modelSignals.Writer, cancellation);
Console.WriteLine($"Realtime screen observer connected: actor={actorId} model={model} maxFps={frameRate} maxFrameAgeMs={maxFrameAgeMs} maxOutputTokens={maxOutputTokens} actions={(allowActions ? "enabled by explicit flag" : "disabled")}. Screen images are sent to OpenAI. Ctrl+C stops both streams.");
try
{
    while (!cancellation.IsCancellationRequested)
    {
        var message = await ReceiveMessageAsync(operatorSocket, receiveBuffer, cancellation.Token);
        if (message is null) break;
        if (message.Type == WebSocketMessageType.Text)
        {
            using var signalJson = JsonDocument.Parse(message.Payload);
            await operatorSignals.Writer.WriteAsync(new OperatorSignal(signalJson.RootElement.Clone()), cancellation.Token);
            continue;
        }
        if (message.Type != WebSocketMessageType.Binary) continue;
        var frame = FrameProtocolClient.ParseFrame(message.Payload);
        var jpeg = frame.Jpeg.ToArray();
        if (acknowledgementsSupported)
        {
            await operatorSendGate.WaitAsync(cancellation.Token);
            try { await FrameProtocolClient.AcknowledgeFrameAsync(operatorSocket, frame.Sequence, cancellation.Token); }
            finally { operatorSendGate.Release(); }
        }
        latestFrames.Writer.TryWrite(new ScreenFrame(frame.Sequence, frame.CapturedUtc, frame.CaptureTimestampQpcTicks, frame.CaptureTimestampFrequency, frame.Width, frame.Height, frame.OriginX ?? 0, frame.OriginY ?? 0, jpeg));
    }
}
catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { }
finally
{
    latestFrames.Writer.TryComplete();
    operatorSignals.Writer.TryComplete();
    cancellation.Cancel();
    try { await Task.WhenAll(sender, modelReader); }
    catch (OperationCanceledException) { }
    catch (Exception ex) { Console.Error.WriteLine("realtime_shutdown " + ex.GetBaseException().Message); }
    if (operatorSocket.State == WebSocketState.Open)
        try { await operatorSocket.CloseAsync(WebSocketCloseStatus.NormalClosure, "screen observer stopped", CancellationToken.None); } catch (WebSocketException) { }
    if (modelSocket.State == WebSocketState.Open)
        try { await modelSocket.CloseAsync(WebSocketCloseStatus.NormalClosure, "screen observer stopped", CancellationToken.None); } catch (WebSocketException) { }
}

static async Task SendLatestFramesAsync(ChannelReader<ScreenFrame> frames, ChannelReader<ModelSignal> modelSignals, ChannelReader<OperatorSignal> operatorSignals, ClientWebSocket operatorSocket, SemaphoreSlim operatorSendGate, ClientWebSocket socket, bool allowActions, int maxOutputTokens, TimeSpan interval, TimeSpan maxFrameAge, Func<long> readCoalescedFrames, CancellationToken cancellationToken)
{
    var lastSentAt = 0L;
    ScreenFrame? pendingFrame = null;
    Task<bool>? pendingFrameSignal = null;
    while (true)
    {
        if (pendingFrame is null)
        {
            pendingFrameSignal ??= frames.WaitToReadAsync(cancellationToken).AsTask();
            if (!await pendingFrameSignal) break;
            pendingFrameSignal = null;
        }
        ScreenFrame frame;
        if (pendingFrame is not null)
        {
            frame = pendingFrame;
            pendingFrame = null;
        }
        else
        {
            if (!frames.TryRead(out var nextFrame) || nextFrame is null) continue;
            frame = nextFrame;
        }
        if (lastSentAt != 0)
        {
            var remaining = interval - Stopwatch.GetElapsedTime(lastSentAt);
            if (remaining > TimeSpan.Zero) await Task.Delay(remaining, cancellationToken);
        }
        while (frames.TryRead(out var newestFrame)) frame = newestFrame;
        if (frame.CaptureTimestampFrequency != Stopwatch.Frequency || frame.CaptureTimestampQpcTicks is not long capturedAt || capturedAt <= 0)
        {
            Console.WriteLine($"stale_frame_skipped sequence={frame.Sequence} ageMs=unknown reason=qpc_unavailable");
            continue;
        }
        var frameAge = Stopwatch.GetElapsedTime(capturedAt);
        if (frameAge > maxFrameAge)
        {
            Console.WriteLine($"stale_frame_skipped sequence={frame.Sequence} ageMs={frameAge.TotalMilliseconds:F1} reason=max_age");
            continue;
        }
        var responseStartedAt = Stopwatch.GetTimestamp();
        var response = new Dictionary<string, object?>
        {
            ["conversation"] = "none",
            ["metadata"] = new { frame_sequence = frame.Sequence },
            ["max_output_tokens"] = maxOutputTokens,
            ["output_modalities"] = new[] { "text" },
            ["input"] = new object[]
            {
                new
                {
                    type = "message",
                    role = "user",
                    content = new object[]
                    {
                        new { type = "input_text", text = $"Observe frame sequence {frame.Sequence}, captured {frame.CapturedUtc?.ToString("O") ?? "unknown"}, size {frame.Width}x{frame.Height}, virtual-screen origin ({frame.OriginX},{frame.OriginY}). For desktop_actions, coordinates must be integer pixels relative to this image." },
                        new { type = "input_image", image_url = "data:image/jpeg;base64," + Convert.ToBase64String(frame.Jpeg) }
                    }
                }
            },
            ["tool_choice"] = allowActions ? "auto" : "none",
            ["parallel_tool_calls"] = false
        };
        if (allowActions) response["tools"] = new object[] { GetDesktopActionsTool() };
        await SendModelEventAsync(socket, new { type = "response.create", response }, cancellationToken);
        var dispatchedCallIds = new HashSet<string>(StringComparer.Ordinal);
        var streamedActionCallCount = 0;
        Task<bool>? pendingModelSignal = null;
        var cancellationRequested = false;
        string? activeResponseId = null;
        ModelResponseCompletion? responseCompletion = null;
        while (responseCompletion is null)
        {
            ModelSignal responseSignal;
            if (!allowActions)
            {
                pendingModelSignal ??= modelSignals.WaitToReadAsync(cancellationToken).AsTask();
                pendingFrameSignal ??= frames.WaitToReadAsync(cancellationToken).AsTask();
                await Task.WhenAny(pendingModelSignal, pendingFrameSignal);
                if (pendingModelSignal.IsCompletedSuccessfully && pendingModelSignal.Result &&
                    pendingFrameSignal.IsCompletedSuccessfully && pendingFrameSignal.Result)
                {
                    // Prefer a completed response when both became ready together; otherwise cancel only for a fresh newer frame.
                    pendingModelSignal = null;
                    if (!modelSignals.TryRead(out var readySignal) || readySignal is null) throw new InvalidDataException("Realtime model signal channel was ready but empty.");
                    responseSignal = readySignal;
                }
                else if (pendingFrameSignal.IsCompletedSuccessfully && pendingFrameSignal.Result && frames.TryRead(out var newerFrame))
                {
                    while (frames.TryRead(out var latestFrame)) newerFrame = latestFrame;
                    pendingFrameSignal = null;
                    pendingFrame = newerFrame;
                    if (IsFreshNewerFrame(newerFrame, frame.Sequence, capturedAt, maxFrameAge))
                    {
                        if (pendingModelSignal is { IsCompletedSuccessfully: true, Result: true })
                        {
                            pendingModelSignal = null;
                            if (!modelSignals.TryRead(out var completedSignal) || completedSignal is null)
                                throw new InvalidDataException("Realtime model signal channel was ready but empty.");
                            responseSignal = completedSignal;
                        }
                        else if (!cancellationRequested && activeResponseId is not null)
                        {
                            await CancelResponseAsync(socket, activeResponseId, cancellationToken);
                            cancellationRequested = true;
                            continue;
                        }
                        else continue;
                    }
                    else continue;
                }
                else
                {
                    pendingFrameSignal = null;
                    if (pendingModelSignal is not { IsCompletedSuccessfully: true, Result: true }) continue;
                    pendingModelSignal = null;
                    if (!modelSignals.TryRead(out var readySignal) || readySignal is null) throw new InvalidDataException("Realtime model signal channel was ready but empty.");
                    responseSignal = readySignal;
                }
            }
            else responseSignal = await modelSignals.ReadAsync(cancellationToken);
            if (responseSignal.Type == "response_created")
            {
                activeResponseId = responseSignal.ResponseId ?? throw new InvalidDataException("Realtime response.created did not include a response id.");
                if (!allowActions && !cancellationRequested && pendingFrame is { } latestFrame && IsFreshNewerFrame(latestFrame, frame.Sequence, capturedAt, maxFrameAge))
                {
                    await CancelResponseAsync(socket, activeResponseId, cancellationToken);
                    cancellationRequested = true;
                }
                continue;
            }
            if (responseSignal.Type == "action_call")
            {
                var call = responseSignal.ActionCall ?? throw new InvalidDataException("Realtime completed a function-call item without its call data.");
                if (!allowActions) throw new InvalidDataException("Realtime returned a function call while actions were disabled.");
                if (++streamedActionCallCount > 1) throw new InvalidDataException("Realtime returned more than one completed action call for a frame; only one action batch is permitted.");
                if (!string.Equals(call.Name, "desktop_actions", StringComparison.Ordinal))
                    throw new InvalidDataException($"Realtime returned unsupported function '{call.Name}'.");
                var actionFrameAge = Stopwatch.GetElapsedTime(capturedAt);
                if (actionFrameAge > maxFrameAge)
                {
                    Console.Error.WriteLine($"desktop_actions_skipped frameSequence={frame.Sequence} reason=stale_frame ageMs={actionFrameAge.TotalMilliseconds:F1} maxAgeMs={maxFrameAge.TotalMilliseconds:F0}");
                }
                else
                {
                    var timing = await DispatchDesktopActionsAsync(call, frame, capturedAt, maxFrameAge, operatorSignals, operatorSocket, operatorSendGate, cancellationToken);
                    if (timing is null)
                    {
                        var sendAge = Stopwatch.GetElapsedTime(capturedAt);
                        Console.Error.WriteLine($"desktop_actions_skipped frameSequence={frame.Sequence} reason=stale_after_send_gate ageMs={sendAge.TotalMilliseconds:F1} maxAgeMs={maxFrameAge.TotalMilliseconds:F0}");
                    }
                    else
                    {
                        Console.WriteLine($"desktop_actions_completed frameSequence={frame.Sequence} brokerSequence={timing.Sequence} functionCallToDispatchUs={(long)Stopwatch.GetElapsedTime(responseSignal.ReceivedAt, timing.DispatchedAt).TotalMicroseconds} captureToActionUs={(long)Stopwatch.GetElapsedTime(capturedAt, timing.CompletedAt).TotalMicroseconds} brokerLatencyUs={timing.BrokerLatencyUs} queueWaitUs={timing.QueueWaitUs} executorUs={timing.ExecutorUs}");
                    }
                }
                dispatchedCallIds.Add(call.CallId);
                continue;
            }
            if (responseSignal.Type != "response_done" || responseSignal.Response is null)
                throw new InvalidDataException($"Expected response.output_item.done or response.done for frame {frame.Sequence}, received {responseSignal.Type}.");
            responseCompletion = responseSignal.Response;
        }
        if (cancellationRequested && string.Equals(responseCompletion.Status, "cancelled", StringComparison.Ordinal))
        {
            lastSentAt = Stopwatch.GetTimestamp();
            Console.WriteLine($"model_response_superseded sequence={frame.Sequence} latestSequence={pendingFrame?.Sequence} status=cancelled ageAtCancelUs={(long)Stopwatch.GetElapsedTime(capturedAt).TotalMicroseconds} coalesced={readCoalescedFrames()}");
            continue;
        }
        if (!string.Equals(responseCompletion.Status, "completed", StringComparison.Ordinal))
            throw new InvalidOperationException($"Realtime response for frame {frame.Sequence} ended with status '{responseCompletion.Status}'; it cannot be reported as a successful model observation.");
        if (!responseCompletion.HasTextOutput && responseCompletion.ActionCalls.Length == 0 && dispatchedCallIds.Count == 0)
            throw new InvalidDataException($"Realtime response for frame {frame.Sequence} completed without non-empty output_text or a supported action call.");
        if (!allowActions && responseCompletion.ActionCalls.Length > 0)
            throw new InvalidDataException("Realtime returned a function call while actions were disabled.");
        if (responseCompletion.ActionCalls.Length > 1)
            throw new InvalidDataException("Realtime returned more than one desktop action call for a single frame; refusing sequential stale-frame execution.");
        foreach (var call in responseCompletion.ActionCalls)
        {
            if (dispatchedCallIds.Contains(call.CallId)) continue;
            if (!string.Equals(call.Name, "desktop_actions", StringComparison.Ordinal))
                throw new InvalidDataException($"Realtime returned unsupported function '{call.Name}'.");
            var actionFrameAge = Stopwatch.GetElapsedTime(capturedAt);
            if (actionFrameAge > maxFrameAge)
            {
                Console.Error.WriteLine($"desktop_actions_skipped frameSequence={frame.Sequence} reason=stale_frame ageMs={actionFrameAge.TotalMilliseconds:F1} maxAgeMs={maxFrameAge.TotalMilliseconds:F0}");
                continue;
            }
            var timing = await DispatchDesktopActionsAsync(call, frame, capturedAt, maxFrameAge, operatorSignals, operatorSocket, operatorSendGate, cancellationToken);
            if (timing is null)
            {
                var sendAge = Stopwatch.GetElapsedTime(capturedAt);
                Console.Error.WriteLine($"desktop_actions_skipped frameSequence={frame.Sequence} reason=stale_after_send_gate ageMs={sendAge.TotalMilliseconds:F1} maxAgeMs={maxFrameAge.TotalMilliseconds:F0}");
                continue;
            }
            Console.WriteLine($"desktop_actions_completed frameSequence={frame.Sequence} brokerSequence={timing.Sequence} captureToActionUs={(long)Stopwatch.GetElapsedTime(capturedAt, timing.CompletedAt).TotalMicroseconds} brokerLatencyUs={timing.BrokerLatencyUs} queueWaitUs={timing.QueueWaitUs} executorUs={timing.ExecutorUs}");
        }
        lastSentAt = Stopwatch.GetTimestamp();
        Console.WriteLine($"model_response sequence={frame.Sequence} status={responseCompletion.Status} frameAgeAtDispatchUs={(long)frameAge.TotalMicroseconds} captureToResponseUs={(long)Stopwatch.GetElapsedTime(capturedAt, responseCompletion.CompletedAt).TotalMicroseconds} responseElapsedUs={(long)Stopwatch.GetElapsedTime(responseStartedAt, responseCompletion.CompletedAt).TotalMicroseconds} jpegBytes={frame.Jpeg.Length} coalesced={readCoalescedFrames()}");
    }
}

static bool IsFreshNewerFrame(ScreenFrame candidate, long activeSequence, long activeCapturedAt, TimeSpan maxFrameAge) =>
    Stopwatch.GetElapsedTime(activeCapturedAt) > maxFrameAge &&
    candidate.Sequence != activeSequence &&
    candidate.CaptureTimestampFrequency == Stopwatch.Frequency &&
    candidate.CaptureTimestampQpcTicks is long candidateCapturedAt && candidateCapturedAt > 0 &&
    Stopwatch.GetElapsedTime(candidateCapturedAt) <= maxFrameAge;

static async Task CancelResponseAsync(ClientWebSocket socket, string responseId, CancellationToken cancellationToken)
{
    var cancelEventId = "cancel_" + Guid.NewGuid().ToString("N");
    await SendModelEventAsync(socket, new { type = "response.cancel", response_id = responseId, event_id = cancelEventId }, cancellationToken);
}

static object GetDesktopActionsTool() => new
{
    type = "function",
    name = "desktop_actions",
    description = "Execute one ordered batch of direct desktop mouse or keyboard input. Use only for clear, reversible navigation or editing. Never submit, send, purchase, publish, delete data, approve sensitive operations, or act on an unclear target. Coordinates are relative to the latest supplied frame.",
    strict = true,
    parameters = new
    {
        type = "object",
        properties = new
        {
            events = new
            {
                type = "array",
                minItems = 1,
                maxItems = 32,
                items = new
                {
                    type = "object",
                    properties = new
                    {
                        type = new { type = "string", @enum = new[] { "move", "click", "key" } },
                        x = new { type = new[] { "integer", "null" }, minimum = 0 },
                        y = new { type = new[] { "integer", "null" }, minimum = 0 },
                        button = new { type = new[] { "string", "null" }, @enum = new object?[] { "left", "right", "middle", null } },
                        vk = new { type = new[] { "integer", "null" }, minimum = 1, maximum = 254 }
                    },
                    required = new[] { "type", "x", "y", "button", "vk" },
                    additionalProperties = false
                }
            }
        },
        required = new[] { "events" },
        additionalProperties = false
    }
};

static async Task<ActionTiming?> DispatchDesktopActionsAsync(ActionToolCall call, ScreenFrame frame, long capturedAt, TimeSpan maxFrameAge, ChannelReader<OperatorSignal> operatorSignals, ClientWebSocket operatorSocket, SemaphoreSlim sendGate, CancellationToken cancellationToken)
{
    using var arguments = JsonDocument.Parse(call.Arguments);
    var root = arguments.RootElement;
    if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("events", out var events) || events.ValueKind != JsonValueKind.Array || events.GetArrayLength() is < 1 or > 32)
        throw new InvalidDataException("desktop_actions requires an events array containing 1..32 action events.");

    var actions = new List<object>(events.GetArrayLength());
    foreach (var item in events.EnumerateArray())
    {
        if (item.ValueKind != JsonValueKind.Object || !item.TryGetProperty("type", out var typeValue) || typeValue.ValueKind != JsonValueKind.String)
            throw new InvalidDataException("Every desktop action must have a string type.");
        foreach (var requiredProperty in new[] { "x", "y", "button", "vk" })
            if (!item.TryGetProperty(requiredProperty, out _)) throw new InvalidDataException($"Every desktop action must include '{requiredProperty}' (use null when unused).");
        var type = typeValue.GetString();
        switch (type)
        {
            case "move":
            {
                if (HasNonNull(item, "button") || HasNonNull(item, "vk")) throw new InvalidDataException("move cannot include button or vk values.");
                var (x, y) = ReadFramePoint(item, frame);
                actions.Add(new { type = "move", x = checked(frame.OriginX + x), y = checked(frame.OriginY + y) });
                break;
            }
            case "click":
            {
                if (HasNonNull(item, "vk")) throw new InvalidDataException("click cannot include a vk value.");
                var (x, y) = ReadFramePoint(item, frame);
                if (!item.TryGetProperty("button", out var buttonValue) || buttonValue.ValueKind != JsonValueKind.String)
                    throw new InvalidDataException("click requires a mouse button.");
                var button = buttonValue.GetString();
                if (button is not ("left" or "right" or "middle")) throw new InvalidDataException("click button must be left, right, or middle.");
                actions.Add(new { type = "click", x = checked(frame.OriginX + x), y = checked(frame.OriginY + y), button });
                break;
            }
            case "key":
            {
                if (HasNonNull(item, "x") || HasNonNull(item, "y") || HasNonNull(item, "button")) throw new InvalidDataException("key cannot include coordinates or a mouse button.");
                if (!item.TryGetProperty("vk", out var keyValue) || !keyValue.TryGetInt32(out var vk) || vk is < 1 or > 254)
                    throw new InvalidDataException("key requires a virtual key in the range 1..254.");
                actions.Add(new { type = "key", vk });
                break;
            }
            default:
                throw new InvalidDataException($"Unsupported desktop action type '{type}'.");
        }
    }

    await sendGate.WaitAsync(cancellationToken);
    long dispatchedAt;
    try
    {
        if (Stopwatch.GetElapsedTime(capturedAt) > maxFrameAge) return null;
        dispatchedAt = Stopwatch.GetTimestamp();
        await SendOperatorEventAsync(operatorSocket, new { type = "actions", events = actions }, cancellationToken);
    }
    finally { sendGate.Release(); }

    long? sequence = null;
    while (true)
    {
        var signal = await operatorSignals.ReadAsync(cancellationToken);
        var payload = signal.Payload;
        var signalType = payload.TryGetProperty("type", out var typeValue) ? typeValue.GetString() : null;
        if (signalType == "human_takeover")
        {
            await sendGate.WaitAsync(cancellationToken);
            try { await FrameProtocolClient.RequestStopAsync(operatorSocket, cancellationToken); }
            finally { sendGate.Release(); }
            throw new OperationCanceledException("Human takeover received; actor action queue was stopped and the adapter will disconnect without resuming.", cancellationToken);
        }
        if (signalType == "error")
        {
            var failedSequence = payload.TryGetProperty("sequence", out var failedValue) && failedValue.TryGetInt64(out var failed) ? failed : (long?)null;
            if (!failedSequence.HasValue || !sequence.HasValue || failedSequence.Value == sequence.Value)
            {
                var message = payload.TryGetProperty("message", out var messageValue) ? messageValue.GetString() : "operator rejected desktop action";
                throw new InvalidOperationException(message);
            }
        }
        if (signalType == "queued" && payload.TryGetProperty("sequence", out var queuedValue) && queuedValue.TryGetInt64(out var queuedSequence))
        {
            sequence = queuedSequence;
            continue;
        }
        if (signalType == "completed" && payload.TryGetProperty("sequence", out var completedValue) && completedValue.TryGetInt64(out var completedSequence) &&
            sequence == completedSequence)
        {
            return new ActionTiming(
                completedSequence,
                Stopwatch.GetTimestamp(),
                dispatchedAt,
                ReadLong(payload, "brokerLatencyUs"),
                ReadLong(payload, "queueWaitUs"),
                ReadLong(payload, "executorUs"));
        }
    }
}

static (int X, int Y) ReadFramePoint(JsonElement item, ScreenFrame frame)
{
    if (!item.TryGetProperty("x", out var xValue) || !xValue.TryGetInt32(out var x) ||
        !item.TryGetProperty("y", out var yValue) || !yValue.TryGetInt32(out var y) ||
        x < 0 || y < 0 || x >= frame.Width || y >= frame.Height)
        throw new InvalidDataException($"Action coordinates must be integer pixels inside the {frame.Width}x{frame.Height} frame.");
    return (x, y);
}

static long ReadLong(JsonElement root, string property) => root.TryGetProperty(property, out var value) && value.TryGetInt64(out var parsed) ? parsed : 0;

static bool HasNonNull(JsonElement root, string property) => root.TryGetProperty(property, out var value) && value.ValueKind != JsonValueKind.Null;

static async Task ReadModelEventsAsync(ClientWebSocket socket, ChannelWriter<ModelSignal> modelSignals, CancellationTokenSource shutdown)
{
    var buffer = new byte[32 * 1024];
    try
    {
        while (!shutdown.IsCancellationRequested)
        {
            var message = await ReceiveMessageAsync(socket, buffer, shutdown.Token);
            if (message is null) break;
            if (message.Type != WebSocketMessageType.Text) continue;
            using var json = JsonDocument.Parse(message.Payload);
            var root = json.RootElement;
            var type = root.TryGetProperty("type", out var eventType) ? eventType.GetString() : null;
            if (type == "response.created" && root.TryGetProperty("response", out var createdResponse) &&
                createdResponse.TryGetProperty("id", out var createdResponseId) && createdResponseId.GetString() is { Length: > 0 } responseId)
                modelSignals.TryWrite(new ModelSignal("response_created", null, null, Stopwatch.GetTimestamp(), responseId));
            else if (type == "response.output_text.delta" && root.TryGetProperty("delta", out var delta))
                Console.Write(delta.GetString());
            else if (type == "response.done")
            {
                Console.WriteLine();
                var status = root.TryGetProperty("response", out var response) && response.TryGetProperty("status", out var responseStatus)
                    ? responseStatus.GetString() ?? "unknown"
                    : "unknown";
                var hasTextOutput = response.TryGetProperty("output", out var output) && output.ValueKind == JsonValueKind.Array && output.EnumerateArray().Any(item =>
                    item.TryGetProperty("type", out var itemType) && itemType.GetString() == "message" &&
                    item.TryGetProperty("content", out var content) && content.ValueKind == JsonValueKind.Array && content.EnumerateArray().Any(part =>
                        part.TryGetProperty("type", out var partType) && partType.GetString() == "output_text" &&
                        part.TryGetProperty("text", out var text) && !string.IsNullOrWhiteSpace(text.GetString())));
                var actionCalls = ReadActionToolCalls(response);
                modelSignals.TryWrite(new ModelSignal("response_done", new ModelResponseCompletion(Stopwatch.GetTimestamp(), status, hasTextOutput, actionCalls), null, Stopwatch.GetTimestamp()));
            }
            else if (type == "response.output_item.done" && root.TryGetProperty("item", out var completedItem) &&
                completedItem.TryGetProperty("type", out var completedType) && completedType.GetString() == "function_call" &&
                completedItem.TryGetProperty("status", out var itemStatus) && itemStatus.GetString() == "completed")
            {
                modelSignals.TryWrite(new ModelSignal("action_call", null, ParseActionToolCall(completedItem), Stopwatch.GetTimestamp()));
            }
            else if (type == "error")
            {
                var errorNode = root.TryGetProperty("error", out var parsedError) ? parsedError : default;
                var messageText = errorNode.ValueKind == JsonValueKind.Object && errorNode.TryGetProperty("message", out var errorMessage)
                    ? errorMessage.GetString()
                    : "unknown";
                var clientEventId = errorNode.ValueKind == JsonValueKind.Object && errorNode.TryGetProperty("event_id", out var errorEventId)
                    ? errorEventId.GetString()
                    : null;
                if (clientEventId?.StartsWith("cancel_", StringComparison.Ordinal) == true)
                {
                    Console.Error.WriteLine("realtime_cancel_rejected " + messageText);
                    continue;
                }
                Console.Error.WriteLine("realtime_error " + messageText);
                throw new InvalidOperationException("Realtime response failed: " + messageText);
            }
        }
    }
    catch (OperationCanceledException) when (shutdown.IsCancellationRequested) { }
    catch (Exception ex) { Console.Error.WriteLine("realtime_stopped " + ex.Message); }
    finally { shutdown.Cancel(); }
}

static ActionToolCall[] ReadActionToolCalls(JsonElement response)
{
    if (!response.TryGetProperty("output", out var output) || output.ValueKind != JsonValueKind.Array) return [];
    var calls = new List<ActionToolCall>();
    foreach (var item in output.EnumerateArray())
    {
        if (!item.TryGetProperty("type", out var itemType) || itemType.GetString() != "function_call") continue;
        calls.Add(ParseActionToolCall(item));
    }
    return calls.ToArray();
}

static ActionToolCall ParseActionToolCall(JsonElement item)
{
    var name = item.TryGetProperty("name", out var nameValue) ? nameValue.GetString() : null;
    var callId = item.TryGetProperty("call_id", out var idValue) ? idValue.GetString() : null;
    var arguments = item.TryGetProperty("arguments", out var argumentsValue) ? argumentsValue.GetString() : null;
    if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(callId) || arguments is null)
        throw new InvalidDataException("Realtime returned a function_call without name, call_id, or arguments.");
    return new ActionToolCall(name, callId, arguments);
}

static async Task SendModelEventAsync(ClientWebSocket socket, object payload, CancellationToken cancellationToken)
{
    var bytes = JsonSerializer.SerializeToUtf8Bytes(payload);
    await socket.SendAsync(bytes, WebSocketMessageType.Text, true, cancellationToken);
}

static async Task SendOperatorEventAsync(ClientWebSocket socket, object payload, CancellationToken cancellationToken)
{
    var bytes = JsonSerializer.SerializeToUtf8Bytes(payload);
    await socket.SendAsync(bytes, WebSocketMessageType.Text, true, cancellationToken);
}

static async Task<ReceivedMessage?> ReceiveMessageAsync(ClientWebSocket socket, byte[] scratch, CancellationToken cancellationToken)
{
    using var output = new MemoryStream();
    WebSocketMessageType? messageType = null;
    while (true)
    {
        var part = await socket.ReceiveAsync(scratch, cancellationToken);
        if (part.MessageType == WebSocketMessageType.Close) return null;
        if (messageType.HasValue && messageType.Value != part.MessageType) throw new InvalidDataException("WebSocket message changed type between fragments.");
        messageType = part.MessageType;
        output.Write(scratch, 0, part.Count);
        if (part.EndOfMessage) return new ReceivedMessage(part.MessageType, output.ToArray());
    }
}

static string? ReadOption(string[] arguments, string name)
{
    var prefix = name + "=";
    return arguments.FirstOrDefault(argument => argument.StartsWith(prefix, StringComparison.Ordinal))?[prefix.Length..];
}

internal sealed record ScreenFrame(long Sequence, DateTimeOffset? CapturedUtc, long? CaptureTimestampQpcTicks, long? CaptureTimestampFrequency, int Width, int Height, int OriginX, int OriginY, byte[] Jpeg);
internal sealed record ActionToolCall(string Name, string CallId, string Arguments);
internal sealed record ActionTiming(long Sequence, long CompletedAt, long DispatchedAt, long BrokerLatencyUs, long QueueWaitUs, long ExecutorUs);
internal sealed record OperatorSignal(JsonElement Payload);
internal sealed record ModelResponseCompletion(long CompletedAt, string Status, bool HasTextOutput, ActionToolCall[] ActionCalls);
internal sealed record ModelSignal(string Type, ModelResponseCompletion? Response, ActionToolCall? ActionCall, long ReceivedAt, string? ResponseId = null);
internal sealed record ReceivedMessage(WebSocketMessageType Type, byte[] Payload);
