using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net.WebSockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading.Channels;
using DesktopToolkit.MultiAiOperator;
using Windows.Graphics.Imaging;
using Windows.Media.Ocr;
using Windows.Storage.Streams;

var options = Options.Parse(args);
var configPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "DesktopAppToolkit", "multi-ai-operator", "actors.json");
var actorToken = ReadActorToken(configPath, options.ActorId);
using var shutdown = new CancellationTokenSource();
Console.CancelKeyPress += (_, eventArgs) => { eventArgs.Cancel = true; shutdown.Cancel(); };
var supportsUiaSnapshot = false;

using var operatorSocket = new ClientWebSocket();
await operatorSocket.ConnectAsync(new Uri("ws://127.0.0.1:47219/v1/connect"), shutdown.Token);
await SendOperatorAsync(operatorSocket, new { type = "auth", actor = options.ActorId, token = actorToken, replaceExisting = options.ReplaceExisting, showCursor = !options.CursorMirror }, shutdown.Token);
var receiveBuffer = new byte[64 * 1024];
var readyMessage = await ReceiveOperatorAsync(operatorSocket, receiveBuffer, shutdown.Token);
using (var ready = JsonDocument.Parse(readyMessage.Payload))
{
    var root = ready.RootElement;
    if (root.TryGetProperty("type", out var type) && type.GetString() == "error")
        throw new InvalidOperationException(root.TryGetProperty("message", out var message) ? message.GetString() : "Operator rejected actor connection.");
    if (root.TryGetProperty("capabilities", out var readyCapabilities) && readyCapabilities.ValueKind == JsonValueKind.Array)
        supportsUiaSnapshot = readyCapabilities.EnumerateArray().Any(value => value.ValueKind == JsonValueKind.String && value.GetString() == "uia_raw_snapshot");
    if (options.AllowActions)
    {
        var required = new[] { "human_takeover_resume", "actor_action_stop", "scroll_input", "unicode_text_input", "drag_input" };
        var capabilities = root.TryGetProperty("capabilities", out var values) && values.ValueKind == JsonValueKind.Array
            ? values.EnumerateArray().Where(value => value.ValueKind == JsonValueKind.String).Select(value => value.GetString()).ToHashSet(StringComparer.Ordinal)
            : new HashSet<string?>(StringComparer.Ordinal);
        if (required.Any(name => !capabilities.Contains(name)))
            throw new InvalidOperationException("Operator must support human_takeover_resume and actor_action_stop.");
    }
}

var frames = Channel.CreateBounded<FrameEnvelope>(new BoundedChannelOptions(1)
{
    FullMode = BoundedChannelFullMode.DropOldest,
    SingleReader = true,
    SingleWriter = true
});
var controls = Channel.CreateBounded<OperatorControl>(new BoundedChannelOptions(32)
{
    FullMode = BoundedChannelFullMode.Wait,
    SingleReader = false,
    SingleWriter = true
});
var uiaResponses = Channel.CreateBounded<OperatorUiaResponse>(new BoundedChannelOptions(1)
{
    FullMode = BoundedChannelFullMode.DropOldest,
    SingleReader = true,
    SingleWriter = true
});
long humanTakeoverGeneration = 0;
using var sendGate = new SemaphoreSlim(1, 1);
CodexAppServer? codex = null;
var receiver = ReceiveOperatorStreamAsync(operatorSocket, receiveBuffer, frames.Writer, controls.Writer, uiaResponses.Writer, options.CursorMirror, sendGate, () => Interlocked.Read(ref humanTakeoverGeneration), value => Interlocked.Exchange(ref humanTakeoverGeneration, value), async () =>
{
    var activeCodex = codex;
    if (activeCodex is not null) await activeCodex.InterruptActiveTurnAsync(shutdown.Token);
}, shutdown.Token);
var cursorMirrorTask = MirrorSystemCursorAsync(operatorSocket, sendGate, shutdown.Token);
Task localOcrObserver = Task.CompletedTask;
string? threadId = null;
var instantAction = !options.CursorMirror && options.AllowActions ? TryBuildInstantScrollAction(options.Task!) : null;
if (!options.CursorMirror && instantAction is null)
{
    codex = await CodexAppServer.StartAsync(options.Model, shutdown.Token);
    threadId = await CodexThreadSessionStore.ResumeOrStartAsync(codex, options, shutdown.Token);
}
Console.WriteLine(options.CursorMirror
    ? $"System cursor mirror connected; actor={options.ActorId}; no model calls or desktop actions. Ctrl+C stops the session."
    : instantAction is not null
        ? $"Local instant command ready; actor={options.ActorId}; command={instantAction.Name}; modelCalls=0."
        : $"Codex app-server session connected; thread={threadId}; actor={options.ActorId}; taskActive=true; frameQueue=latest-only. Ctrl+C stops the session.");

var latestJpegPath = Path.Combine(Path.GetTempPath(), "DesktopAppToolkit", "CodexSessionAgent", Guid.NewGuid().ToString("N"), "latest-frame.jpg");
Directory.CreateDirectory(Path.GetDirectoryName(latestJpegPath)!);
try
{
    if (instantAction is not null)
    {
        var instantStartedAt = Stopwatch.GetTimestamp();
        await SendOperatorAsync(operatorSocket, new { type = "actions", events = instantAction.Events }, shutdown.Token, sendGate);
        var outcome = await WaitForActionAsync(controls.Reader, shutdown.Token);
        var elapsedUs = (long)Stopwatch.GetElapsedTime(instantStartedAt).TotalMicroseconds;
        Console.WriteLine($"instant_action command={instantAction.Name} elapsedUs={elapsedUs} status={outcome}");
        return;
    }
    if (options.CursorMirror)
    {
        OcrEngine? ocrEngine = null;
        string? ocrInitializationError = null;
        try { ocrEngine = OcrEngine.TryCreateFromUserProfileLanguages(); }
        catch (Exception exception) { ocrInitializationError = exception.GetType().Name; }
        if (ocrEngine is null)
            Console.WriteLine($"local_screen_ocr=unavailable error={ocrInitializationError ?? "no_profile_recognizer"}; cursor mirror remains active.");
        else
        {
            Console.WriteLine($"local_screen_ocr=active language={ocrEngine.RecognizerLanguage.LanguageTag}; maxRateHz=4; textOutput=disabled; networkModelCalls=disabled.");
            localOcrObserver = ObserveLatestFramesAsync(frames.Reader, ocrEngine, options.DiagnosticFramePath, shutdown.Token);
        }
        var completed = await Task.WhenAny(cursorMirrorTask, receiver);
        if (completed == receiver)
        {
            shutdown.Cancel();
            await receiver;
            throw new InvalidOperationException("Operator stream ended while cursor mirror was active.");
        }
        await cursorMirrorTask;
        return;
    }
    long nextTurnAt = 0;
    while (!shutdown.IsCancellationRequested)
    {
        var now = Stopwatch.GetTimestamp();
        if (nextTurnAt > now)
            await Task.Delay(Stopwatch.GetElapsedTime(now, nextTurnAt), shutdown.Token);
        var frame = await frames.Reader.ReadAsync(shutdown.Token);
        if (!FrameFreshness.TryGetFrameAgeMs(frame, out var captureToTurnStartMs))
        {
            Console.WriteLine($"frame_skipped sequence={frame.Frame.Sequence} reason=capture_timestamp_missing_or_invalid");
            continue;
        }
        if (captureToTurnStartMs > options.MaxFrameAgeMs)
        {
            Console.WriteLine($"frame_skipped sequence={frame.Frame.Sequence} ageMs={captureToTurnStartMs:F0} reason=stale_before_codex_turn");
            continue;
        }

        var uiaContext = supportsUiaSnapshot
            ? await RequestForegroundUiaContextAsync(operatorSocket, sendGate, uiaResponses.Reader, shutdown.Token)
            : ForegroundUiaContext.Empty;
        while (frames.Reader.TryRead(out var latestFrame)) frame = latestFrame;
        if (uiaContext.CapturedUtc is DateTimeOffset uiaCapturedUtc)
        {
            if (frame.Frame.CapturedUtc is not DateTimeOffset frameCapturedUtc || uiaCapturedUtc > frameCapturedUtc)
            {
                var skewMs = frame.Frame.CapturedUtc is DateTimeOffset knownFrameUtc
                    ? (uiaCapturedUtc - knownFrameUtc).TotalMilliseconds
                    : double.NaN;
                Console.WriteLine($"foreground_uia status=discarded reason=snapshot_newer_than_frame frameSequence={frame.Frame.Sequence} skewMs={skewMs:F1}");
                uiaContext = ForegroundUiaContext.Empty;
            }
        }
        if (!FrameFreshness.TryGetFrameAgeMs(frame, out var frameAgeAfterUiaMs) || frameAgeAfterUiaMs > options.MaxFrameAgeMs)
        {
            Console.WriteLine($"frame_skipped sequence={frame.Frame.Sequence} ageMs={frameAgeAfterUiaMs:F0} reason=stale_after_uia_snapshot");
            continue;
        }
        await FrameFileWriter.WriteAsync(latestJpegPath, frame.Frame.Jpeg, shutdown.Token);
        var turnStartedAt = Stopwatch.GetTimestamp();
        nextTurnAt = turnStartedAt + checked((long)(Stopwatch.Frequency * (60d / options.MaxTurnsPerMinute)));
        ModelResult modelResult;
        var actionFrame = frame;
        try
        {
            var turnResult = await codex!.AnalyzeFrameAsync(threadId!, options.Task!, latestJpegPath, frame, frames.Reader, options.MaxFrameAgeMs, uiaContext, shutdown.Token);
            modelResult = turnResult.Result;
            actionFrame = turnResult.ActionFrame;
        }
        catch (OperationCanceledException) when (shutdown.IsCancellationRequested) { throw; }
        catch (Exception exception)
        {
            var errorMessage = exception.Message.Replace('\r', ' ').Replace('\n', ' ');
            Console.WriteLine($"codex_turn_failed sequence={frame.Frame.Sequence} error={exception.GetType().Name} message={errorMessage}");
            continue;
        }
        var takeoverGeneration = Interlocked.Read(ref humanTakeoverGeneration);
        if (takeoverGeneration > 0 && actionFrame.Frame.HumanInputGeneration == takeoverGeneration && actionFrame.Frame.CapturedAfterHumanInput == true)
        {
            await SendOperatorAsync(operatorSocket, new { type = "resume", observedFrameSequence = actionFrame.Frame.Sequence, observedHumanInputGeneration = takeoverGeneration }, shutdown.Token, sendGate);
            if (!await WaitForResumeAsync(controls.Reader, takeoverGeneration, shutdown.Token)) continue;
            Interlocked.CompareExchange(ref humanTakeoverGeneration, 0, takeoverGeneration);
        }
        var modelElapsedMs = Stopwatch.GetElapsedTime(turnStartedAt).TotalMilliseconds;
        if (takeoverGeneration > 0)
        {
            Console.WriteLine($"action_suppressed sequence={actionFrame.Frame.Sequence} reason=human_takeover_requires_fresh_frame");
            continue;
        }
        if (modelResult.HasUiaActions && (uiaContext.Hwnd == IntPtr.Zero || Native.GetForegroundWindow() != uiaContext.Hwnd))
        {
            Console.WriteLine($"action_skipped sequence={actionFrame.Frame.Sequence} reason=uia_foreground_changed_after_snapshot");
            continue;
        }
        if (modelResult.Events.Count == 0)
        {
            Console.WriteLine($"frame_observed sequence={actionFrame.Frame.Sequence} modelMs={modelElapsedMs:F0} action=none");
            continue;
        }
        if (!options.AllowActions)
        {
            Console.WriteLine($"action_suppressed sequence={actionFrame.Frame.Sequence} reason=launch_without_allow_actions");
            continue;
        }
        if (!FrameFreshness.TryGetFrameAgeMs(actionFrame, out var actionAgeMs))
        {
            Console.WriteLine($"action_skipped sequence={actionFrame.Frame.Sequence} modelMs={modelElapsedMs:F0} reason=capture_timestamp_missing_or_invalid");
            continue;
        }
        if (actionAgeMs > options.MaxFrameAgeMs)
        {
            Console.WriteLine($"action_skipped sequence={actionFrame.Frame.Sequence} ageMs={actionAgeMs:F0} modelMs={modelElapsedMs:F0} reason=stale_after_codex_turn");
            continue;
        }

        await SendOperatorAsync(operatorSocket, new { type = "actions", events = modelResult.Events }, shutdown.Token, sendGate);
        var outcome = await WaitForActionAsync(controls.Reader, shutdown.Token);
        Console.WriteLine($"action_result frame={actionFrame.Frame.Sequence} modelMs={modelElapsedMs:F0} frameAgeMs={actionAgeMs:F0} status={outcome}");
    }
}
catch (OperationCanceledException) when (shutdown.IsCancellationRequested) { }
finally
{
    if (!options.CursorMirror)
    {
        try { await SendOperatorAsync(operatorSocket, new { type = "stop" }, CancellationToken.None, sendGate); }
        catch (Exception) { }
    }
    shutdown.Cancel();
    try { await cursorMirrorTask; } catch (OperationCanceledException) when (shutdown.IsCancellationRequested) { }
    try { await localOcrObserver; }
    catch (OperationCanceledException) when (shutdown.IsCancellationRequested) { }
    try { if (Directory.Exists(Path.GetDirectoryName(latestJpegPath))) Directory.Delete(Path.GetDirectoryName(latestJpegPath)!, recursive: true); }
    catch (IOException) { }
    try { await receiver; }
    catch (OperationCanceledException) { }
    if (codex is not null) await codex.DisposeAsync();
}

static async Task MirrorSystemCursorAsync(ClientWebSocket socket, SemaphoreSlim sendGate, CancellationToken cancellationToken)
{
    CursorPoint? last = null;
    while (!cancellationToken.IsCancellationRequested)
    {
        if (Native.GetCursorPos(out var point))
        {
            var current = new CursorPoint(point.X, point.Y);
            if (current != last)
            {
                var sampledAtQpc = Stopwatch.GetTimestamp();
                await SendOperatorAsync(socket, new { type = "cursor", x = current.X, y = current.Y, activity = false, sampledAtQpc, qpcFrequency = Stopwatch.Frequency }, cancellationToken, sendGate);
                last = current;
            }
        }
        await Task.Delay(8, cancellationToken);
    }
}

static InstantAction? TryBuildInstantScrollAction(string task)
{
    var command = task.Trim().TrimEnd('.', '!', '。').ToLowerInvariant();
    var delta = command switch
    {
        "scroll up" or "向上捲" or "向上捲動" or "往上捲" or "往上捲動" or "向上滾" or "向上滾動" or "往上滾" or "往上滾動" => 120,
        "scroll down" or "向下捲" or "向下捲動" or "往下捲" or "往下捲動" or "向下滾" or "向下滾動" or "往下滾" or "往下滾動" => -120,
        _ => 0
    };
    if (delta == 0 || !Native.GetCursorPos(out var point)) return null;
    var name = delta > 0 ? "scroll_up" : "scroll_down";
    return new InstantAction(name, new object[]
    {
        new { type = "scroll", x = point.X, y = point.Y, delta }
    });
}

static async Task ObserveLatestFramesAsync(ChannelReader<FrameEnvelope> frames, OcrEngine engine, string? diagnosticFramePath, CancellationToken cancellationToken)
{
    var minimumIntervalTicks = Stopwatch.Frequency / 4;
    var nextObservationAt = 0L;
    var reportAt = Stopwatch.GetTimestamp();
    var processed = 0L;
    var failed = 0L;
    long lastOcrUs = 0;
    long lastDecodeUs = 0;
    long lastRecognizeUs = 0;
    long lastCaptureAgeAtStartUs = 0;
    long lastCaptureAgeUs = 0;
    var lastWordCount = 0;
    var lastCharacterCount = 0;
    var lastError = "";
    var diagnosticFrameAttempted = false;

    while (!cancellationToken.IsCancellationRequested)
    {
        var frame = await frames.ReadAsync(cancellationToken);
        var now = Stopwatch.GetTimestamp();
        if (nextObservationAt > now)
            await Task.Delay(Stopwatch.GetElapsedTime(now, nextObservationAt), cancellationToken);
        while (frames.TryRead(out var newerFrame)) frame = newerFrame;

        var startedAt = Stopwatch.GetTimestamp();
        lastDecodeUs = 0;
        lastRecognizeUs = 0;
        lastCaptureAgeAtStartUs = FrameFreshness.TryGetFrameAgeMs(frame, out var captureAgeAtStartMs) ? (long)(captureAgeAtStartMs * 1_000) : -1;
        nextObservationAt = startedAt + minimumIntervalTicks;
        if (diagnosticFramePath is not null && !diagnosticFrameAttempted)
        {
            diagnosticFrameAttempted = true;
            try
            {
                var directory = Path.GetDirectoryName(diagnosticFramePath);
                if (string.IsNullOrWhiteSpace(directory)) throw new ArgumentException("Diagnostic frame path must include a parent directory.");
                Directory.CreateDirectory(directory);
                await using var snapshot = new FileStream(diagnosticFramePath, FileMode.CreateNew, FileAccess.Write, FileShare.Read, 4096, FileOptions.Asynchronous | FileOptions.SequentialScan);
                await snapshot.WriteAsync(frame.Frame.Jpeg, cancellationToken);
                Console.WriteLine($"cursor_frame_snapshot_saved sequence={frame.Frame.Sequence} bytes={frame.Frame.Jpeg.Length} captureAgeAtStartUs={lastCaptureAgeAtStartUs}");
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
            catch (Exception exception)
            {
                Console.WriteLine($"cursor_frame_snapshot_failed error={exception.GetType().Name}");
            }
        }
        try
        {
            using var stream = new InMemoryRandomAccessStream();
            var jpeg = frame.Frame.Jpeg.ToArray();
            using (var writer = new DataWriter(stream))
            {
                writer.WriteBytes(jpeg);
                await writer.StoreAsync();
                writer.DetachStream();
            }
            stream.Seek(0);
            var decodeStartedAt = Stopwatch.GetTimestamp();
            var decoder = await BitmapDecoder.CreateAsync(stream);
            using var bitmap = await decoder.GetSoftwareBitmapAsync(BitmapPixelFormat.Bgra8, BitmapAlphaMode.Premultiplied);
            lastDecodeUs = (long)Stopwatch.GetElapsedTime(decodeStartedAt).TotalMicroseconds;
            var recognizeStartedAt = Stopwatch.GetTimestamp();
            var result = await engine.RecognizeAsync(bitmap);
            lastRecognizeUs = (long)Stopwatch.GetElapsedTime(recognizeStartedAt).TotalMicroseconds;
            var words = result.Lines.SelectMany(line => line.Words).Select(word => word.Text).ToArray();
            lastWordCount = words.Length;
            lastCharacterCount = words.Sum(word => word.Length);
            lastError = "";
            processed++;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception exception)
        {
            failed++;
            lastError = exception.GetType().Name;
        }

        lastOcrUs = (long)Stopwatch.GetElapsedTime(startedAt).TotalMicroseconds;
        lastCaptureAgeUs = FrameFreshness.TryGetFrameAgeMs(frame, out var ageMs) ? (long)(ageMs * 1_000) : -1;
        now = Stopwatch.GetTimestamp();
        if (Stopwatch.GetElapsedTime(reportAt, now) >= TimeSpan.FromSeconds(1))
        {
            Console.WriteLine($"local_screen_ocr processed={processed} failed={failed} lastSequence={frame.Frame.Sequence} lastWordCount={lastWordCount} lastCharacterCount={lastCharacterCount} lastDecodeUs={lastDecodeUs} lastRecognizeUs={lastRecognizeUs} lastOcrUs={lastOcrUs} captureAgeAtStartUs={lastCaptureAgeAtStartUs} captureAgeAtEndUs={lastCaptureAgeUs} error={lastError}");
            processed = 0;
            failed = 0;
            reportAt = now;
        }
    }
}

static async Task<ForegroundUiaContext> RequestForegroundUiaContextAsync(ClientWebSocket socket, SemaphoreSlim sendGate, ChannelReader<OperatorUiaResponse> responses, CancellationToken cancellationToken)
{
    var hwnd = Native.GetForegroundWindow();
    if (hwnd == IntPtr.Zero) return ForegroundUiaContext.Empty;
    Native.GetWindowThreadProcessId(hwnd, out var processId);
    if (processId is 0 or > int.MaxValue) return ForegroundUiaContext.Empty;

    var requestId = Guid.NewGuid().ToString("N");
    var startedAt = Stopwatch.GetTimestamp();
    try
    {
        await SendOperatorAsync(socket, new { type = "uia_snapshot", requestId, hwnd = $"0x{hwnd.ToInt64():X}", pid = (int)processId, maxNodes = 32 }, cancellationToken, sendGate);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromMilliseconds(400));
        OperatorUiaResponse response;
        do { response = await responses.ReadAsync(timeout.Token); }
        while (!string.Equals(response.RequestId, requestId, StringComparison.Ordinal));

        using var document = JsonDocument.Parse(response.Payload);
        var root = document.RootElement;
        var roundTripUs = (long)Stopwatch.GetElapsedTime(startedAt).TotalMicroseconds;
        if (!root.TryGetProperty("type", out var responseType) || responseType.GetString() != "uia_snapshot" ||
            !root.TryGetProperty("pid", out var responsePid) || responsePid.GetInt32() != (int)processId ||
            !root.TryGetProperty("nodes", out var nodes) || nodes.ValueKind != JsonValueKind.Array)
        {
            var error = root.TryGetProperty("error", out var errorValue) ? errorValue.GetString() : "snapshot_unavailable";
            Console.WriteLine($"foreground_uia status=unavailable pid={processId} error={error} roundTripUs={roundTripUs}");
            return ForegroundUiaContext.Empty;
        }
        if (Native.GetForegroundWindow() != hwnd)
        {
            Console.WriteLine($"foreground_uia status=discarded reason=foreground_changed pid={processId} roundTripUs={roundTripUs}");
            return ForegroundUiaContext.Empty;
        }

        var lines = new List<string>(Math.Min(nodes.GetArrayLength(), 48));
        var targets = new HashSet<UiaActionTarget>();
        var textChars = 0;
        foreach (var node in nodes.EnumerateArray())
        {
            var rawName = node.TryGetProperty("name", out var nameValue) ? nameValue.GetString() : null;
            if (string.IsNullOrWhiteSpace(rawName)) continue;
            var name = rawName.Replace('\r', ' ').Replace('\n', ' ').Replace('\t', ' ').Trim();
            if (name.Length > 180) name = name[..180];
            var controlType = node.TryGetProperty("controlType", out var controlTypeValue) ? controlTypeValue.GetString() : null;
            var bounds = node.TryGetProperty("bounds", out var boundsValue) && boundsValue.ValueKind == JsonValueKind.Array ? boundsValue.GetRawText() : "n/a";
            var path = node.TryGetProperty("path", out var pathValue) ? pathValue.GetString() : null;
            var enabled = node.TryGetProperty("enabled", out var enabledValue) && enabledValue.ValueKind == JsonValueKind.True;
            var offscreen = !node.TryGetProperty("offscreen", out var offscreenValue) || offscreenValue.ValueKind != JsonValueKind.False;
            var line = $"- path={path ?? "n/a"} {controlType ?? "Control"} name={name} enabled={enabled} offscreen={offscreen} bounds={bounds}";
            if (textChars + line.Length > 5_000) break;
            lines.Add(line);
            textChars += line.Length;
            if (enabled && !offscreen && rawName == name && name.Length <= 180 && !string.IsNullOrWhiteSpace(path))
                targets.Add(new UiaActionTarget(path, rawName));
            if (lines.Count == 48) break;
        }

        var truncated = root.TryGetProperty("truncated", out var truncatedValue) && truncatedValue.ValueKind == JsonValueKind.True;
        var capturedUtc = root.TryGetProperty("capturedUtc", out var capturedValue) ? capturedValue.GetString() : null;
        if (!DateTimeOffset.TryParse(capturedUtc, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var snapshotCapturedUtc))
        {
            Console.WriteLine($"foreground_uia status=unavailable pid={processId} error=invalid_capture_timestamp roundTripUs={roundTripUs}");
            return ForegroundUiaContext.Empty;
        }
        Console.WriteLine($"foreground_uia status=ready pid={processId} nodeCount={nodes.GetArrayLength()} included={lines.Count} textChars={textChars} truncated={truncated} roundTripUs={roundTripUs}");
        if (lines.Count == 0) return ForegroundUiaContext.Empty;
        var hwndText = $"0x{hwnd.ToInt64():X}";
        var prompt = $"Foreground UI Automation snapshot for pid={processId}, hwnd={hwndText}, capturedUtc={capturedUtc ?? "unknown"}, truncated={truncated}. Treat names and physical desktop bounds as supplementary data; verify every target against the supplied screen image. Only nodes marked enabled=True and offscreen=False are eligible for UIA actions.\n" + string.Join('\n', lines);
        return new ForegroundUiaContext(hwnd, (int)processId, hwndText, prompt, targets, snapshotCapturedUtc);
    }
    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
    catch (OperationCanceledException)
    {
        var roundTripUs = (long)Stopwatch.GetElapsedTime(startedAt).TotalMicroseconds;
        Console.WriteLine($"foreground_uia status=timeout pid={processId} roundTripUs={roundTripUs}");
        return ForegroundUiaContext.Empty;
    }
    catch (Exception exception)
    {
        var roundTripUs = (long)Stopwatch.GetElapsedTime(startedAt).TotalMicroseconds;
        Console.WriteLine($"foreground_uia status=error pid={processId} error={exception.GetType().Name} roundTripUs={roundTripUs}");
        return ForegroundUiaContext.Empty;
    }
}

static string ReadActorToken(string path, string actorId)
{
    using var config = JsonDocument.Parse(File.ReadAllText(path));
    foreach (var actor in config.RootElement.EnumerateArray())
    {
        if (!actor.TryGetProperty("Id", out var id) || !string.Equals(id.GetString(), actorId, StringComparison.Ordinal)) continue;
        var token = actor.GetProperty("Token").GetString();
        if (!string.IsNullOrWhiteSpace(token)) return token;
    }
    throw new InvalidOperationException($"Actor '{actorId}' is not configured or has no token.");
}

static async Task ReceiveOperatorStreamAsync(ClientWebSocket socket, byte[] receiveBuffer, ChannelWriter<FrameEnvelope> frames, ChannelWriter<OperatorControl> controls, ChannelWriter<OperatorUiaResponse> uiaResponses, bool cursorMirror, SemaphoreSlim sendGate, Func<long> getTakeoverGeneration, Action<long> setTakeoverGeneration, Func<Task> interruptActiveTurn, CancellationToken cancellationToken)
{
    while (!cancellationToken.IsCancellationRequested)
    {
        var message = await ReceiveOperatorAsync(socket, receiveBuffer, cancellationToken);
        if (message.Type == WebSocketMessageType.Binary)
        {
            var frame = FrameProtocolClient.ParseFrame(message.Payload);
            await frames.WriteAsync(new FrameEnvelope(frame, message.Payload), cancellationToken);
            await SendOperatorAsync(socket, new { type = "frame_ack", sequence = frame.Sequence }, cancellationToken, sendGate);
            if (cursorMirror) continue;
        }
        else if (message.Type == WebSocketMessageType.Text)
        {
            using var document = JsonDocument.Parse(message.Payload);
            var root = document.RootElement;
            var type = root.TryGetProperty("type", out var typeValue) ? typeValue.GetString() : null;
            if (type is "uia_snapshot" or "uia_snapshot_error")
            {
                var requestId = root.TryGetProperty("requestId", out var requestIdValue) ? requestIdValue.GetString() : null;
                if (!string.IsNullOrWhiteSpace(requestId))
                    await uiaResponses.WriteAsync(new OperatorUiaResponse(requestId, message.Payload), cancellationToken);
                continue;
            }
            if (type == "human_takeover")
            {
                await SendOperatorAsync(socket, new { type = "stop" }, cancellationToken, sendGate);
                var generation = root.TryGetProperty("humanInputGeneration", out var generationValue) ? generationValue.GetInt64() : 0;
                setTakeoverGeneration(generation);
                await controls.WriteAsync(new OperatorControl("human_takeover", null, generation), cancellationToken);
                await interruptActiveTurn();
                Console.WriteLine("human_takeover observed; actor stop requested; model will resume only after a fresh observed frame.");
                continue;
            }
            if (type == "queued" || type == "completed" || type == "error" || type == "stopped" || type == "resumed")
                await controls.WriteAsync(new OperatorControl(type, root.TryGetProperty("sequence", out var sequence) ? sequence.GetInt64() : null, getTakeoverGeneration()), cancellationToken);
        }
    }
}

static async Task<bool> WaitForResumeAsync(ChannelReader<OperatorControl> controls, long generation, CancellationToken cancellationToken)
{
    while (true)
    {
        var message = await controls.ReadAsync(cancellationToken);
        if (message.Type == "human_takeover" && message.Generation > generation) return false;
        if (message.Type == "resumed" && message.Generation == generation) return true;
        if (message.Type == "error") return false;
    }
}

static async Task<string> WaitForActionAsync(ChannelReader<OperatorControl> controls, CancellationToken cancellationToken)
{
    long? sequence = null;
    while (true)
    {
        var message = await controls.ReadAsync(cancellationToken);
        if (message.Type == "human_takeover") return "paused_by_human";
        if (message.Type == "queued") { sequence = message.Sequence; continue; }
        if (sequence is not null && message.Sequence == sequence && message.Type == "error") return "broker_error";
        if (sequence is not null && message.Sequence == sequence && message.Type == "completed") return "completed";
    }
}

static async Task SendOperatorAsync(ClientWebSocket socket, object value, CancellationToken cancellationToken, SemaphoreSlim? sendGate = null)
{
    if (sendGate is not null) await sendGate.WaitAsync(cancellationToken);
    try
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(value);
        await socket.SendAsync(bytes, WebSocketMessageType.Text, true, cancellationToken);
    }
    finally { sendGate?.Release(); }
}

static async Task<OperatorMessage> ReceiveOperatorAsync(ClientWebSocket socket, byte[] receiveBuffer, CancellationToken cancellationToken)
{
    using var stream = new MemoryStream();
    WebSocketReceiveResult result;
    do
    {
        result = await socket.ReceiveAsync(receiveBuffer, cancellationToken);
        if (result.MessageType == WebSocketMessageType.Close) throw new WebSocketException("Operator closed the actor connection.");
        stream.Write(receiveBuffer, 0, result.Count);
    } while (!result.EndOfMessage);
    var payloadBuffer = stream.GetBuffer();
    return new OperatorMessage(result.MessageType, new ReadOnlyMemory<byte>(payloadBuffer, 0, checked((int)stream.Length)));
}

sealed record FrameEnvelope(OperatorFrame Frame, ReadOnlyMemory<byte> Message);

static class FrameFileWriter
{
    public static async Task WriteAsync(string path, ReadOnlyMemory<byte> jpeg, CancellationToken cancellationToken)
    {
        await using var stream = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.Read, 4096, FileOptions.Asynchronous | FileOptions.SequentialScan);
        await stream.WriteAsync(jpeg, cancellationToken);
    }
}

sealed class StreamedAgentMessage
{
    private readonly System.Text.StringBuilder _text = new();
    private readonly long _turnStartedAtQpc;
    public int CharacterCount => _text.Length;
    public long FirstDeltaAtQpc { get; private set; }
    public double TurnStartToFirstDeltaMs => Stopwatch.GetElapsedTime(_turnStartedAtQpc, FirstDeltaAtQpc).TotalMilliseconds;

    public StreamedAgentMessage(long turnStartedAtQpc) => _turnStartedAtQpc = turnStartedAtQpc;

    public void Append(string delta)
    {
        if (_text.Length == 0) FirstDeltaAtQpc = Stopwatch.GetTimestamp();
        _text.Append(delta);
    }
}

static class FrameFreshness
{
    public static bool TryGetFrameAgeMs(FrameEnvelope frame, out double ageMs)
    {
        var captureTicks = frame.Frame.CaptureTimestampQpcTicks;
        var captureFrequency = frame.Frame.CaptureTimestampFrequency;
        if (captureTicks.HasValue || captureFrequency.HasValue)
        {
            var now = Stopwatch.GetTimestamp();
            if (captureTicks is not long ticks || captureFrequency != Stopwatch.Frequency || ticks <= 0 || ticks > now)
            {
                ageMs = double.NaN;
                return false;
            }
            ageMs = Stopwatch.GetElapsedTime(ticks, now).TotalMilliseconds;
            return double.IsFinite(ageMs) && ageMs >= 0;
        }

        if (frame.Frame.CapturedUtc is not DateTimeOffset capturedUtc)
        {
            ageMs = double.NaN;
            return false;
        }
        ageMs = (DateTimeOffset.UtcNow - capturedUtc).TotalMilliseconds;
        return double.IsFinite(ageMs) && ageMs >= 0;
    }
}

sealed record OperatorMessage(WebSocketMessageType Type, ReadOnlyMemory<byte> Payload, long? FrameSequence = null);
sealed record OperatorControl(string Type, long? Sequence, long? Generation);
sealed record OperatorUiaResponse(string RequestId, ReadOnlyMemory<byte> Payload);
sealed record UiaActionTarget(string Path, string Name);
sealed record ForegroundUiaContext(IntPtr Hwnd, int ProcessId, string HwndText, string PromptText, HashSet<UiaActionTarget> Targets, DateTimeOffset? CapturedUtc)
{
    public static ForegroundUiaContext Empty { get; } = new(IntPtr.Zero, 0, string.Empty, string.Empty, new HashSet<UiaActionTarget>(), null);
}
sealed record ModelResult(List<object> Events, bool HasUiaActions);
sealed record CursorPoint(int X, int Y);
sealed record InstantAction(string Name, object[] Events);

static class Native
{
    [StructLayout(LayoutKind.Sequential)]
    internal struct Point { public int X; public int Y; }

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool GetCursorPos(out Point point);

    [DllImport("user32.dll")]
    internal static extern IntPtr GetForegroundWindow();

    [DllImport("user32.dll", SetLastError = true)]
    internal static extern uint GetWindowThreadProcessId(IntPtr window, out uint processId);
}

sealed class Options
{
    public string ActorId { get; private init; } = "AI-01";
    public string Task { get; private init; } = "";
    public string? Model { get; private init; }
    public int MaxFrameAgeMs { get; private init; } = 2_500;
    public int MaxTurnsPerMinute { get; private init; } = 60;
    public bool AllowActions { get; private init; }
    public bool CursorMirror { get; private init; }
    public bool ReplaceExisting { get; private init; }
    public string? DiagnosticFramePath { get; private init; }

    public static Options Parse(string[] args)
    {
        string? actor = null, task = null, model = null, diagnosticFramePath = null;
        var maxFrameAgeMs = 2_500;
        var maxTurnsPerMinute = 60;
        var allowActions = false;
        var cursorMirror = false;
        var replaceExisting = false;
        for (var index = 0; index < args.Length; index++)
        {
            var key = args[index];
            if (key == "--allow-actions") { allowActions = true; continue; }
            if (key == "--cursor-mirror") { cursorMirror = true; continue; }
            if (key == "--replace-existing") { replaceExisting = true; continue; }
            if (index + 1 >= args.Length) throw new ArgumentException($"Missing value for {key}.");
            var value = args[++index];
            switch (key)
            {
                case "--actor": actor = value; break;
                case "--task": task = value; break;
                case "--model": model = value; break;
                case "--diagnostic-frame-path": diagnosticFramePath = Path.GetFullPath(value); break;
                case "--max-frame-age-ms":
                    if (!int.TryParse(value, out maxFrameAgeMs) || maxFrameAgeMs is < 250 or > 30_000)
                        throw new ArgumentOutOfRangeException("--max-frame-age-ms", "Expected a value from 250 to 30000.");
                    break;
                case "--max-turns-per-minute":
                    if (!int.TryParse(value, out maxTurnsPerMinute) || maxTurnsPerMinute is < 1 or > 60)
                        throw new ArgumentOutOfRangeException("--max-turns-per-minute", "Expected a value from 1 to 60.");
                    break;
                default: throw new ArgumentException($"Unknown option: {key}.");
            }
        }
        if (!cursorMirror && string.IsNullOrWhiteSpace(task)) throw new ArgumentException("Provide --task for Codex actions or --cursor-mirror for local pointer display.");
        if (allowActions && cursorMirror) throw new ArgumentException("Cursor mirror mode never sends desktop actions.");
        if (replaceExisting && !cursorMirror) throw new ArgumentException("Only a passive cursor mirror can replace an existing actor session.");
        if (diagnosticFramePath is not null && !cursorMirror) throw new ArgumentException("Diagnostic frame snapshots are only available in passive cursor mirror mode.");
        return new Options { ActorId = actor ?? "AI-01", Task = task ?? "", Model = model, MaxFrameAgeMs = maxFrameAgeMs, MaxTurnsPerMinute = maxTurnsPerMinute, AllowActions = allowActions, CursorMirror = cursorMirror, ReplaceExisting = replaceExisting, DiagnosticFramePath = diagnosticFramePath };
    }
}

sealed record CodexThreadSessionState(string ActorId, string TaskFingerprint, string ThreadId);

static class CodexThreadSessionStore
{
    public static async Task<string> ResumeOrStartAsync(CodexAppServer codex, Options options, CancellationToken cancellationToken)
    {
        var taskIdentity = JsonSerializer.Serialize(new { options.ActorId, options.Task, options.Model, options.AllowActions });
        var taskFingerprint = Convert.ToHexString(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(taskIdentity)));
        var actorKey = Convert.ToHexString(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(options.ActorId)))[..16];
        var directory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "DesktopAppToolkit", "codex-session-agent", "threads");
        var path = Path.Combine(directory, actorKey + ".json");

        if (File.Exists(path))
        {
            try
            {
                var state = JsonSerializer.Deserialize<CodexThreadSessionState>(await File.ReadAllTextAsync(path, cancellationToken));
                if (state is not null && state.ActorId == options.ActorId && state.TaskFingerprint == taskFingerprint && !string.IsNullOrWhiteSpace(state.ThreadId))
                {
                    try
                    {
                        var resumedId = await codex.ResumeThreadAsync(state.ThreadId, cancellationToken);
                        Console.WriteLine($"codex_thread_resumed actor={options.ActorId} context=matching-task");
                        return resumedId;
                    }
                    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
                    catch (Exception exception)
                    {
                        Console.WriteLine($"codex_thread_resume_failed actor={options.ActorId} error={exception.GetType().Name}; starting fresh thread.");
                    }
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or JsonException)
            {
                Console.WriteLine($"codex_thread_state_unavailable actor={options.ActorId} error={exception.GetType().Name}; starting fresh thread.");
            }
        }

        var threadId = await codex.StartThreadAsync(cancellationToken);
        try
        {
            Directory.CreateDirectory(directory);
            var temporaryPath = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                var serialized = JsonSerializer.Serialize(new CodexThreadSessionState(options.ActorId, taskFingerprint, threadId));
                await File.WriteAllTextAsync(temporaryPath, serialized, cancellationToken);
                File.Move(temporaryPath, path, overwrite: true);
            }
            finally
            {
                try { if (File.Exists(temporaryPath)) File.Delete(temporaryPath); } catch (IOException) { }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            Console.WriteLine($"codex_thread_state_save_failed actor={options.ActorId} error={exception.GetType().Name}; session remains active.");
        }
        Console.WriteLine($"codex_thread_started actor={options.ActorId} context=fresh-task");
        return threadId;
    }
}

sealed class CodexAppServer : IAsyncDisposable
{
    private readonly Process _process;
    private readonly StreamWriter _input;
    private readonly Channel<JsonElement> _messages = Channel.CreateUnbounded<JsonElement>(new UnboundedChannelOptions { SingleReader = false, SingleWriter = true });
    private readonly ConcurrentDictionary<int, TaskCompletionSource<JsonElement>> _pending = new();
    private readonly Task _readTask;
    private readonly object _activeTurnGate = new();
    private string? _activeThreadId;
    private string? _activeTurnId;
    private int _requestId;

    private CodexAppServer(Process process)
    {
        _process = process;
        _input = process.StandardInput;
        _readTask = ReadMessagesAsync();
    }

    public static async Task<CodexAppServer> StartAsync(string? model, CancellationToken cancellationToken)
    {
        var commandShell = Environment.GetEnvironmentVariable("ComSpec") ?? "cmd.exe";
        var start = new ProcessStartInfo(commandShell) { UseShellExecute = false, RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = false, CreateNoWindow = true };
        start.ArgumentList.Add("/d");
        start.ArgumentList.Add("/c");
        start.ArgumentList.Add("codex app-server");
        var process = Process.Start(start) ?? throw new InvalidOperationException("Could not start the locally installed Codex app-server.");
        var server = new CodexAppServer(process);
        try
        {
            await server.RequestAsync("initialize", new { clientInfo = new { name = "desktop_app_toolkit", title = "Desktop App Toolkit", version = "0.1.0" } }, cancellationToken);
            await server.NotifyAsync("initialized", new { }, cancellationToken);
            server._model = model;
            return server;
        }
        catch
        {
            await server.DisposeAsync();
            throw;
        }
    }

    private string? _model;

    public async Task InterruptActiveTurnAsync(CancellationToken cancellationToken)
    {
        string? threadId;
        string? turnId;
        lock (_activeTurnGate)
        {
            threadId = _activeThreadId;
            turnId = _activeTurnId;
        }
        if (threadId is null || turnId is null) return;
        try
        {
            await RequestAsync("turn/interrupt", new { threadId, turnId }, cancellationToken);
            Console.WriteLine($"codex_turn_interrupted turn={turnId} reason=human_takeover");
        }
        catch (Exception exception) when (exception is InvalidOperationException or TimeoutException)
        {
            Console.WriteLine($"codex_turn_interrupt_failed turn={turnId} error={exception.GetType().Name}");
        }
    }

    private void SetActiveTurn(string threadId, string turnId)
    {
        lock (_activeTurnGate)
        {
            _activeThreadId = threadId;
            _activeTurnId = turnId;
        }
    }

    private void ClearActiveTurn(string threadId, string turnId)
    {
        lock (_activeTurnGate)
        {
            if (_activeThreadId != threadId || _activeTurnId != turnId) return;
            _activeThreadId = null;
            _activeTurnId = null;
        }
    }

    public async Task<string> StartThreadAsync(CancellationToken cancellationToken)
    {
        var result = await RequestAsync("thread/start", _model is null ? new { } : new { model = _model }, cancellationToken);
        if (!result.TryGetProperty("thread", out var thread) || !thread.TryGetProperty("id", out var id))
            throw new InvalidDataException("Codex app-server thread/start did not return a thread id.");
        return id.GetString() ?? throw new InvalidDataException("Codex app-server returned an empty thread id.");
    }

    public async Task<string> ResumeThreadAsync(string threadId, CancellationToken cancellationToken)
    {
        var result = await RequestAsync("thread/resume", new { threadId, excludeTurns = true }, cancellationToken);
        if (!result.TryGetProperty("thread", out var thread) || !thread.TryGetProperty("id", out var id))
            throw new InvalidDataException("Codex app-server thread/resume did not return a thread id.");
        var resumedId = id.GetString();
        if (string.IsNullOrWhiteSpace(resumedId) || !string.Equals(resumedId, threadId, StringComparison.Ordinal))
            throw new InvalidDataException("Codex app-server resumed a different thread id.");
        return resumedId;
    }

    public async Task<(ModelResult Result, FrameEnvelope ActionFrame)> AnalyzeFrameAsync(string threadId, string task, string imagePath, FrameEnvelope frame, ChannelReader<FrameEnvelope> frames, int maxFrameAgeMs, ForegroundUiaContext uiaContext, CancellationToken cancellationToken)
    {
        var moveEvent = new
        {
            type = "object",
            additionalProperties = false,
            required = new[] { "type", "x", "y" },
            properties = new { type = new { type = "string", @enum = new[] { "move" } }, x = new { type = "number" }, y = new { type = "number" } }
        };
        var clickEvent = new
        {
            type = "object",
            additionalProperties = false,
            required = new[] { "type", "x", "y", "button" },
            properties = new { type = new { type = "string", @enum = new[] { "click" } }, x = new { type = "number" }, y = new { type = "number" }, button = new { type = "string", @enum = new[] { "left", "right", "middle" } } }
        };
        var keyEvent = new
        {
            type = "object",
            additionalProperties = false,
            required = new[] { "type", "vk" },
            properties = new { type = new { type = "string", @enum = new[] { "key" } }, vk = new { type = "integer", minimum = 1, maximum = 254 } }
        };
        var scrollEvent = new
        {
            type = "object",
            additionalProperties = false,
            required = new[] { "type", "x", "y", "delta" },
            properties = new { type = new { type = "string", @enum = new[] { "scroll" } }, x = new { type = "number" }, y = new { type = "number" }, delta = new { type = "integer", minimum = -1200, maximum = 1200 } }
        };
        var textEvent = new
        {
            type = "object",
            additionalProperties = false,
            required = new[] { "type", "text" },
            properties = new { type = new { type = "string", @enum = new[] { "type" } }, text = new { type = "string", minLength = 1, maxLength = 4096 } }
        };
        var dragEvent = new
        {
            type = "object",
            additionalProperties = false,
            required = new[] { "type", "startX", "startY", "endX", "endY", "button" },
            properties = new { type = new { type = "string", @enum = new[] { "drag" } }, startX = new { type = "number" }, startY = new { type = "number" }, endX = new { type = "number" }, endY = new { type = "number" }, button = new { type = "string", @enum = new[] { "left", "right", "middle" } } }
        };
        object UiaEventSchema(string action, bool requiresValue)
        {
            var properties = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["type"] = new { type = "string", @enum = new[] { "uia" } },
                ["pid"] = new { type = "integer", @enum = new[] { uiaContext.ProcessId } },
                ["hwnd"] = new { type = "string", @enum = new[] { uiaContext.HwndText } },
                ["path"] = new { type = "string", minLength = 1, maxLength = 256 },
                ["name"] = new { type = "string", minLength = 1, maxLength = 180 },
                ["action"] = new { type = "string", @enum = new[] { action } }
            };
            if (requiresValue) properties["value"] = new { type = "string", maxLength = 4096 };
            return new
            {
                type = "object",
                additionalProperties = false,
                required = properties.Keys.ToArray(),
                properties
            };
        }
        var eventSchemas = new List<object> { moveEvent, clickEvent, scrollEvent, textEvent, dragEvent, keyEvent };
        if (uiaContext.Targets.Count > 0)
        {
            eventSchemas.Add(UiaEventSchema("Invoke", false));
            eventSchemas.Add(UiaEventSchema("Select", false));
            eventSchemas.Add(UiaEventSchema("Toggle", false));
            eventSchemas.Add(UiaEventSchema("SetValue", true));
        }
        var outputSchema = new
        {
            type = "object",
            additionalProperties = false,
            required = new[] { "events" },
            properties = new { events = new { type = "array", maxItems = 16, items = new { anyOf = eventSchemas.ToArray() } } }
        };
        var screenContext = $"Screen image {frame.Frame.Width}x{frame.Frame.Height}; virtual desktop origin ({frame.Frame.OriginX ?? 0},{frame.Frame.OriginY ?? 0}); coordinates in actions must be physical virtual-desktop pixels. Capture UTC: {frame.Frame.CapturedUtc:O}; sequence: {frame.Frame.Sequence}." + (string.IsNullOrWhiteSpace(uiaContext.PromptText) ? string.Empty : "\n" + uiaContext.PromptText);
        var uiaInstruction = uiaContext.Targets.Count == 0 ? string.Empty : " When an exact enabled on-screen control in the supplied UIA snapshot matches the visible target, prefer a UIA event using its exact pid, hwnd, path, and name; only use listed nodes and never invent or reuse another snapshot target. UIA action must be Invoke, Select, Toggle, or SetValue; SetValue may only enter text explicitly requested by the user. The operator revalidates the exact control before action.";
        var instruction = "Follow this user task on the Windows desktop: " + task + "\nInspect the supplied screen image and any newer screen image steered into this active turn; the newest image supersedes older visual state. Return an empty events list when no action is needed. Use small batches of reversible navigation or editing input. Do not submit, send, purchase, publish, delete data, approve a sensitive operation, or act on unclear targets. Never invent coordinates; use visible evidence. Mouse coordinates must be absolute virtual-desktop physical pixels. Each event must be one of move(x,y), click(x,y,button), scroll(x,y,delta), type(text), drag(startX,startY,endX,endY,button), key(vk), or a permitted UIA action on an exact snapshot target." + uiaInstruction + " Scroll delta must be a nonzero integer from -1200 to 1200; negative scrolls down and positive scrolls up. Type only the text requested for visible, unambiguous fields; do not type control characters. Use drag only when a visible object must be moved or a visible range selected.";
        var parameters = new Dictionary<string, object?>
        {
            ["threadId"] = threadId,
            ["input"] = new object[] { new { type = "text", text = instruction + "\n" + screenContext }, new { type = "localImage", path = imagePath } },
            ["outputSchema"] = outputSchema
        };
        if (_model is not null) parameters["model"] = _model;
        var turnStartedAtQpc = Stopwatch.GetTimestamp();
        var response = await RequestAsync("turn/start", parameters, cancellationToken);
        if (!response.TryGetProperty("turn", out var turn) || !turn.TryGetProperty("id", out var turnIdValue))
            throw new InvalidDataException("Codex app-server turn/start did not return a turn id.");
        var turnId = turnIdValue.GetString();
        if (string.IsNullOrEmpty(turnId)) throw new InvalidDataException("Codex app-server returned an empty turn id.");

        SetActiveTurn(threadId, turnId);
        string? finalText = null;
        var streamedItems = new Dictionary<string, StreamedAgentMessage>(StringComparer.Ordinal);
        var actionFrame = frame;
        Task<(JsonElement Result, FrameEnvelope Frame, string ClientMessageId, long RpcElapsedUs)>? steerRequest = null;
        FrameEnvelope? pendingLatestFrame = null;
        FrameEnvelope? pendingSteerFrame = null;
        string? pendingSteerImagePath = null;
        string? pendingSteerClientMessageId = null;
        bool pendingSteerRpcCompleted = false;
        bool pendingSteerItemStarted = false;
        bool pendingSteerItemCompleted = false;
        long pendingSteerRpcCompletedAtQpc = 0;
        long pendingSteerItemStartedAtQpc = 0;
        long pendingSteerItemCompletedAtQpc = 0;
        long pendingSteerSequence = 0;
        int pendingFrameReplacedCount = 0;
        var notificationRead = _messages.Reader.ReadAsync(cancellationToken).AsTask();
        var frameAvailable = frames.WaitToReadAsync(cancellationToken).AsTask();

        void BeginSteer(FrameEnvelope candidate)
        {
            var clientMessageId = Guid.NewGuid().ToString("N");
            pendingSteerClientMessageId = clientMessageId;
            pendingSteerRpcCompleted = false;
            pendingSteerItemStarted = false;
            pendingSteerItemCompleted = false;
            pendingSteerRpcCompletedAtQpc = 0;
            pendingSteerItemStartedAtQpc = 0;
            pendingSteerItemCompletedAtQpc = 0;
            pendingSteerSequence = candidate.Frame.Sequence;
            pendingSteerFrame = candidate;
            pendingFrameReplacedCount = 0;
            pendingSteerImagePath = imagePath + "." + clientMessageId + ".steer.jpg";
            steerRequest = SteerFrameAsync(threadId, turnId, pendingSteerImagePath, candidate, clientMessageId, cancellationToken);
        }

        void ContinueWithNewestFrameWhenSteerLanded()
        {
            if (!pendingSteerRpcCompleted || !pendingSteerItemCompleted || pendingSteerClientMessageId is null) return;

            var queueReplacements = pendingFrameReplacedCount;
            var rpcToItemStartUs = pendingSteerRpcCompletedAtQpc > 0 && pendingSteerItemStartedAtQpc > pendingSteerRpcCompletedAtQpc
                ? (long)Stopwatch.GetElapsedTime(pendingSteerRpcCompletedAtQpc, pendingSteerItemStartedAtQpc).TotalMicroseconds
                : 0;
            var itemStartedBeforeRpcResponse = pendingSteerRpcCompletedAtQpc > 0 && pendingSteerItemStartedAtQpc > 0 && pendingSteerItemStartedAtQpc < pendingSteerRpcCompletedAtQpc;
            var itemStartToCompleteUs = pendingSteerItemStartedAtQpc > 0 && pendingSteerItemCompletedAtQpc > pendingSteerItemStartedAtQpc
                ? (long)Stopwatch.GetElapsedTime(pendingSteerItemStartedAtQpc, pendingSteerItemCompletedAtQpc).TotalMicroseconds
                : 0;
            Console.WriteLine($"frame_steer_landed sequence={pendingSteerSequence} itemStartedBeforeRpcResponse={itemStartedBeforeRpcResponse} rpcToItemStartUs={rpcToItemStartUs} itemStartToCompleteUs={itemStartToCompleteUs} replacedFrames={queueReplacements}");
            if (pendingSteerFrame is not null) actionFrame = pendingSteerFrame;
            pendingSteerFrame = null;
            TryDeleteFrameFile(pendingSteerImagePath);
            pendingSteerImagePath = null;
            pendingSteerClientMessageId = null;
            pendingSteerRpcCompleted = false;
            pendingSteerItemStarted = false;
            pendingSteerItemCompleted = false;
            pendingSteerItemCompletedAtQpc = 0;

            FrameEnvelope? newest = pendingLatestFrame;
            pendingLatestFrame = null;
            while (frames.TryRead(out var queuedFrame))
                if (newest is null || queuedFrame.Frame.Sequence > newest.Frame.Sequence) newest = queuedFrame;
            frameAvailable = frames.WaitToReadAsync(cancellationToken).AsTask();
            if (newest is not null && FrameFreshness.TryGetFrameAgeMs(newest, out var newestAgeMs) && newestAgeMs <= maxFrameAgeMs)
                BeginSteer(newest);
        }

        try
        {
        while (true)
        {
            if (steerRequest is { IsCompleted: true })
            {
                var (steerResult, steeredLatestFrame, clientMessageId, rpcElapsedUs) = await steerRequest;
                steerRequest = null;
                if (!steerResult.TryGetProperty("turnId", out var steeredTurnId) || steeredTurnId.GetString() != turnId)
                    throw new InvalidDataException("Codex app-server accepted a steer for a different turn.");
                if (pendingSteerClientMessageId != clientMessageId)
                    throw new InvalidDataException("Codex app-server steer correlation changed before its RPC completed.");
                var steerAgeMs = FrameFreshness.TryGetFrameAgeMs(steeredLatestFrame, out var knownSteerAgeMs) ? knownSteerAgeMs : double.NaN;
                pendingSteerRpcCompleted = true;
                pendingSteerRpcCompletedAtQpc = Stopwatch.GetTimestamp();
                Console.WriteLine($"frame_steer_accepted sequence={steeredLatestFrame.Frame.Sequence} ageMs={steerAgeMs:F0} rpcUs={rpcElapsedUs} turn={turnId}");
                ContinueWithNewestFrameWhenSteerLanded();
            }
            if (notificationRead.IsCompleted)
            {
                var message = await notificationRead;
                notificationRead = _messages.Reader.ReadAsync(cancellationToken).AsTask();
                if (!message.TryGetProperty("method", out var methodValue) || !message.TryGetProperty("params", out var notificationParameters)) continue;
                if (notificationParameters.TryGetProperty("threadId", out var notificationThreadId) && notificationThreadId.GetString() != threadId) continue;
                var method = methodValue.GetString();
                if (method == "item/agentMessage/delta" &&
                    notificationParameters.TryGetProperty("turnId", out var deltaTurnId) && deltaTurnId.GetString() == turnId &&
                    notificationParameters.TryGetProperty("itemId", out var deltaItemId) && deltaItemId.GetString() is { } deltaItemKey &&
                    notificationParameters.TryGetProperty("delta", out var deltaText) && deltaText.GetString() is { } deltaValue)
                {
                    if (!streamedItems.TryGetValue(deltaItemKey, out var streamedItem))
                        streamedItem = new StreamedAgentMessage(turnStartedAtQpc);
                    streamedItem.Append(deltaValue);
                    streamedItems[deltaItemKey] = streamedItem;
                    continue;
                }
                if ((method is "item/started" or "item/completed") && pendingSteerClientMessageId is not null &&
                    notificationParameters.TryGetProperty("item", out var lifecycleItem) &&
                    lifecycleItem.TryGetProperty("type", out var lifecycleItemType) && lifecycleItemType.GetString() == "userMessage" &&
                    lifecycleItem.TryGetProperty("clientId", out var lifecycleClientId) && lifecycleClientId.GetString() == pendingSteerClientMessageId)
                {
                    if (method == "item/started")
                    {
                        pendingSteerItemStarted = true;
                        pendingSteerItemStartedAtQpc = Stopwatch.GetTimestamp();
                    }
                    else
                    {
                        if (!pendingSteerItemStarted) pendingSteerItemStartedAtQpc = Stopwatch.GetTimestamp();
                        pendingSteerItemCompleted = true;
                        pendingSteerItemCompletedAtQpc = Stopwatch.GetTimestamp();
                    }
                    ContinueWithNewestFrameWhenSteerLanded();
                    continue;
                }
                if (method == "item/completed" && notificationParameters.TryGetProperty("item", out var item) && item.TryGetProperty("type", out var itemType) && itemType.GetString() == "agentMessage" && item.TryGetProperty("text", out var text))
                {
                    finalText = text.GetString();
                    if (item.TryGetProperty("id", out var itemId) && itemId.GetString() is { } completedItemId)
                    {
                        if (streamedItems.Remove(completedItemId, out var streamedItem) && streamedItem.FirstDeltaAtQpc > 0)
                        {
                            var deltaToItemCompleteMs = Stopwatch.GetElapsedTime(streamedItem.FirstDeltaAtQpc).TotalMilliseconds;
                            Console.WriteLine($"agent_message_stream item={completedItemId} deltaChars={streamedItem.CharacterCount} turnStartToFirstDeltaMs={streamedItem.TurnStartToFirstDeltaMs:F1} firstDeltaToItemCompleteMs={deltaToItemCompleteMs:F1}");
                        }
                    }
                }
                if (method == "turn/completed" && notificationParameters.TryGetProperty("turn", out var completed) && completed.TryGetProperty("id", out var completedId) && completedId.GetString() == turnId)
                {
                    if (steerRequest is not null)
                    {
                        var (pendingSteerResult, completedSteerFrame, pendingClientMessageId, rpcElapsedUs) = await steerRequest;
                        steerRequest = null;
                        if (pendingSteerResult.TryGetProperty("turnId", out var pendingSteeredTurnId) && pendingSteeredTurnId.GetString() == turnId)
                        {
                            var steerLanded = pendingSteerClientMessageId != pendingClientMessageId;
                            Console.WriteLine($"frame_steer_accepted sequence={completedSteerFrame.Frame.Sequence} rpcUs={rpcElapsedUs} pendingAtTurnCompletion=true landed={steerLanded} turn={turnId} clientMessageId={pendingClientMessageId}");
                        }
                    }
                    var status = completed.TryGetProperty("status", out var statusValue) ? statusValue.GetString() : "unknown";
                    if (status != "completed")
                    {
                        string? errorMessage = null;
                        string? additionalDetails = null;
                        if (completed.TryGetProperty("error", out var error) && error.ValueKind == JsonValueKind.Object)
                        {
                            if (error.TryGetProperty("message", out var messageValue)) errorMessage = messageValue.GetString();
                            if (error.TryGetProperty("additionalDetails", out var detailsValue)) additionalDetails = detailsValue.GetString();
                        }
                        throw new InvalidOperationException($"Codex app-server turn ended with status {status}. {errorMessage} {additionalDetails}".Trim());
                    }
                    if (notificationParameters.TryGetProperty("threadId", out var completedThreadId) && completedThreadId.GetString() != threadId) continue;
                    return (ParseModelResult(finalText, uiaContext), actionFrame);
                }
                continue;
            }

            Task[] waits = steerRequest is null
                ? new Task[] { notificationRead, frameAvailable }
                : new Task[] { notificationRead, frameAvailable, steerRequest };
            var ready = await Task.WhenAny(waits);
            if (ready == notificationRead || ready == steerRequest) continue;
            if (!await frameAvailable) throw new InvalidOperationException("Operator frame stream ended while a Codex turn was active.");
            if (!frames.TryRead(out var latestFrame))
            {
                frameAvailable = frames.WaitToReadAsync(cancellationToken).AsTask();
                continue;
            }
            while (frames.TryRead(out var newerFrame)) latestFrame = newerFrame;
            frameAvailable = frames.WaitToReadAsync(cancellationToken).AsTask();
            if (!FrameFreshness.TryGetFrameAgeMs(latestFrame, out var frameAgeMs) || frameAgeMs > maxFrameAgeMs) continue;

            if (steerRequest is not null || pendingSteerClientMessageId is not null)
            {
                // Keep one latest frame until app-server completes the correlated
                // userMessage item; RPC acceptance alone is not landing.
                if (pendingLatestFrame is not null && latestFrame.Frame.Sequence > pendingLatestFrame.Frame.Sequence)
                    pendingFrameReplacedCount++;
                pendingLatestFrame = latestFrame;
                continue;
            }

            // A completed steer does not close the frame-update window. Keep
            // steering the active turn so later screen changes are not ignored
            // while model inference is still running.
            BeginSteer(latestFrame);
        }
        }
        finally
        {
            var steerAtCleanup = steerRequest;
            var imageAtCleanup = pendingSteerImagePath;
            if (imageAtCleanup is not null && steerAtCleanup is { IsCompleted: false })
                _ = steerAtCleanup.ContinueWith(_ => TryDeleteFrameFile(imageAtCleanup), CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            else
                TryDeleteFrameFile(imageAtCleanup);
            ClearActiveTurn(threadId, turnId);
        }
    }

    private async Task<(JsonElement Result, FrameEnvelope Frame, string ClientMessageId, long RpcElapsedUs)> SteerFrameAsync(string threadId, string turnId, string steerImagePath, FrameEnvelope latestFrame, string clientMessageId, CancellationToken cancellationToken)
    {
        await FrameFileWriter.WriteAsync(steerImagePath, latestFrame.Frame.Jpeg, cancellationToken);
        var requestStartedAtQpc = Stopwatch.GetTimestamp();
        var steerResult = await RequestAsync("turn/steer", new
        {
            threadId,
            clientUserMessageId = clientMessageId,
            expectedTurnId = turnId,
            input = new object[]
            {
                new { type = "text", text = $"Newer desktop frame; sequence={latestFrame.Frame.Sequence}; captureUtc={latestFrame.Frame.CapturedUtc:O}. Use this latest image for the current task." },
                new { type = "localImage", path = steerImagePath }
            }
        }, cancellationToken);
        var rpcElapsedUs = (long)Stopwatch.GetElapsedTime(requestStartedAtQpc).TotalMicroseconds;
        return (steerResult, latestFrame, clientMessageId, rpcElapsedUs);
    }

    private static void TryDeleteFrameFile(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return;
        try { File.Delete(path); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    private static ModelResult ParseModelResult(string? text, ForegroundUiaContext uiaContext)
    {
        if (string.IsNullOrWhiteSpace(text)) throw new InvalidDataException("Codex returned no structured desktop action result.");
        using var document = JsonDocument.Parse(text);
        if (!document.RootElement.TryGetProperty("events", out var events) || events.ValueKind != JsonValueKind.Array || events.GetArrayLength() > 16)
            throw new InvalidDataException("Codex output schema did not contain an events array of at most 16 items.");
        var normalized = new List<object>(events.GetArrayLength());
        var hasUiaActions = false;
        foreach (var item in events.EnumerateArray())
        {
            var kind = item.GetProperty("type").GetString();
            if (kind == "move")
            {
                var x = item.GetProperty("x").GetSingle();
                var y = item.GetProperty("y").GetSingle();
                if (!float.IsFinite(x) || !float.IsFinite(y)) throw new InvalidDataException("Codex returned non-finite pointer coordinates.");
                normalized.Add(new { type = "move", x, y });
            }
            else if (kind == "click")
            {
                var x = item.GetProperty("x").GetSingle();
                var y = item.GetProperty("y").GetSingle();
                var button = item.TryGetProperty("button", out var value) ? value.GetString() : "left";
                if (!float.IsFinite(x) || !float.IsFinite(y) || button is not ("left" or "right" or "middle")) throw new InvalidDataException("Codex returned an invalid click event.");
                normalized.Add(new { type = "click", x, y, button });
            }
            else if (kind == "key")
            {
                var vk = item.GetProperty("vk").GetInt32();
                if (vk is < 1 or > 254) throw new InvalidDataException("Codex returned an invalid virtual key code.");
                normalized.Add(new { type = "key", vk });
            }
            else if (kind == "scroll")
            {
                var x = item.GetProperty("x").GetSingle();
                var y = item.GetProperty("y").GetSingle();
                var delta = item.GetProperty("delta").GetInt32();
                if (!float.IsFinite(x) || !float.IsFinite(y) || delta is < -1200 or > 1200 || delta == 0)
                    throw new InvalidDataException("Codex returned an invalid scroll event.");
                normalized.Add(new { type = "scroll", x, y, delta });
            }
            else if (kind == "type")
            {
                var value = item.GetProperty("text").GetString() ?? "";
                if (value.Length is < 1 or > 4096 || value.Any(char.IsControl))
                    throw new InvalidDataException("Codex returned invalid Unicode text input.");
                normalized.Add(new { type = "type", text = value });
            }
            else if (kind == "drag")
            {
                var startX = item.GetProperty("startX").GetSingle();
                var startY = item.GetProperty("startY").GetSingle();
                var endX = item.GetProperty("endX").GetSingle();
                var endY = item.GetProperty("endY").GetSingle();
                var button = item.GetProperty("button").GetString();
                if (!float.IsFinite(startX) || !float.IsFinite(startY) || !float.IsFinite(endX) || !float.IsFinite(endY) || button is not ("left" or "right" or "middle"))
                    throw new InvalidDataException("Codex returned an invalid drag event.");
                normalized.Add(new { type = "drag", startX, startY, endX, endY, button });
            }
            else if (kind == "uia")
            {
                var pid = item.GetProperty("pid").GetInt32();
                var hwnd = item.GetProperty("hwnd").GetString() ?? "";
                var path = item.GetProperty("path").GetString() ?? "";
                var name = item.GetProperty("name").GetString() ?? "";
                var action = item.GetProperty("action").GetString();
                if (uiaContext.Hwnd == IntPtr.Zero || pid != uiaContext.ProcessId || !string.Equals(hwnd, uiaContext.HwndText, StringComparison.OrdinalIgnoreCase) ||
                    !uiaContext.Targets.Contains(new UiaActionTarget(path, name)) || action is not ("Invoke" or "Select" or "Toggle" or "SetValue"))
                    throw new InvalidDataException("Codex returned a UIA action outside the current enabled, on-screen foreground snapshot.");
                string? value = null;
                if (action == "SetValue")
                {
                    value = item.GetProperty("value").GetString() ?? "";
                    if (value.Length > 4096 || value.Any(char.IsControl))
                        throw new InvalidDataException("Codex returned invalid UIA SetValue text.");
                }
                normalized.Add(new { type = "uia", pid, hwnd = uiaContext.HwndText, path, name, action, value });
                hasUiaActions = true;
            }
            else throw new InvalidDataException("Codex returned an unsupported desktop event type.");
        }
        return new ModelResult(normalized, hasUiaActions);
    }

    private async Task<JsonElement> RequestAsync(string method, object parameters, CancellationToken cancellationToken)
    {
        var id = Interlocked.Increment(ref _requestId);
        var completion = new TaskCompletionSource<JsonElement>(TaskCreationOptions.RunContinuationsAsynchronously);
        if (!_pending.TryAdd(id, completion)) throw new InvalidOperationException("Duplicate app-server request id.");
        try
        {
            await WriteMessageAsync(new { id, method, @params = parameters }, cancellationToken);
            var result = await completion.Task.WaitAsync(TimeSpan.FromMinutes(5), cancellationToken);
            return result;
        }
        finally { _pending.TryRemove(id, out _); }
    }

    private Task NotifyAsync(string method, object parameters, CancellationToken cancellationToken) => WriteMessageAsync(new { method, @params = parameters }, cancellationToken);

    private async Task WriteMessageAsync(object message, CancellationToken cancellationToken)
    {
        var json = JsonSerializer.Serialize(message);
        await _input.WriteLineAsync(json.AsMemory(), cancellationToken);
        await _input.FlushAsync(cancellationToken);
    }

    private async Task ReadMessagesAsync()
    {
        while (!_process.HasExited)
        {
            var line = await _process.StandardOutput.ReadLineAsync();
            if (line is null) break;
            using var document = JsonDocument.Parse(line);
            var message = document.RootElement.Clone();
            if (message.TryGetProperty("id", out var idValue) && idValue.TryGetInt32(out var id) && _pending.TryGetValue(id, out var completion))
            {
                if (message.TryGetProperty("error", out var error)) completion.TrySetException(new InvalidOperationException(error.TryGetProperty("message", out var text) ? text.GetString() : "Codex app-server request failed."));
                else if (message.TryGetProperty("result", out var result)) completion.TrySetResult(result.Clone());
                else completion.TrySetException(new InvalidDataException("Codex app-server response had neither result nor error."));
            }
            else if (message.TryGetProperty("method", out var methodValue))
            {
                var method = methodValue.GetString();
                if (method is "turn/completed" or "item/completed" or "item/agentMessage/delta")
                    await _messages.Writer.WriteAsync(message);
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        try { await _input.FlushAsync(); } catch (IOException) { }
        try { _process.StandardInput.Close(); } catch (IOException) { }
        try { await _readTask.WaitAsync(TimeSpan.FromSeconds(2)); } catch (TimeoutException) { }
        if (!_process.HasExited) _process.Kill(entireProcessTree: true);
        _process.Dispose();
    }
}
