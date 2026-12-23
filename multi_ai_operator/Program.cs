using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Buffers.Binary;
using System.Drawing;
using System.IO;
using System.Drawing.Imaging;
using System.Linq;
using Microsoft.Win32;
using System.Drawing.Drawing2D;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.WebSockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Automation;
using Windows.Graphics.Capture;
using Windows.Graphics.DirectX;
using Windows.Graphics.DirectX.Direct3D11;
using Windows.Graphics.Imaging;
using Windows.Graphics;
using Windows.Storage.Streams;
using Windows.Security.Authorization.AppCapabilityAccess;

namespace DesktopToolkit.MultiAiOperator;

internal static class Program
{
    [STAThread]
    private static void Main(string[] args)
    {
        Application.SetHighDpiMode(HighDpiMode.PerMonitorV2);
        CaptureWindowBinding? captureWindow;
        try { captureWindow = CaptureWindowBinding.Parse(args); }
        catch (Exception exception)
        {
            MessageBox.Show(exception.Message, "Multi AI Operator", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return;
        }
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        Application.Run(new OperatorOverlay(captureWindow));
    }
}

internal sealed record CaptureWindowBinding(uint ProcessId, IntPtr WindowHandle, long ProcessCreationFileTime)
{
    public string Description => $"window pid={ProcessId} hwnd=0x{WindowHandle.ToInt64():X} creationFileTime={ProcessCreationFileTime}";

    public static CaptureWindowBinding? Parse(string[] args)
    {
        if (args.Length == 0) return null;
        if (args.Length != 4 || !string.Equals(args[0], "--capture-window", StringComparison.Ordinal))
            throw new ArgumentException("用法：MultiAiOperator.exe [--capture-window <PID> <HWND_HEX> <PROCESS_CREATION_FILETIME>]。視窗模式只擷取明確綁定的 HWND，失敗時不回退全桌面。");
        if (!uint.TryParse(args[1], NumberStyles.None, CultureInfo.InvariantCulture, out var processId) || processId == 0 || processId > int.MaxValue)
            throw new ArgumentException("PID 必須是正整數。");
        var handleText = args[2].StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? args[2][2..] : args[2];
        if (!long.TryParse(handleText, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var rawHandle) || rawHandle == 0)
            throw new ArgumentException("HWND 必須是非零十六進位值。");
        if (!long.TryParse(args[3], NumberStyles.None, CultureInfo.InvariantCulture, out var creationFileTime) || creationFileTime <= 0)
            throw new ArgumentException("Process creation FILETIME 必須是正整數。");
        var binding = new CaptureWindowBinding(processId, new IntPtr(rawHandle), creationFileTime);
        binding.Validate();
        return binding;
    }

    public Rectangle Validate()
    {
        if (!CaptureWindowNative.IsWindow(WindowHandle) || !CaptureWindowNative.IsWindowVisible(WindowHandle))
            throw new InvalidOperationException("Capture scope HWND 不存在或不可見；視窗擷取已拒絕。");
        CaptureWindowNative.GetWindowThreadProcessId(WindowHandle, out var ownerPid);
        if (ownerPid != ProcessId)
            throw new InvalidOperationException("Capture scope HWND 的 PID 與綁定 PID 不符。");
        try
        {
            using var process = Process.GetProcessById(checked((int)ProcessId));
            if (process.HasExited || process.StartTime.ToUniversalTime().ToFileTimeUtc() != ProcessCreationFileTime)
                throw new InvalidOperationException("Capture scope process creation time 不符；拒絕擷取可能重用的 PID。");
        }
        catch (ArgumentException exception)
        {
            throw new InvalidOperationException("Capture scope process 已不存在。", exception);
        }
        if (!CaptureWindowNative.GetWindowRect(WindowHandle, out var rect) || rect.Right <= rect.Left || rect.Bottom <= rect.Top)
            throw new InvalidOperationException("Capture scope HWND 沒有有效視窗範圍。");
        return Rectangle.FromLTRB(rect.Left, rect.Top, rect.Right, rect.Bottom);
    }
}

internal static class CaptureWindowNative
{
    [StructLayout(LayoutKind.Sequential)]
    internal struct Rect { public int Left, Top, Right, Bottom; }
    [DllImport("user32.dll")] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool IsWindow(IntPtr hWnd);
    [DllImport("user32.dll")] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool IsWindowVisible(IntPtr hWnd);
    [DllImport("user32.dll")] internal static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint processId);
    [DllImport("user32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] internal static extern bool GetWindowRect(IntPtr hWnd, out Rect rect);
}

internal sealed record ActorConfig(string Id, string Token, string Color, string? DisplayName = null);
internal sealed class ActorState
{
    public required ActorConfig Config { get; init; }
    public PointF Position { get; set; }
    public bool HasPosition { get; set; }
    public bool Connected { get; set; }
    public bool OverlayVisible { get; set; } = true;
    public long LastActivityAt { get; set; }
    public long CursorSampleToBrokerUs { get; set; }
    public long CursorSampleCount { get; set; }
    public object ActionLock { get; } = new();
    public ActionLatencyWindow ActionLatency { get; } = new(256);
    public long ActionGeneration;
}

internal sealed class ClientSession(ActorState actor, WebSocket socket)
{
    public ActorState Actor { get; } = actor;
    public WebSocket Socket { get; } = socket;
    public int HasSubmittedActions;
    public SemaphoreSlim SendGate { get; } = new(1, 1);
    public ConcurrentDictionary<long, long> PendingFrameCaptureTimes { get; } = new();
    public ConcurrentQueue<long> PendingFrameSequences { get; } = new();
    public long FramesSent;
    public long FramesSkippedBusy;
    public long LastScheduledFrameSequence;
    public DeliveredFrameStamp? LastDeliveredFrame;
    public long LastFrameSendUs;
    public long LastFrameReadyWaitUs;
    public long FramesAcknowledged;
    public long LastAcknowledgedFrameSequence;
    public long LastFrameCaptureToAckUs;
    public FrameAckLatencyWindow FrameAckLatency { get; } = new(256);
    public FrameAckLatencyWindow FrameSendLatency { get; } = new(256);
    public long HumanResumeGeneration;
}

internal sealed class FrameAckLatencyWindow(int capacity)
{
    private readonly object _gate = new();
    private readonly long[] _samples = new long[capacity];
    private int _next;
    private int _count;

    public void Add(long sampleUs)
    {
        lock (_gate)
        {
            _samples[_next] = sampleUs;
            _next = (_next + 1) % _samples.Length;
            if (_count < _samples.Length) _count++;
        }
    }

    public (int Count, long? P50Us, long? P95Us, long? MaxUs) Snapshot()
    {
        lock (_gate)
        {
            if (_count == 0) return (0, null, null, null);
            var ordered = new long[_count];
            Array.Copy(_samples, ordered, _count);
            Array.Sort(ordered);
            return (_count, ordered[(_count - 1) * 50 / 100], ordered[(_count - 1) * 95 / 100], ordered[^1]);
        }
    }
}

internal sealed record ActionLatencyDistribution(int Count, long? BrokerP50Us, long? BrokerP95Us, long? BrokerMaxUs, long? QueueP50Us, long? QueueP95Us, long? QueueMaxUs, long? ExecutorP50Us, long? ExecutorP95Us, long? ExecutorMaxUs);

internal sealed class ActionLatencyWindow(int capacity)
{
    private readonly object _gate = new();
    private readonly long[] _broker = new long[capacity];
    private readonly long[] _queue = new long[capacity];
    private readonly long[] _executor = new long[capacity];
    private int _next;
    private int _count;

    public void Add(long brokerUs, long queueUs, long executorUs)
    {
        lock (_gate)
        {
            _broker[_next] = brokerUs;
            _queue[_next] = queueUs;
            _executor[_next] = executorUs;
            _next = (_next + 1) % _broker.Length;
            if (_count < _broker.Length) _count++;
        }
    }

    public ActionLatencyDistribution Snapshot()
    {
        lock (_gate)
        {
            if (_count == 0) return new ActionLatencyDistribution(0, null, null, null, null, null, null, null, null, null);
            var broker = new long[_count];
            var queue = new long[_count];
            var executor = new long[_count];
            Array.Copy(_broker, broker, _count);
            Array.Copy(_queue, queue, _count);
            Array.Copy(_executor, executor, _count);
            Array.Sort(broker);
            Array.Sort(queue);
            Array.Sort(executor);
            return new ActionLatencyDistribution(
                _count,
                broker[(_count - 1) * 50 / 100], broker[(_count - 1) * 95 / 100], broker[^1],
                queue[(_count - 1) * 50 / 100], queue[(_count - 1) * 95 / 100], queue[^1],
                executor[(_count - 1) * 50 / 100], executor[(_count - 1) * 95 / 100], executor[^1]);
        }
    }
}

internal sealed record DeliveredFrameStamp(long Sequence, long HumanInputGeneration, bool CapturedAfterHumanInput, long CapturedAt);

internal sealed record CapturedFrame(long Sequence, DateTimeOffset CapturedUtc, long CapturedAt, long FrameReadyWaitUs, long CopyUs, long EncodeUs, long EncodedBytesReadUs, int Width, int Height, byte[] Jpeg, string CaptureMethod, int? OriginX = null, int? OriginY = null);
internal sealed record CapturedPixels(long CapturedAt, int Width, int Height, byte[] Bgra, long CopyUs);
internal sealed record CachedFrameMessage(byte[] HeaderPrefix, byte[] Jpeg, long Sequence, long CapturedAt, long FrameReadyWaitUs, long HumanInputGeneration, bool CapturedAfterHumanInput);

internal sealed record DesktopAccessInfo(
    [property: System.Text.Json.Serialization.JsonPropertyName("captureScope")] string CaptureScope,
    [property: System.Text.Json.Serialization.JsonPropertyName("sessionId")] int SessionId,
    [property: System.Text.Json.Serialization.JsonPropertyName("processIntegrity")] string ProcessIntegrity,
    [property: System.Text.Json.Serialization.JsonPropertyName("isElevated")] bool? IsElevated,
    [property: System.Text.Json.Serialization.JsonPropertyName("isAdministratorMember")] bool? IsAdministratorMember,
    [property: System.Text.Json.Serialization.JsonPropertyName("monitorCount")] int MonitorCount,
    [property: System.Text.Json.Serialization.JsonPropertyName("virtualScreen")] int[] VirtualScreen,
    [property: System.Text.Json.Serialization.JsonPropertyName("inputApi")] string InputApi,
    [property: System.Text.Json.Serialization.JsonPropertyName("uipiRule")] string UipiRule,
    [property: System.Text.Json.Serialization.JsonPropertyName("secureDesktopAccess")] string SecureDesktopAccess)
{
    private const uint TokenQuery = 0x0008;
    private const int TokenElevationClass = 20;
    private const int TokenIntegrityLevelClass = 25;
    private const int SecurityMandatoryLowRid = 0x1000;
    private const int SecurityMandatoryMediumRid = 0x2000;
    private const int SecurityMandatoryHighRid = 0x3000;
    private const int SecurityMandatorySystemRid = 0x4000;

    public static DesktopAccessInfo Capture(Rectangle bounds, int monitorCount, string captureScope = "current_interactive_virtual_desktop")
    {
        var processIntegrity = "unknown";
        bool? isElevated = null;
        IntPtr token = IntPtr.Zero;
        try
        {
            if (TokenNative.OpenProcessToken(TokenNative.GetCurrentProcess(), TokenQuery, out token))
            {
                var elevationBuffer = Marshal.AllocHGlobal(sizeof(int));
                try
                {
                    if (TokenNative.GetTokenInformation(token, TokenElevationClass, elevationBuffer, sizeof(int), out _))
                        isElevated = Marshal.ReadInt32(elevationBuffer) != 0;
                }
                finally { Marshal.FreeHGlobal(elevationBuffer); }

                TokenNative.GetTokenInformation(token, TokenIntegrityLevelClass, IntPtr.Zero, 0, out var requiredBytes);
                if (requiredBytes > 0)
                {
                    var integrityBuffer = Marshal.AllocHGlobal(checked((int)requiredBytes));
                    try
                    {
                        if (TokenNative.GetTokenInformation(token, TokenIntegrityLevelClass, integrityBuffer, requiredBytes, out _))
                        {
                            var sid = Marshal.ReadIntPtr(integrityBuffer);
                            var subAuthorityCountPointer = TokenNative.GetSidSubAuthorityCount(sid);
                            var subAuthorityCount = Marshal.ReadByte(subAuthorityCountPointer);
                            if (subAuthorityCount > 0)
                            {
                                var ridPointer = TokenNative.GetSidSubAuthority(sid, (uint)(subAuthorityCount - 1));
                                var rid = Marshal.ReadInt32(ridPointer);
                                processIntegrity = rid >= SecurityMandatorySystemRid ? "system"
                                    : rid >= SecurityMandatoryHighRid ? "high"
                                    : rid >= SecurityMandatoryMediumRid ? "medium"
                                    : rid >= SecurityMandatoryLowRid ? "low" : "untrusted";
                            }
                        }
                    }
                    finally { Marshal.FreeHGlobal(integrityBuffer); }
                }
            }
        }
        catch { processIntegrity = "unknown"; }
        finally { if (token != IntPtr.Zero) TokenNative.CloseHandle(token); }

        bool? administratorMember;
        try
        {
            using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
            administratorMember = new System.Security.Principal.WindowsPrincipal(identity)
                .IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
        }
        catch { administratorMember = null; }

        return new DesktopAccessInfo(
            captureScope,
            Process.GetCurrentProcess().SessionId,
            processIntegrity,
            isElevated,
            administratorMember,
            monitorCount,
            [bounds.Left, bounds.Top, bounds.Width, bounds.Height],
            "SendInput",
            "same_or_lower_integrity_only",
            "not_accessible");
    }

    private static class TokenNative
    {
        [DllImport("kernel32.dll")] public static extern IntPtr GetCurrentProcess();
        [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] public static extern bool OpenProcessToken(IntPtr process, uint desiredAccess, out IntPtr token);
        [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] public static extern bool GetTokenInformation(IntPtr token, int tokenInformationClass, IntPtr information, uint informationLength, out uint returnLength);
        [DllImport("advapi32.dll")] public static extern IntPtr GetSidSubAuthorityCount(IntPtr sid);
        [DllImport("advapi32.dll")] public static extern IntPtr GetSidSubAuthority(IntPtr sid, uint subAuthorityIndex);
        [DllImport("kernel32.dll")] [return: MarshalAs(UnmanagedType.Bool)] public static extern bool CloseHandle(IntPtr handle);
    }
}

internal sealed class OperatorOverlay : Form
{
    private const int FrameAckWindowCapacity = 32;
    private const int ActorActionQueueCapacity = 64;
    private const int MaxControlMessageBytes = 64 * 1024;
    private const long MaxCachedFrameAgeUs = 100_000;
    private const int WsExTransparent = 0x20;
    private const int WsExToolWindow = 0x80;
    private const int WsExLayered = 0x80000;
    private const int WsExNoActivate = 0x08000000;
    private const int WmNcHitTest = 0x84;
    private const int HtTransparent = -1;
    private static readonly Color Transparent = Color.FromArgb(1, 2, 3);
    private static readonly ImageCodecInfo JpegCodec = ImageCodecInfo.GetImageEncoders().First(c => c.MimeType == "image/jpeg");
    private readonly object _stateLock = new();
    private readonly object _captureLock = new();
    private readonly FrameAckLatencyWindow _captureFrameReadyWaitUs = new(256);
    private readonly FrameAckLatencyWindow _captureSurfaceCopyUs = new(256);
    private readonly FrameAckLatencyWindow _captureJpegEncodeUs = new(256);
    private readonly FrameAckLatencyWindow _captureEncodedBytesReadUs = new(256);
    private long _captureRawFramesReplaced;
    private readonly Dictionary<string, ActorState> _actors;
    private readonly ActorState _humanCursor = new()
    {
        Config = new ActorConfig("YOU", "", "#368BFF"),
        Connected = true
    };
    private readonly ActorState[] _inputActors;
    private readonly Dictionary<string, Channel<QueuedBatch>> _actionQueues;
    private readonly Dictionary<string, ClientSession> _sessions = new(StringComparer.Ordinal);
    private CachedFrameMessage? _latestFrameMessage;
    private readonly SemaphoreSlim _snapshotRefreshGate = new(1, 1);
    private long _frameSequence;
    private long _idleProbeCount;
    private long _idleProbeCopyUs;
    private long _idleProbeChangedFrames;
    private long _idleProbeHeartbeatFrames;
    private readonly SemaphoreSlim _inputQueueSignal = new(0);
    private string? _currentInputActorId;
    private long _currentInputSequence;
    private long _currentInputStartedAt;
    private readonly NotifyIcon _tray;
    private readonly System.Windows.Forms.Timer _paintTimer;
    // UI paint owns the snapshot; low-level input hooks only read an immutable copy.
    private Dictionary<string, PointF> _lastPaintedCursorPositions = new(StringComparer.Ordinal);
    private readonly HttpListener _listener = new();
    private readonly CancellationTokenSource _stop = new();
    private long _sequence;
    private long _humanInputGeneration;
    private long _lastHumanInputAt;
    private int _takeoverNoticePending;
    private float _glowPhase;
    private string? _lastZOrderDiagnostic;
    private long _lastZOrderDiagnosticAt;
    private long _lastInputDesktopProbeAt;
    private string? _lastInputDesktopState;
    private bool _lastPaintedHasActiveAi;
    private bool _systemCursorVisible;
    private bool _systemCursorStateInitialized;
    private bool _systemCursorManaged;
    private bool _stopping;
    private bool _borderlessCaptureAllowed;
    private DesktopCaptureSession? _activeCaptureSession;
    private readonly string _configPath;
    private readonly string _logPath;
    private readonly CaptureWindowBinding? _captureWindow;
    private int _captureScopeFailed;
    private IntPtr _mouseHook;
    private Native.LowLevelMouseProc? _mouseHookProc;
    private IntPtr _keyboardHook;
    private Native.LowLevelKeyboardProc? _keyboardHookProc;
    private IntPtr _windowShowHook;
    private Native.WinEventProc? _windowShowHookProc;
    private readonly List<IntPtr> _zOrderHooks = new();

    public OperatorOverlay(CaptureWindowBinding? captureWindow)
    {
        _captureWindow = captureWindow;
        _configPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "DesktopAppToolkit", "multi-ai-operator", "actors.json");
        _logPath = Path.Combine(Path.GetDirectoryName(_configPath)!, "operator.log");
        _actors = LoadOrCreateActors(_configPath);
        _inputActors = _actors.Values.ToArray();
        _actionQueues = _actors.Keys.ToDictionary(id => id, _ => Channel.CreateBounded<QueuedBatch>(new BoundedChannelOptions(ActorActionQueueCapacity)
        {
            FullMode = BoundedChannelFullMode.Wait,
            SingleReader = true,
            SingleWriter = false
        }), StringComparer.Ordinal);
        var virtualScreen = SystemInformation.VirtualScreen;
        Bounds = virtualScreen;
        FormBorderStyle = FormBorderStyle.None;
        ShowInTaskbar = false;
        TopMost = true;
        BackColor = Transparent;
        TransparencyKey = Transparent;
        DoubleBuffered = true;
        Text = "Multi AI Operator Overlay";

        ApplyToolkitSystemCursor();

        _paintTimer = new System.Windows.Forms.Timer { Interval = 16 };
        _paintTimer.Tick += (_, _) =>
        {
            if (_lastPaintedHasActiveAi) _glowPhase += 0.12f;
            RefreshTopMostZOrder();
            InvalidateOverlayChanges();
        };
        _paintTimer.Start();

        var menu = new ContextMenuStrip();
        menu.Items.Add("開啟操作者設定檔", null, (_, _) => OpenConfig());
        menu.Items.Add("開啟操作記錄", null, (_, _) => OpenLog());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("停止多 AI 操作層", null, (_, _) => Close());
        _tray = new NotifyIcon
        {
            Icon = SystemIcons.Application,
            Text = "多 AI 電腦操作層：彩色虛擬游標／即時輸入仲裁",
            ContextMenuStrip = menu,
            Visible = true
        };
        _tray.DoubleClick += (_, _) => ShowStatus();
        Shown += async (_, _) => await StartServicesAsync();
        Shown += (_, _) => InstallHumanInputHooks();
        FormClosed += (_, _) => StopServices();
    }

    protected override bool ShowWithoutActivation => true;

    // Keep the user's 21x25 cursor at its authored size in the system cursor path.
    private static string ToolkitSystemCursorPath()
        => Path.Combine(AppContext.BaseDirectory, "assets", "cursors", "skydive-black-blue-arrow-native32.cur");

    private void ApplyToolkitSystemCursor()
    {
        var sourcePath = ToolkitSystemCursorPath();
        var stablePath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "DesktopAppToolkit", "cursors", "toolkit-black-blue-arrow-native32.cur");
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(stablePath)!);
            if (!File.Exists(sourcePath)) throw new FileNotFoundException("Toolkit cursor asset is missing.", sourcePath);
            File.Copy(sourcePath, stablePath, true);
            using var cursorSettings = Registry.CurrentUser.CreateSubKey(@"Control Panel\Cursors", writable: true);
            if (cursorSettings is null) throw new UnauthorizedAccessException("The current-user cursor settings could not be opened.");
            cursorSettings.SetValue("Arrow", stablePath, RegistryValueKind.String);
            foreach (var cursorName in Native.SystemCursorRegistryNames.Where(name => name != "Arrow"))
                cursorSettings.SetValue(cursorName, Native.InvisibleSystemCursorPath, RegistryValueKind.String);
        }
        catch (Exception exception)
        {
            Log("toolkit_system_cursor_persist_failed error=" + exception.GetType().Name);
        }

        var applied = TrySetSystemArrowCursor(sourcePath);
        _systemCursorVisible = applied;
        _systemCursorStateInitialized = applied;
        _systemCursorManaged = applied;
        Log("toolkit_system_cursor startup=" + (applied ? "visible_toolkit_system_cursor" : "overlay_fallback"));
    }

    private bool TrySetSystemArrowCursor(string cursorPath)
    {
        if (!File.Exists(cursorPath))
        {
            Log("toolkit_system_cursor_failed mode=visible reason=cursor_file_missing");
            return false;
        }

        var cursor = Native.LoadCursorFromFile(cursorPath);
        if (cursor != IntPtr.Zero && Native.SetSystemCursor(cursor, Native.OcrNormal)) return true;
        var error = Marshal.GetLastWin32Error();
        if (cursor != IntPtr.Zero) Native.DestroyCursor(cursor);
        Log("toolkit_system_cursor_failed mode=visible cursor=Arrow error=" + error);
        return false;
    }

    private void RefreshTopMostZOrder()
    {
        if (!IsHandleCreated || !Visible) return;
        var topWindowBefore = FindFirstVisibleWindow();
        var needsTopMostReassert = topWindowBefore != Handle;
        var movedToTop = !needsTopMostReassert
            || Native.SetWindowPos(Handle, new IntPtr(-1), 0, 0, 0, 0, Native.SwpNoSize | Native.SwpNoMove | Native.SwpNoActivate | Native.SwpNoOwnerZOrder);
        if (!movedToTop)
        {
            var error = Marshal.GetLastWin32Error();
            LogZOrderDiagnostic($"set_window_pos_failed error={error}");
            return;
        }

        var now = Environment.TickCount64;
        if (now - _lastInputDesktopProbeAt >= 250)
        {
            _lastInputDesktopProbeAt = now;
            var desktopState = Native.TryGetInputDesktopName(out var desktopName, out var desktopError)
                ? desktopName
                : "unavailable_error_" + desktopError;
            if (!string.Equals(_lastInputDesktopState, desktopState, StringComparison.Ordinal))
            {
                _lastInputDesktopState = desktopState;
                Log($"input_desktop state={SanitizeWindowField(desktopState)}");
            }
        }
        if (now - _lastZOrderDiagnosticAt < 1000) return;
        _lastZOrderDiagnosticAt = now;
        var foreground = Native.GetForegroundWindow();
        var topWindow = FindFirstVisibleWindow();
        var foregroundPid = 0u;
        var topPid = 0u;
        if (foreground != IntPtr.Zero) Native.GetWindowThreadProcessId(foreground, out foregroundPid);
        if (topWindow != IntPtr.Zero) Native.GetWindowThreadProcessId(topWindow, out topPid);
        var className = foreground == IntPtr.Zero ? "" : ReadWindowClass(foreground);
        var topClassName = topWindow == IntPtr.Zero ? "" : ReadWindowClass(topWindow);
        Native.NativeRect topRect = default;
        var hasTopRect = topWindow != IntPtr.Zero && Native.GetWindowRect(topWindow, out topRect);
        var topBounds = hasTopRect ? $"{topRect.Left},{topRect.Top},{topRect.Right},{topRect.Bottom}" : "unavailable";
        var hasPointer = Native.GetCursorPos(out var pointer);
        var topOverlapsPointer = hasTopRect && hasPointer && pointer.X >= topRect.Left && pointer.X < topRect.Right && pointer.Y >= topRect.Top && pointer.Y < topRect.Bottom;
        var topProcessName = "unknown";
        try { if (topPid != 0) topProcessName = Process.GetProcessById((int)topPid).ProcessName; } catch { }
        var relation = topWindow == Handle ? "overlay_first_in_desktop_zorder" : "another_window_first_in_desktop_zorder";
        var zorderAction = needsTopMostReassert ? "reasserted" : "already_top";
        LogZOrderDiagnostic($"topmost_action={zorderAction} foreground_hwnd=0x{foreground.ToInt64():X} foreground_pid={foregroundPid} foreground_class={SanitizeWindowField(className)} zorder_first_hwnd=0x{topWindow.ToInt64():X} zorder_first_pid={topPid} zorder_first_process={SanitizeWindowField(topProcessName)} zorder_first_class={SanitizeWindowField(topClassName)} zorder_first_bounds={topBounds} pointer=({(hasPointer ? pointer.X : 0)},{(hasPointer ? pointer.Y : 0)}) zorder_first_overlaps_pointer={topOverlapsPointer} relation={relation}");
    }

    private void LogZOrderDiagnostic(string state)
    {
        if (string.Equals(_lastZOrderDiagnostic, state, StringComparison.Ordinal)) return;
        _lastZOrderDiagnostic = state;
        Log("zorder " + state);
    }

    private static string ReadWindowClass(IntPtr window)
    {
        var buffer = new StringBuilder(128);
        var length = Native.GetClassName(window, buffer, buffer.Capacity);
        return length <= 0 ? "" : buffer.ToString(0, length);
    }

    private static string SanitizeWindowField(string value) => value.Replace("\r", " ").Replace("\n", " ").Replace("\t", " ");

    private IntPtr FindFirstVisibleWindow()
    {
        for (var window = Native.GetTopWindow(IntPtr.Zero); window != IntPtr.Zero; window = Native.GetWindow(window, Native.GwHwndNext))
        {
            if (!Native.IsWindowVisible(window) || !Native.GetWindowRect(window, out var rect)) continue;
            if (rect.Right - rect.Left <= 1 || rect.Bottom - rect.Top <= 1) continue;
            return window;
        }
        return IntPtr.Zero;
    }

    private int FindVisibleWindowZOrderIndex(IntPtr target)
    {
        var index = 0;
        for (var window = Native.GetTopWindow(IntPtr.Zero); window != IntPtr.Zero; window = Native.GetWindow(window, Native.GwHwndNext))
        {
            if (!Native.IsWindowVisible(window) || !Native.GetWindowRect(window, out var rect)) continue;
            if (rect.Right - rect.Left <= 1 || rect.Bottom - rect.Top <= 1) continue;
            if (window == target) return index;
            index++;
        }
        return -1;
    }

    private void InstallWindowShowDiagnostics()
    {
        _windowShowHookProc = (_, eventType, window, objectId, childId, _, _) =>
        {
            if (eventType == Native.EventSystemDesktopSwitch)
            {
                Log($"zorder desktop_switch event={eventType}");
                return;
            }
            if (window == IntPtr.Zero || objectId != Native.ObjidWindow || childId != Native.ChildIdSelf || !Native.IsWindowVisible(window)) return;
            if (Native.GetAncestor(window, Native.GaRoot) != window) return;

            var pid = 0u;
            Native.GetWindowThreadProcessId(window, out pid);
            var className = ReadWindowClass(window);
            var hasRect = Native.GetWindowRect(window, out var rect);
            var bounds = hasRect ? $"{rect.Left},{rect.Top},{rect.Right},{rect.Bottom}" : "unavailable";
            var screen = SystemInformation.VirtualScreen;
            var onScreen = hasRect && rect.Right > screen.Left && rect.Left < screen.Right && rect.Bottom > screen.Top && rect.Top < screen.Bottom;
            var windowZ = FindVisibleWindowZOrderIndex(window);
            var overlayZ = FindVisibleWindowZOrderIndex(Handle);
            var relation = windowZ < 0 || overlayZ < 0 ? "zorder_unavailable" : windowZ < overlayZ ? "shown_window_above_overlay" : "shown_window_not_above_overlay";
            var hasPointer = Native.GetCursorPos(out var pointer);
            var overlapsPointer = hasRect && hasPointer && pointer.X >= rect.Left && pointer.X < rect.Right && pointer.Y >= rect.Top && pointer.Y < rect.Bottom;
            var aboveOverlay = windowZ >= 0 && overlayZ >= 0 && windowZ < overlayZ;
            var coversPointerAboveOverlay = overlapsPointer && aboveOverlay;
            if (eventType != Native.EventObjectLocationChange || overlapsPointer || aboveOverlay)
            {
                var processName = "unknown";
                try { processName = Process.GetProcessById((int)pid).ProcessName; } catch { }
                Log($"zorder window_event event={eventType} hwnd=0x{window.ToInt64():X} pid={pid} process={SanitizeWindowField(processName)} class={SanitizeWindowField(className)} bounds={bounds} onscreen={onScreen} window_z={windowZ} overlay_z={overlayZ} relation={relation} pointer=({(hasPointer ? pointer.X : 0)},{(hasPointer ? pointer.Y : 0)}) overlaps_pointer={overlapsPointer} covers_pointer_above_overlay={coversPointerAboveOverlay}");
                if (coversPointerAboveOverlay)
                {
                    var reasserted = Native.SetWindowPos(Handle, new IntPtr(-1), 0, 0, 0, 0, Native.SwpNoSize | Native.SwpNoMove | Native.SwpNoActivate | Native.SwpNoOwnerZOrder);
                    var reassertError = reasserted ? 0 : Marshal.GetLastWin32Error();
                    var overlayZAfter = FindVisibleWindowZOrderIndex(Handle);
                    Log($"zorder overlap_reassert hwnd=0x{window.ToInt64():X} pid={pid} process={SanitizeWindowField(processName)} class={SanitizeWindowField(className)} overlay_z_before={overlayZ} overlay_z_after={overlayZAfter} succeeded={reasserted} error={reassertError}");
                }
            }
        };
        foreach (var eventType in new[] { Native.EventObjectShow, Native.EventSystemForeground, Native.EventObjectLocationChange, Native.EventSystemDesktopSwitch })
        {
            var hook = Native.SetWinEventHook(eventType, eventType, IntPtr.Zero, _windowShowHookProc, 0, 0, Native.WineventOutOfContext | Native.WineventSkipOwnProcess);
            if (hook == IntPtr.Zero) Log($"zorder event_hook_unavailable event={eventType} error={Marshal.GetLastWin32Error()}");
            else
            {
                _zOrderHooks.Add(hook);
                if (eventType == Native.EventObjectShow) _windowShowHook = hook;
                Log($"zorder event_hook_installed event={eventType}");
            }
        }
    }

    protected override CreateParams CreateParams
    {
        get
        {
            var cp = base.CreateParams;
            cp.ExStyle |= WsExTransparent | WsExToolWindow | WsExLayered | WsExNoActivate;
            return cp;
        }
    }

    protected override void WndProc(ref Message m)
    {
        if (m.Msg == WmNcHitTest)
        {
            m.Result = (IntPtr)HtTransparent;
            return;
        }
        base.WndProc(ref m);
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        base.OnPaint(e);
        e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
        e.Graphics.TextRenderingHint = System.Drawing.Text.TextRenderingHint.ClearTypeGridFit;
        List<(string Id, string DisplayName, PointF Position, Color Color, bool Connected, bool HasPosition, long LastActivityAt)> snapshot;
        var lastHumanInputAt = Interlocked.Read(ref _lastHumanInputAt);
        lock (_stateLock)
        {
            snapshot = _actors.Values.Where(a => a.OverlayVisible && a.Connected && a.LastActivityAt > lastHumanInputAt && (a.HasPosition || a.LastActivityAt != 0))
                .Select(a => (a.Config.Id, a.Config.DisplayName ?? a.Config.Id, a.Position, ColorTranslator.FromHtml(a.Config.Color), a.Connected, a.HasPosition, a.LastActivityAt))
                .ToList();
            if (_humanCursor.HasPosition && (!_systemCursorManaged || !_systemCursorVisible))
                snapshot.Add((_humanCursor.Config.Id, _humanCursor.Config.DisplayName ?? _humanCursor.Config.Id, _humanCursor.Position, ColorTranslator.FromHtml(_humanCursor.Config.Color), _humanCursor.Connected, true, _humanCursor.LastActivityAt));
        }

        var activeAi = snapshot.Where(a => a.Id != "YOU" && a.Connected && a.LastActivityAt > lastHumanInputAt).ToList();
        _lastPaintedHasActiveAi = activeAi.Count > 0;
        var paintedCursorPositions = new Dictionary<string, PointF>(StringComparer.Ordinal);
        foreach (var actor in snapshot.Where(a => a.HasPosition))
            paintedCursorPositions[actor.Id] = actor.Position;
        if (activeAi.Count > 0)
        {
            DrawActiveAiPerimeterGlow(e.Graphics, ColorTranslator.FromHtml("#368BFF"));
            using var hudFont = new Font("Segoe UI", 10f, FontStyle.Bold, GraphicsUnit.Point);
            var labels = activeAi.Select(a => a.DisplayName + " 操作中").ToArray();
            var widths = labels.Select(label => e.Graphics.MeasureString(label, hudFont).Width + 16f).ToArray();
            var panelWidth = Math.Min(Bounds.Width - 20f, widths.Sum() + 24f);
            var panel = new RectangleF((Bounds.Width - panelWidth) / 2f, 10f, panelWidth, 32f);
            using var panelBrush = new SolidBrush(Color.FromArgb(18, 27, 34));
            e.Graphics.FillRectangle(panelBrush, panel);
            var labelX = panel.X + 12f;
            for (var index = 0; index < activeAi.Count; index++)
            {
                using var roleBrush = new SolidBrush(activeAi[index].Color);
                e.Graphics.DrawString(labels[index], hudFont, roleBrush, labelX, panel.Y + 7f);
                labelX += widths[index];
            }
        }

        foreach (var actor in snapshot)
        {
            if (!actor.HasPosition) continue;
            var x = actor.Position.X - Bounds.Left;
            var y = actor.Position.Y - Bounds.Top;
            var color = actor.Connected ? actor.Color : Color.FromArgb(150, actor.Color);
            using (var arrow = new GraphicsPath())
            {
                // Match the user's SVG (viewBox 0 0 76 91), scaled down to 21x25 with xMidYMid meet.
                const float cursorWidth = 21f;
                const float cursorHeight = 25f;
                var svgScale = Math.Min(cursorWidth / 76f, cursorHeight / 91f);
                var horizontalInset = (cursorWidth - 76f * svgScale) / 2f;
                var verticalInset = (cursorHeight - 91f * svgScale) / 2f;
                var cursorHotspotX = horizontalInset + 2f * svgScale;
                var cursorHotspotY = verticalInset + 2f * svgScale;
                var strokeWidth = 3f * svgScale;
                var insetStroke = strokeWidth / 2f;
                arrow.StartFigure();
                arrow.AddLine(cursorHotspotX + insetStroke, cursorHotspotY + insetStroke,
                    horizontalInset + (74f - 1.5f) * svgScale, verticalInset + 59f * svgScale);
                arrow.AddLine(horizontalInset + (74f - 1.5f) * svgScale, verticalInset + 59f * svgScale,
                    horizontalInset + 23f * svgScale, verticalInset + 53f * svgScale);
                arrow.AddLine(horizontalInset + 23f * svgScale, verticalInset + 53f * svgScale,
                    horizontalInset + 2f * svgScale, verticalInset + (89f - 1.5f) * svgScale);
                arrow.CloseFigure();
                using var transform = new Matrix(1f, 0f, 0f, 1f, x - cursorHotspotX, y - cursorHotspotY);
                arrow.Transform(transform);
                using var fill = new SolidBrush(ColorTranslator.FromHtml("#080A0C"));
                using var blueStroke = new Pen(ColorTranslator.FromHtml("#368BFF"), strokeWidth) { LineJoin = LineJoin.Round };
                blueStroke.Alignment = PenAlignment.Inset;
                e.Graphics.FillPath(fill, arrow);
                e.Graphics.DrawPath(blueStroke, arrow);
            }
            var isOperating = activeAi.Any(active => active.Id == actor.Id);
            var isOfflineAi = actor.Id != "YOU" && !actor.Connected;
            if (isOperating || isOfflineAi)
            {
                using var textBrush = new SolidBrush(isOperating ? color : Color.FromArgb(175, actor.Color));
                using var shadowBrush = new SolidBrush(Color.FromArgb(230, 0, 0, 0));
                using var font = new Font("Segoe UI", 9f, FontStyle.Bold, GraphicsUnit.Point);
                var label = isOperating ? actor.DisplayName + " 操作中" : actor.DisplayName + " · 離線";
                var labelSize = e.Graphics.MeasureString(label, font);
                var labelX = x + 8f;
                if (labelX + labelSize.Width > Bounds.Width - 4f) labelX = x - labelSize.Width - 8f;
                labelX = Math.Clamp(labelX, 4f, Math.Max(4f, Bounds.Width - labelSize.Width - 4f));
                var labelY = y - 25f;
                if (labelY < 4f) labelY = y + 8f;
                labelY = Math.Clamp(labelY, 4f, Math.Max(4f, Bounds.Height - labelSize.Height - 4f));
                e.Graphics.DrawString(label, font, shadowBrush, labelX + 1f, labelY + 1f);
                e.Graphics.DrawString(label, font, textBrush, labelX, labelY);
            }
        }
        lock (_stateLock) _lastPaintedCursorPositions = paintedCursorPositions;
    }

    private Rectangle CursorPaintBounds(PointF first, PointF second)
    {
        const int cursorWidth = 21;
        const int cursorHeight = 25;
        const int padding = 4;
        var left = Math.Min(first.X, second.X) - Bounds.Left - padding;
        var top = Math.Min(first.Y, second.Y) - Bounds.Top - padding;
        var right = Math.Max(first.X, second.X) - Bounds.Left + cursorWidth + padding;
        var bottom = Math.Max(first.Y, second.Y) - Bounds.Top + cursorHeight + padding;
        return Rectangle.Round(RectangleF.FromLTRB(left, top, right, bottom));
    }

    private void InvalidateOverlayChanges()
    {
        var lastHumanInputAt = Interlocked.Read(ref _lastHumanInputAt);
        List<(string Id, PointF Position)> positions;
        bool hasActiveAi;
        lock (_stateLock)
        {
            var active = _actors.Values
                .Where(a => a.OverlayVisible && a.Connected && a.LastActivityAt > lastHumanInputAt && (a.HasPosition || a.LastActivityAt != 0))
                .ToList();
            hasActiveAi = active.Any(a => a.Config.Id != "YOU" && a.LastActivityAt > lastHumanInputAt);
            positions = active.Where(a => a.HasPosition).Select(a => (a.Config.Id, a.Position)).ToList();
            if (_humanCursor.HasPosition && (!_systemCursorManaged || !_systemCursorVisible)) positions.Add((_humanCursor.Config.Id, _humanCursor.Position));
        }

        if (hasActiveAi || hasActiveAi != _lastPaintedHasActiveAi)
        {
            Invalidate();
            return;
        }

        // The human cursor is mirrored from high-frequency OS mouse input on a
        // transparent layered window. Repaint the full surface so Windows does
        // not retain stale cursor pixels when it coalesces narrow sweep regions.
        var humanPosition = positions.FirstOrDefault(position => position.Id == "YOU");
        if (humanPosition.Id is not null)
        {
            if (!_lastPaintedCursorPositions.TryGetValue("YOU", out var previous) || previous != humanPosition.Position)
                Invalidate();
            return;
        }
        if (_lastPaintedCursorPositions.ContainsKey("YOU"))
        {
            Invalidate();
            return;
        }

        foreach (var previous in _lastPaintedCursorPositions)
        {
            var current = positions.FirstOrDefault(position => position.Id == previous.Key);
            if (current.Id is null)
            {
                Invalidate(CursorPaintBounds(previous.Value, previous.Value));
            }
            else if (current.Position != previous.Value)
            {
                // A layered, transparent overlay can leave stale pixels when two
                // disjoint invalidation rectangles are coalesced by Windows.
                // Repaint the complete old-to-new sweep so the old cursor is erased.
                Invalidate(CursorPaintBounds(previous.Value, current.Position));
            }
        }
        foreach (var current in positions)
        {
            if (_lastPaintedCursorPositions.ContainsKey(current.Id)) continue;
            Invalidate(CursorPaintBounds(current.Position, current.Position));
        }
    }

    private void DrawActiveAiPerimeterGlow(Graphics graphics, Color roleColor)
    {
        var pulse = 0.82f + 0.18f * (0.5f + 0.5f * MathF.Sin(_glowPhase));
        const int bands = 20;
        const float insetStep = 8f;
        const int outerAlpha = 43;
        for (var band = 0; band < bands; band++)
        {
            var inset = band * insetStep;
            var alpha = (int)(outerAlpha * pulse * (1f - band / (float)bands) * (1f - band / (float)bands));
            if (alpha < 1) continue;
            using var pen = new Pen(Color.FromArgb(alpha, roleColor), 2f);
            var rect = new RectangleF(inset, inset, Bounds.Width - inset * 2f, Bounds.Height - inset * 2f);
            if (rect.Width <= 0 || rect.Height <= 0) break;
            graphics.DrawRectangle(pen, rect.X, rect.Y, rect.Width, rect.Height);
        }
    }

    private async Task StartServicesAsync()
    {
        try
        {
            _listener.Prefixes.Add("http://127.0.0.1:47219/");
            _listener.Start();
            _ = Task.Run(ProcessInputQueueAsync);
            _ = Task.Run(AcceptConnectionsAsync);
            Log("operator_started");
            _tray.ShowBalloonTip(6000, "多 AI 操作層已啟動", $"本機 WebSocket：ws://127.0.0.1:47219/。已驗證 actor 可訂閱最高 30 FPS 即時桌面影格。設定檔：{_configPath}", ToolTipIcon.Info);
            _ = Task.Run(LogRuntimeFrameMetricsAsync);
            _ = Task.Run(StreamDesktopFramesAsync);
            var borderlessCaptureAllowed = await WgcMonitorCapture.RequestBorderlessAccessAsync(Log);
            lock (_captureLock)
            {
                _borderlessCaptureAllowed = borderlessCaptureAllowed;
                _activeCaptureSession?.EnableBorderlessCapture();
            }
            Log("desktop_capture_stream_started borderless=" + borderlessCaptureAllowed);
        }
        catch (Exception ex)
        {
            Log("operator_start_failed " + ex.GetType().Name + ": " + ex.Message);
            MessageBox.Show($"無法啟動本機多 AI 操作服務。\n{ex.Message}", "多 AI 操作層", MessageBoxButtons.OK, MessageBoxIcon.Error);
            Close();
            return;
        }
        await Task.CompletedTask;
    }

    private async Task LogRuntimeFrameMetricsAsync()
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(5));
        var previous = new Dictionary<ClientSession, (long Sent, long Acknowledged, long Skipped, long At)>();
        try
        {
            while (await timer.WaitForNextTickAsync(_stop.Token))
            {
                ClientSession[] sessions;
                lock (_stateLock) sessions = _sessions.Values.ToArray();
                var latestFrame = Volatile.Read(ref _latestFrameMessage);
                var frameReadyWait = _captureFrameReadyWaitUs.Snapshot();
                var surfaceCopy = _captureSurfaceCopyUs.Snapshot();
                var jpegEncode = _captureJpegEncodeUs.Snapshot();
                var encodedBytesRead = _captureEncodedBytesReadUs.Snapshot();
                foreach (var session in sessions)
                {
                    var sent = Interlocked.Read(ref session.FramesSent);
                    var acknowledged = Interlocked.Read(ref session.FramesAcknowledged);
                    var skipped = Interlocked.Read(ref session.FramesSkippedBusy);
                    var now = Stopwatch.GetTimestamp();
                    var hasPrevious = previous.TryGetValue(session, out var prior);
                    var intervalSeconds = hasPrevious
                        ? Math.Max(0.001, Stopwatch.GetElapsedTime(prior.At, now).TotalSeconds)
                        : 5.0;
                    var sentPerSecond = hasPrevious ? Math.Max(0, sent - prior.Sent) / intervalSeconds : (double?)null;
                    var acknowledgedPerSecond = hasPrevious ? Math.Max(0, acknowledged - prior.Acknowledged) / intervalSeconds : (double?)null;
                    var skippedPerSecond = hasPrevious ? Math.Max(0, skipped - prior.Skipped) / intervalSeconds : (double?)null;
                    previous[session] = (sent, acknowledged, skipped, now);
                    var ackLatency = session.FrameAckLatency.Snapshot();
                    var sendLatency = session.FrameSendLatency.Snapshot();
                    var lastDelivered = Volatile.Read(ref session.LastDeliveredFrame);
                    var lastDeliveredAgeUs = lastDelivered is null || lastDelivered.CapturedAt == 0
                        ? (long?)null
                        : (long)Stopwatch.GetElapsedTime(lastDelivered.CapturedAt).TotalMicroseconds;
                    var latestFrameAgeUs = latestFrame is null ? (long?)null : GetFrameAgeUs(latestFrame);
                    var actorId = session.Actor.Config.Id;
                    var inputQueueDepth = _actionQueues[actorId].Reader.Count;
                    Log($"runtime_actor_metrics actor={actorId} sentPerSecond={sentPerSecond?.ToString("F1", CultureInfo.InvariantCulture) ?? "n/a"} ackPerSecond={acknowledgedPerSecond?.ToString("F1", CultureInfo.InvariantCulture) ?? "n/a"} skippedBusyPerSecond={skippedPerSecond?.ToString("F1", CultureInfo.InvariantCulture) ?? "n/a"} framesSent={sent} framesAcknowledged={acknowledged} framesSkippedBusy={skipped} pendingFrameAckCount={session.PendingFrameCaptureTimes.Count} lastSequence={lastDelivered?.Sequence ?? 0} lastDeliveredAgeUs={lastDeliveredAgeUs?.ToString(CultureInfo.InvariantCulture) ?? "n/a"} latestCaptureSequence={latestFrame?.Sequence ?? 0} latestCaptureAgeUs={latestFrameAgeUs?.ToString(CultureInfo.InvariantCulture) ?? "n/a"} lastCaptureToAckUs={Interlocked.Read(ref session.LastFrameCaptureToAckUs)} ackP50Us={ackLatency.P50Us?.ToString(CultureInfo.InvariantCulture) ?? "n/a"} ackP95Us={ackLatency.P95Us?.ToString(CultureInfo.InvariantCulture) ?? "n/a"} ackMaxUs={ackLatency.MaxUs?.ToString(CultureInfo.InvariantCulture) ?? "n/a"} ackSamples={ackLatency.Count} frameSendP50Us={sendLatency.P50Us?.ToString(CultureInfo.InvariantCulture) ?? "n/a"} frameSendP95Us={sendLatency.P95Us?.ToString(CultureInfo.InvariantCulture) ?? "n/a"} frameSendMaxUs={sendLatency.MaxUs?.ToString(CultureInfo.InvariantCulture) ?? "n/a"} frameSendSamples={sendLatency.Count} frameReadyWaitP50Us={frameReadyWait.P50Us?.ToString(CultureInfo.InvariantCulture) ?? "n/a"} frameReadyWaitP95Us={frameReadyWait.P95Us?.ToString(CultureInfo.InvariantCulture) ?? "n/a"} surfaceCopyP50Us={surfaceCopy.P50Us?.ToString(CultureInfo.InvariantCulture) ?? "n/a"} surfaceCopyP95Us={surfaceCopy.P95Us?.ToString(CultureInfo.InvariantCulture) ?? "n/a"} jpegEncodeP50Us={jpegEncode.P50Us?.ToString(CultureInfo.InvariantCulture) ?? "n/a"} jpegEncodeP95Us={jpegEncode.P95Us?.ToString(CultureInfo.InvariantCulture) ?? "n/a"} encodedBytesReadP50Us={encodedBytesRead.P50Us?.ToString(CultureInfo.InvariantCulture) ?? "n/a"} encodedBytesReadP95Us={encodedBytesRead.P95Us?.ToString(CultureInfo.InvariantCulture) ?? "n/a"} captureStageSamples={frameReadyWait.Count} rawFramesReplaced={Interlocked.Read(ref _captureRawFramesReplaced)} inputQueueDepth={inputQueueDepth}");
                }
                foreach (var staleSession in previous.Keys.Where(session => !sessions.Contains(session)).ToArray())
                    previous.Remove(staleSession);
            }
        }
        catch (OperationCanceledException) when (_stop.IsCancellationRequested) { }
    }

    private async Task AcceptConnectionsAsync()
    {
        while (!_stop.IsCancellationRequested)
        {
            HttpListenerContext context;
            try { context = await _listener.GetContextAsync().WaitAsync(_stop.Token); }
            catch (OperationCanceledException) { break; }
            catch (HttpListenerException) when (_stop.IsCancellationRequested) { break; }
            catch (Exception ex) { Log("accept_failed " + ex.GetType().Name); continue; }
            if (!context.Request.IsWebSocketRequest || context.Request.Url?.AbsolutePath != "/v1/connect")
            {
                context.Response.StatusCode = 404;
                context.Response.Close();
                continue;
            }
            _ = Task.Run(() => HandleClientAsync(context));
        }
    }

    private async Task HandleClientAsync(HttpListenerContext context)
    {
        WebSocket? socket = null;
        ClientSession? session = null;
        ClientSession? supersededSession = null;
        var sessionInstalled = false;
        var sessionReadySent = false;
        string? actorId = null;
        try
        {
            socket = (await context.AcceptWebSocketAsync(null)).WebSocket;
            var receiveBuffer = new byte[MaxControlMessageBytes];
            using var authTimeout = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token);
            authTimeout.CancelAfter(TimeSpan.FromSeconds(5));
            var authText = await ReceiveTextAsync(socket, receiveBuffer, authTimeout.Token);
            if (authText is null) return;
            using var authDoc = JsonDocument.Parse(authText);
            var auth = authDoc.RootElement;
            if (auth.GetProperty("type").GetString() != "auth") throw new InvalidDataException("First message must authenticate.");
            actorId = auth.GetProperty("actor").GetString();
            var token = auth.GetProperty("token").GetString();
            var replaceExisting = auth.TryGetProperty("replaceExisting", out var replaceValue) && replaceValue.ValueKind == JsonValueKind.True;
            var overlayVisible = !auth.TryGetProperty("showCursor", out var showCursorValue) || showCursorValue.ValueKind != JsonValueKind.False;
            if (actorId is null || token is null || !_actors.TryGetValue(actorId, out var actor) || !FixedTokenEquals(actor.Config.Token, token))
                throw new UnauthorizedAccessException("Invalid actor credentials.");
            session = new ClientSession(actor, socket);
            lock (_stateLock)
            {
                _sessions.TryGetValue(actorId, out supersededSession);
                if (supersededSession is not null)
                {
                    if (!replaceExisting) throw new InvalidOperationException("This actor already has a connected operator session.");
                    if (Volatile.Read(ref supersededSession.HasSubmittedActions) != 0)
                        throw new InvalidOperationException("An actor session that has submitted desktop actions cannot be replaced while connected.");
                }
                else if (actor.Connected) throw new InvalidOperationException("This actor already has a connected operator session.");
                actor.Connected = true;
                actor.OverlayVisible = overlayVisible;
                if (!actor.HasPosition)
                {
                    actor.Position = new PointF(Bounds.Left + Bounds.Width * 0.32f, Bounds.Top + Bounds.Height * (0.2f + _actors.Keys.ToList().IndexOf(actorId) * 0.09f));
                    actor.HasPosition = true;
                }
                _sessions[actorId] = session;
                sessionInstalled = true;
            }
            Log(supersededSession is null ? "actor_connected " + actorId : "actor_handoff " + actorId);
            var currentHumanGeneration = Interlocked.Read(ref _humanInputGeneration);
            await SendJsonAsync(session, new { type = "ready", protocolVersion = OperatorFrameProtocol.Version, capabilities = new[] { "binary_jpeg_frames", "frame_ack", "qpc_capture_timestamp", "frame_phase_timing", "human_takeover_resume", "uia_raw_snapshot", "actor_action_stop", "scroll_input", "unicode_text_input", "drag_input" }, actor = actorId, color = actor.Config.Color, virtualScreen = new[] { Bounds.Left, Bounds.Top, Bounds.Width, Bounds.Height }, desktopAccess = DesktopAccessInfo.Capture(Bounds, Screen.AllScreens.Length, _captureWindow?.Description ?? "current_interactive_virtual_desktop"), maxBatchEvents = 32, humanTakeoverRequired = session.HumanResumeGeneration != currentHumanGeneration, frameAcknowledgements = true, screenStream = new { type = "binary-jpeg", header = "4-byte big-endian JSON-header length, UTF-8 JSON header, JPEG bytes", nominalFramesPerSecond = 30 } }, _stop.Token);
            sessionReadySent = true;
            Log("actor_ready " + actorId);
            if (supersededSession is not null) await CloseReplacedSessionAsync(supersededSession);
            CachedFrameMessage? cachedFrame;
            lock (_stateLock) cachedFrame = Volatile.Read(ref _latestFrameMessage);
            if (cachedFrame is null || GetFrameAgeUs(cachedFrame) > MaxCachedFrameAgeUs)
            {
                await _snapshotRefreshGate.WaitAsync(_stop.Token);
                try
                {
                    cachedFrame = Volatile.Read(ref _latestFrameMessage);
                    if (_captureWindow is null && (cachedFrame is null || GetFrameAgeUs(cachedFrame) > MaxCachedFrameAgeUs))
                    {
                        var snapshot = DesktopCaptureSession.CaptureGdiSnapshot(Bounds, Interlocked.Increment(ref _frameSequence));
                        Log($"capture_backend_refresh GDI connection_snapshot actor={actorId} sequence={snapshot.Sequence} copy_us={snapshot.CopyUs} encode_us={snapshot.EncodeUs}");
                        var refreshedFrame = CreateFrameMessage(snapshot);
                        lock (_stateLock)
                        {
                            var latest = Volatile.Read(ref _latestFrameMessage);
                            if (latest is null || latest.Sequence < refreshedFrame.Sequence)
                                Volatile.Write(ref _latestFrameMessage, refreshedFrame);
                            cachedFrame = Volatile.Read(ref _latestFrameMessage);
                        }
                    }
                }
                finally { _snapshotRefreshGate.Release(); }
            }
            if (cachedFrame is not null)
                TryScheduleFrameSend(session, cachedFrame);
            while (socket.State == WebSocketState.Open && !_stop.IsCancellationRequested && IsCurrentSession(session))
            {
                var message = await ReceiveTextAsync(socket, receiveBuffer, _stop.Token);
                if (message is null) break;
                using var doc = JsonDocument.Parse(message);
                await HandleMessageAsync(session, doc.RootElement, _stop.Token);
            }
        }
        catch (OperationCanceledException) { }
        catch (WebSocketException) { }
        catch (Exception ex)
        {
            Log("client_rejected " + (actorId ?? "unauthenticated") + " " + ex.GetType().Name);
            if (socket is { State: WebSocketState.Open })
            {
                try
                {
                    if (session is not null) await SendJsonAsync(session, new { type = "error", message = ex.Message }, CancellationToken.None);
                    else await SendJsonAsync(socket, new { type = "error", message = ex.Message }, CancellationToken.None);
                }
                catch { }
            }
        }
        finally
        {
            if (sessionInstalled && actorId is not null && _actors.TryGetValue(actorId, out var actor) && session is not null)
            {
                var disconnected = false;
                var restoredPrevious = false;
                lock (_stateLock)
                {
                    if (_sessions.TryGetValue(actorId, out var active) && ReferenceEquals(active, session))
                    {
                        if (!sessionReadySent && supersededSession is { Socket.State: WebSocketState.Open })
                        {
                            _sessions[actorId] = supersededSession;
                            actor.Connected = true;
                            restoredPrevious = true;
                        }
                        else
                        {
                            _sessions.Remove(actorId);
                            actor.Connected = false;
                            disconnected = true;
                        }
                    }
                }
                if (disconnected) Log("actor_disconnected " + actorId);
                else if (restoredPrevious) Log("actor_handoff_rolled_back " + actorId);
                else Log("actor_session_superseded_exit " + actorId);
                if (!IsDisposed && IsHandleCreated) BeginInvoke(Invalidate);
            }
            socket?.Dispose();
        }
    }

    private bool IsCurrentSession(ClientSession session)
    {
        lock (_stateLock)
            return _sessions.TryGetValue(session.Actor.Config.Id, out var active) && ReferenceEquals(active, session);
    }

    private async Task CloseReplacedSessionAsync(ClientSession session)
    {
        try
        {
            await session.SendGate.WaitAsync(_stop.Token);
            try
            {
                if (session.Socket.State == WebSocketState.Open)
                    await session.Socket.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, "Actor session handed off", _stop.Token);
            }
            finally { session.SendGate.Release(); }
        }
        catch (OperationCanceledException) when (_stop.IsCancellationRequested) { }
        catch (Exception exception) { Log("actor_handoff_close_failed " + session.Actor.Config.Id + " " + exception.GetType().Name); }
    }

    private async Task HandleMessageAsync(ClientSession session, JsonElement root, CancellationToken cancellationToken)
    {
        if (!IsCurrentSession(session)) return;
        var socket = session.Socket;
        var actor = session.Actor;
        var type = root.GetProperty("type").GetString();
        var humanInputGeneration = Interlocked.Read(ref _humanInputGeneration);
        if (type == "cursor")
        {
            var point = ParsePoint(root);
            var countsAsAiActivity = !root.TryGetProperty("activity", out var activity) || activity.ValueKind != JsonValueKind.False;
            long? sampleToBrokerUs = null;
            if (root.TryGetProperty("sampledAtQpc", out var sampledAtElement) && sampledAtElement.TryGetInt64(out var sampledAtQpc)
                && root.TryGetProperty("qpcFrequency", out var frequencyElement) && frequencyElement.TryGetInt64(out var qpcFrequency)
                && qpcFrequency == Stopwatch.Frequency && sampledAtQpc > 0 && sampledAtQpc <= Stopwatch.GetTimestamp())
            {
                sampleToBrokerUs = (long)Stopwatch.GetElapsedTime(sampledAtQpc).TotalMicroseconds;
            }
            lock (_stateLock)
            {
                if (!_sessions.TryGetValue(actor.Config.Id, out var active) || !ReferenceEquals(active, session)) return;
                if (countsAsAiActivity)
                {
                    actor.Position = point;
                    actor.HasPosition = true;
                    actor.LastActivityAt = Stopwatch.GetTimestamp();
                }
                else
                {
                    _humanCursor.Position = point;
                    _humanCursor.HasPosition = true;
                }
                if (sampleToBrokerUs is long elapsedUs)
                {
                    actor.CursorSampleToBrokerUs = elapsedUs;
                    actor.CursorSampleCount++;
                }
            }
            return;
        }
        if (type == "frame_ack")
        {
            var acknowledgedSequence = root.GetProperty("sequence").GetInt64();
            if (session.PendingFrameCaptureTimes.TryRemove(acknowledgedSequence, out var acknowledgedCaptureAt))
            {
                var captureToAckUs = (long)Stopwatch.GetElapsedTime(acknowledgedCaptureAt).TotalMicroseconds;
                Interlocked.Exchange(ref session.LastAcknowledgedFrameSequence, acknowledgedSequence);
                Interlocked.Exchange(ref session.LastFrameCaptureToAckUs, captureToAckUs);
                session.FrameAckLatency.Add(captureToAckUs);
                Interlocked.Increment(ref session.FramesAcknowledged);
            }
            return;
        }
        if (type == "stop")
        {
            long cancelledGeneration;
            var cancelledPendingBatches = 0;
            var stopReason = new OperationCanceledException("Actor 已要求停止；尚未開始的批次已取消。");
            lock (_stateLock)
            {
                if (!_sessions.TryGetValue(actor.Config.Id, out var active) || !ReferenceEquals(active, session)) return;
                lock (actor.ActionLock) cancelledGeneration = Interlocked.Increment(ref actor.ActionGeneration);
                var actorQueue = _actionQueues[actor.Config.Id].Reader;
                while (actorQueue.TryRead(out var pendingBatch))
                {
                    if (pendingBatch.Completion.TrySetException(stopReason)) cancelledPendingBatches++;
                }
            }
            if (cancelledPendingBatches > 0)
                Log("action_stop_cancelled_pending actor=" + actor.Config.Id + " generation=" + cancelledGeneration + " batches=" + cancelledPendingBatches);
            await SendJsonAsync(session, new { type = "stopped", cancelledGeneration, boundary = "send_input_call", inFlightUiaMayComplete = true }, cancellationToken);
            return;
        }
        if (type == "resume")
        {
            var generation = Interlocked.Read(ref _humanInputGeneration);
            var observedSequence = root.TryGetProperty("observedFrameSequence", out var sequenceValue) ? sequenceValue.GetInt64() : -1;
            var observedGeneration = root.TryGetProperty("observedHumanInputGeneration", out var generationValue) ? generationValue.GetInt64() : -1;
            var deliveredFrame = Volatile.Read(ref session.LastDeliveredFrame);
            var lastSequence = deliveredFrame?.Sequence ?? 0;
            if (generation > 0 && (observedSequence != lastSequence || observedGeneration != deliveredFrame?.HumanInputGeneration || deliveredFrame?.HumanInputGeneration != generation || deliveredFrame?.CapturedAfterHumanInput != true))
            {
                await SendJsonAsync(session, new { type = "error", message = "resume 需要最近已送達且在真人接管後擷取的 frame sequence 與 generation。", requiredFrameSequence = lastSequence, requiredHumanInputGeneration = generation }, cancellationToken);
                return;
            }
            lock (_stateLock)
            {
                if (!_sessions.TryGetValue(actor.Config.Id, out var active) || !ReferenceEquals(active, session)) return;
                Interlocked.Exchange(ref session.HumanResumeGeneration, generation);
                Interlocked.Exchange(ref _takeoverNoticePending, 0);
            }
            await SendJsonAsync(session, new { type = "resumed", humanInputGeneration = generation, observedFrameSequence = observedSequence }, cancellationToken);
            return;
        }
        if (type == "status")
        {
            object[] status;
            lock (_stateLock) status = _actors.Values.Select(a =>
            {
                _sessions.TryGetValue(a.Config.Id, out var active);
                var frameAckLatency = active?.FrameAckLatency.Snapshot() ?? (0, (long?)null, (long?)null, (long?)null);
                var actionLatency = a.ActionLatency.Snapshot();
                return (object)new
                {
                    actor = a.Config.Id,
                    color = a.Config.Color,
                    connected = a.Connected,
                    actionGeneration = Interlocked.Read(ref a.ActionGeneration),
                    inputQueueDepth = _actionQueues[a.Config.Id].Reader.Count,
                    inputQueueCapacity = ActorActionQueueCapacity,
                    hasCursor = a.HasPosition,
                    cursorSampleToBrokerUs = a.CursorSampleCount == 0 ? (long?)null : a.CursorSampleToBrokerUs,
                    cursorSampleCount = a.CursorSampleCount,
                    humanTakeoverRequired = active is not null && Interlocked.Read(ref active.HumanResumeGeneration) != Interlocked.Read(ref _humanInputGeneration),
                    lastFrameHumanInputGeneration = active is null ? 0 : Volatile.Read(ref active.LastDeliveredFrame)?.HumanInputGeneration ?? 0,
                    lastFrameCapturedAfterHumanInput = active is not null && Volatile.Read(ref active.LastDeliveredFrame)?.CapturedAfterHumanInput == true,
                    framesSent = active is null ? 0 : Interlocked.Read(ref active.FramesSent),
                    framesSkippedBusy = active is null ? 0 : Interlocked.Read(ref active.FramesSkippedBusy),
                    framesAcknowledged = active is null ? 0 : Interlocked.Read(ref active.FramesAcknowledged),
                    pendingFrameAckCount = active is null ? 0 : active.PendingFrameCaptureTimes.Count,
                    frameAckWindowCapacity = FrameAckWindowCapacity,
                    lastAcknowledgedFrameSequence = active is null ? 0 : Interlocked.Read(ref active.LastAcknowledgedFrameSequence),
                    lastFrameCaptureToAckUs = active is null || Interlocked.Read(ref active.FramesAcknowledged) == 0
                        ? (long?)null
                        : Interlocked.Read(ref active.LastFrameCaptureToAckUs),
                    frameCaptureToAckRoundTripSampleCount = frameAckLatency.Item1,
                    frameCaptureToAckRoundTripP50Us = frameAckLatency.Item2,
                    frameCaptureToAckRoundTripP95Us = frameAckLatency.Item3,
                    frameCaptureToAckRoundTripMaxUs = frameAckLatency.Item4,
                    frameCaptureToAckRoundTripWindowCapacity = 256,
                    actionLatencySampleCount = actionLatency.Count,
                    actionBrokerLatencyP50Us = actionLatency.BrokerP50Us,
                    actionBrokerLatencyP95Us = actionLatency.BrokerP95Us,
                    actionBrokerLatencyMaxUs = actionLatency.BrokerMaxUs,
                    actionQueueWaitP50Us = actionLatency.QueueP50Us,
                    actionQueueWaitP95Us = actionLatency.QueueP95Us,
                    actionQueueWaitMaxUs = actionLatency.QueueMaxUs,
                    actionExecutorP50Us = actionLatency.ExecutorP50Us,
                    actionExecutorP95Us = actionLatency.ExecutorP95Us,
                    actionExecutorMaxUs = actionLatency.ExecutorMaxUs,
                    actionLatencyWindowCapacity = 256,
                    lastFrameSequence = active is null ? 0 : Volatile.Read(ref active.LastDeliveredFrame)?.Sequence ?? 0,
                    lastFrameCaptureAgeUs = active is null || Volatile.Read(ref active.LastDeliveredFrame)?.CapturedAt is not long capturedAt || capturedAt == 0
                        ? (long?)null
                        : (long)Stopwatch.GetElapsedTime(capturedAt).TotalMicroseconds,
                    lastFrameSendUs = active is null ? (long?)null : Interlocked.Read(ref active.LastFrameSendUs),
                    lastFrameReadyWaitUs = active is null ? (long?)null : Interlocked.Read(ref active.LastFrameReadyWaitUs)
                };
            }).ToArray();
            var currentInputActorId = Volatile.Read(ref _currentInputActorId);
            var currentInputStartedAt = Interlocked.Read(ref _currentInputStartedAt);
            await SendJsonAsync(session, new
            {
                type = "status",
                desktopAccess = DesktopAccessInfo.Capture(Bounds, Screen.AllScreens.Length, _captureWindow?.Description ?? "current_interactive_virtual_desktop"),
                inputQueueDepth = _actionQueues.Values.Sum(queue => queue.Reader.Count),
                currentInputActor = currentInputActorId,
                currentInputSequence = currentInputActorId is null ? (long?)null : Interlocked.Read(ref _currentInputSequence),
                currentInputElapsedUs = currentInputActorId is null || currentInputStartedAt == 0
                    ? (long?)null
                    : (long)Stopwatch.GetElapsedTime(currentInputStartedAt).TotalMicroseconds,
                idleGdiProbeCount = Interlocked.Read(ref _idleProbeCount),
                idleGdiProbeCopyTotalUs = Interlocked.Read(ref _idleProbeCopyUs),
                idleGdiProbeChangedFrames = Interlocked.Read(ref _idleProbeChangedFrames),
                idleGdiHeartbeatFrames = Interlocked.Read(ref _idleProbeHeartbeatFrames),
                actors = status
            }, cancellationToken);
            return;
        }
        if (type == "uia_snapshot")
        {
            var requestId = root.TryGetProperty("requestId", out var requestIdValue) ? (object?)requestIdValue.Clone() : null;
            try
            {
                var hwndText = root.GetProperty("hwnd").ToString();
                var isHexHwnd = hwndText.StartsWith("0x", StringComparison.OrdinalIgnoreCase);
                if (!long.TryParse(isHexHwnd ? hwndText[2..] : hwndText,
                        isHexHwnd ? System.Globalization.NumberStyles.HexNumber : System.Globalization.NumberStyles.Integer,
                        System.Globalization.CultureInfo.InvariantCulture, out var hwnd) || hwnd == 0)
                    throw new InvalidDataException("UIA snapshot hwnd must be a nonzero decimal integer or 0x-prefixed hexadecimal value.");
                var expectedPid = root.GetProperty("pid").GetInt32();
                if (expectedPid < 1) throw new InvalidDataException("UIA snapshot pid must be a positive integer.");
                if (_captureWindow is not null)
                {
                    ValidateCaptureWindowScope(requireForeground: false);
                    if (expectedPid != _captureWindow.ProcessId || new IntPtr(hwnd) != _captureWindow.WindowHandle)
                        throw new InvalidOperationException("Window-scoped UIA snapshots must use the bound PID and HWND.");
                }
                var maxNodes = root.TryGetProperty("maxNodes", out var maxNodesValue) ? maxNodesValue.GetInt32() : 256;
                if (maxNodes is < 1 or > 512) throw new InvalidDataException("UIA snapshot maxNodes must be in the range 1..512.");
                var snapshot = CaptureUiaSnapshot(hwnd, expectedPid, maxNodes);
                await SendJsonAsync(session, new { type = "uia_snapshot", requestId, pid = expectedPid, hwnd = $"0x{hwnd:X}", capturedUtc = DateTimeOffset.UtcNow, nodes = snapshot.Nodes, truncated = snapshot.Truncated }, cancellationToken);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
            catch (Exception exception)
            {
                await SendJsonAsync(session, new { type = "uia_snapshot_error", requestId, error = exception.GetType().Name, message = exception.Message }, cancellationToken);
            }
            return;
        }
        if (type != "actions") throw new InvalidDataException("Message type must be cursor or actions.");
        Rectangle? captureScopeBounds;
        try { captureScopeBounds = ValidateCaptureWindowScope(requireForeground: true); }
        catch (Exception exception)
        {
            await SendJsonAsync(session, new { type = "error", error = "capture_scope_rejected", message = exception.Message }, cancellationToken);
            return;
        }
        if (Interlocked.Read(ref session.HumanResumeGeneration) != humanInputGeneration)
        {
            await SendJsonAsync(session, new { type = "error", message = "真人已接管；請先重新觀察桌面，再送 resume 解除暫停。" }, cancellationToken);
            return;
        }
        var events = root.GetProperty("events");
        if (events.ValueKind != JsonValueKind.Array || events.GetArrayLength() < 1 || events.GetArrayLength() > 32)
            throw new InvalidDataException("Each action batch must contain 1 to 32 events.");
        var items = new List<QueuedEvent>(events.GetArrayLength());
        foreach (var item in events.EnumerateArray())
        {
            var actionType = item.GetProperty("type").GetString();
            switch (actionType)
            {
                case "move": items.Add(new QueuedEvent(actionType, ParsePoint(item), 0, 0)); break;
                case "click":
                    var button = item.TryGetProperty("button", out var b) ? b.GetString() : "left";
                    var buttonCode = button switch { "left" => 0, "right" => 1, "middle" => 2, _ => throw new InvalidDataException("Mouse button must be left, right, or middle.") };
                    PointF? clickPoint;
                    if (item.TryGetProperty("x", out _)) clickPoint = ParsePoint(item);
                    else lock (_stateLock) clickPoint = actor.HasPosition ? actor.Position : null;
                    items.Add(new QueuedEvent(actionType, clickPoint, buttonCode, 0));
                    break;
                case "key":
                    var vk = item.GetProperty("vk").GetInt32();
                    if (vk is < 1 or > 254) throw new InvalidDataException("Virtual key must be in the range 1..254.");
                    items.Add(new QueuedEvent(actionType, null, 0, vk));
                    break;
                case "scroll":
                    var scrollDelta = item.GetProperty("delta").GetInt32();
                    if (scrollDelta is < -1200 or > 1200 || scrollDelta == 0) throw new InvalidDataException("Scroll delta must be between -1200 and 1200 and cannot be zero.");
                    items.Add(new QueuedEvent(actionType, ParsePoint(item), 0, 0, ScrollDelta: scrollDelta));
                    break;
                case "type":
                    var text = item.GetProperty("text").GetString() ?? "";
                    if (text.Length is < 1 or > 4096 || text.Any(char.IsControl)) throw new InvalidDataException("Text input must contain 1 to 4096 non-control UTF-16 code units.");
                    items.Add(new QueuedEvent(actionType, null, 0, 0, Text: text));
                    break;
                case "drag":
                    var dragButton = item.GetProperty("button").GetString();
                    var dragButtonCode = dragButton switch { "left" => 0, "right" => 1, "middle" => 2, _ => throw new InvalidDataException("Drag button must be left, right, or middle.") };
                    var dragStart = ParsePoint(item, "startX", "startY");
                    var dragEnd = ParsePoint(item, "endX", "endY");
                    items.Add(new QueuedEvent(actionType, dragStart, dragButtonCode, 0, EndPoint: dragEnd));
                    break;
                case "uia":
                    var hwndText = item.GetProperty("hwnd").ToString();
                    if (!long.TryParse(hwndText.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? hwndText[2..] : hwndText,
                            hwndText.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? System.Globalization.NumberStyles.HexNumber : System.Globalization.NumberStyles.Integer,
                            System.Globalization.CultureInfo.InvariantCulture, out var hwnd))
                        throw new InvalidDataException("UIA hwnd must be a decimal integer or 0x-prefixed hexadecimal value.");
                    var expectedPid = item.GetProperty("pid").GetInt32();
                    if (expectedPid < 1) throw new InvalidDataException("UIA pid must be a positive integer.");
                    if (_captureWindow is not null && (expectedPid != _captureWindow.ProcessId || new IntPtr(hwnd) != _captureWindow.WindowHandle))
                        throw new InvalidDataException("Window-scoped UIA actions must use the bound PID and HWND.");
                    var elementPath = item.GetProperty("path").GetString() ?? "";
                    var expectedName = item.GetProperty("name").GetString() ?? "";
                    var uiaAction = item.GetProperty("action").GetString() ?? "";
                    if (uiaAction is not ("Invoke" or "Select" or "Toggle" or "SetValue")) throw new InvalidDataException("UIA action must be Invoke, Select, Toggle, or SetValue.");
                    var uiaValue = item.TryGetProperty("value", out var val) ? val.GetString() : null;
                    items.Add(new QueuedEvent(actionType, null, 0, 0, hwnd, expectedPid, elementPath, expectedName, uiaAction, uiaValue));
                    break;
                default: throw new InvalidDataException("Supported action types are move, click, scroll, type, drag, and key.");
            }
        }
        if (captureScopeBounds is Rectangle scopedBounds)
        {
            foreach (var item in items)
            {
                if (item.Type is not ("move" or "click" or "scroll" or "drag")) continue;
                if (!item.Point.HasValue || !scopedBounds.Contains(Point.Round(item.Point.Value))
                    || item.EndPoint is PointF endPoint && !scopedBounds.Contains(Point.Round(endPoint)))
                {
                    await SendJsonAsync(session, new { type = "error", error = "capture_scope_rejected", message = "Window-scoped pointer coordinates must remain inside the bound window." }, cancellationToken);
                    return;
                }
            }
        }
        var sequence = Interlocked.Increment(ref _sequence);
        var completion = new TaskCompletionSource<ActionTiming>(TaskCreationOptions.RunContinuationsAsynchronously);
        var submittedAt = Stopwatch.GetTimestamp();
        var actionGeneration = Interlocked.Read(ref actor.ActionGeneration);
        bool isCurrentSession;
        bool queued;
        lock (_stateLock)
        {
            isCurrentSession = _sessions.TryGetValue(actor.Config.Id, out var active) && ReferenceEquals(active, session);
            queued = isCurrentSession && _actionQueues[actor.Config.Id].Writer.TryWrite(new QueuedBatch(sequence, actor, items, completion, submittedAt, humanInputGeneration, actionGeneration));
            if (queued)
            {
                Interlocked.Exchange(ref session.HasSubmittedActions, 1);
                actor.LastActivityAt = Stopwatch.GetTimestamp();
                foreach (var ev in items)
                {
                    if (ev.Type == "move" && ev.Point.HasValue) { actor.Position = ev.Point.Value; actor.HasPosition = true; }
                    else if ((ev.Type is "click" or "scroll") && ev.Point.HasValue) { actor.Position = ev.Point.Value; actor.HasPosition = true; }
                }
            }
        }
        if (!isCurrentSession) return;
        if (!queued)
        {
            await SendJsonAsync(session, new { type = "error", sequence, message = "操作佇列已滿，請稍後重試。" }, cancellationToken);
            return;
        }
        BeginInvoke(Invalidate);
        _inputQueueSignal.Release();
        await SendJsonAsync(session, new { type = "queued", sequence }, cancellationToken);
        _ = ReportActionCompletionAsync(session, sequence, completion.Task, cancellationToken);
    }

    private async Task ReportActionCompletionAsync(ClientSession session, long sequence, Task<ActionTiming> completion, CancellationToken cancellationToken)
    {
        try
        {
            var timing = await completion.WaitAsync(cancellationToken);
            await SendJsonAsync(session, new
            {
                type = "completed",
                sequence,
                latencyMs = timing.BrokerLatencyUs / 1000,
                brokerLatencyUs = timing.BrokerLatencyUs,
                queueWaitUs = timing.QueueWaitUs,
                executorUs = timing.ExecutorUs
            }, cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { }
        catch (Exception ex)
        {
            try { await SendJsonAsync(session, new { type = "error", sequence, message = ex.Message }, cancellationToken); }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { }
            catch (WebSocketException) { }
        }
    }

    private async Task StreamDesktopFramesAsync()
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(33));
        DesktopCaptureSession? captureSession = null;
        LatestWgcFrameMailbox? encodeMailbox = null;
        Task? encodeWorker = null;

        void PublishCapturedFrame(CapturedFrame frame)
        {
            var message = CreateFrameMessage(frame);
            ClientSession[] frameClients;
            lock (_stateLock)
            {
                Volatile.Write(ref _latestFrameMessage, message);
                frameClients = _sessions.Values.ToArray();
            }
            foreach (var client in frameClients) TryScheduleFrameSend(client, message);
        }

        async Task StopWgcEncoderAsync()
        {
            if (encodeMailbox is null) return;
            encodeMailbox.Complete();
            if (encodeWorker is not null)
            {
                try { await encodeWorker; }
                catch (OperationCanceledException) when (_stop.IsCancellationRequested) { }
            }
            encodeMailbox.Dispose();
            encodeMailbox = null;
            encodeWorker = null;
        }

        async Task RunWgcEncoderAsync(LatestWgcFrameMailbox mailbox)
        {
            try
            {
                while (await mailbox.TakeAsync(_stop.Token) is { } pending)
                {
                    using (pending)
                    {
                        try
                        {
                            var encoded = await WgcMonitorCapture.EncodeSoftwareBitmapAsync(pending);
                            PublishCapturedFrame(encoded);
                        }
                        catch (Exception ex) { Log("wgc_frame_encode_failed " + ex.GetType().Name); }
                    }
                }
            }
            catch (OperationCanceledException) when (_stop.IsCancellationRequested) { }
        }

        try
        {
            while (!_stop.IsCancellationRequested)
            {
                ClientSession[] clients;
                lock (_stateLock) clients = _sessions.Values.ToArray();
                if (clients.Length == 0)
                {
                    if (captureSession is null) await timer.WaitForNextTickAsync(_stop.Token);
                    else if (captureSession.IsWindowScoped) await timer.WaitForNextTickAsync(_stop.Token);
                    else
                    {
                        var idleFrameReadyAt = await captureSession.WaitForFrameAsync(timer, _stop.Token);
                        if (!idleFrameReadyAt.HasValue) break;
                        if (idleFrameReadyAt.Value > 0)
                        {
                            try { captureSession.DiscardReadyFrames(); }
                            catch (Exception ex)
                            {
                                Log("desktop_capture_idle_drain_failed " + ex.GetType().Name);
                                captureSession.FallbackToGdi("wgc_idle_drain_failed");
                            }
                        }
                    }
                    continue;
                }
                if (captureSession is null)
                {
                    try
                    {
                        lock (_captureLock)
                        {
                            captureSession = new DesktopCaptureSession(Bounds, Log, _borderlessCaptureAllowed, _captureWindow);
                            _activeCaptureSession = captureSession;
                        }
                        if (captureSession.UsesSingleMonitorWgc && encodeMailbox is null)
                        {
                            var mailbox = new LatestWgcFrameMailbox(() => Interlocked.Increment(ref _captureRawFramesReplaced));
                            encodeMailbox = mailbox;
                            encodeWorker = Task.Run(() => RunWgcEncoderAsync(mailbox));
                            Log("wgc_frame_encode_pipeline enabled mailbox=latest-only capacity=1");
                        }
                    }
                    catch (Exception ex)
                    {
                        if (_captureWindow is not null) Interlocked.Exchange(ref _captureScopeFailed, 1);
                        Log("capture_scope_start_failed " + ex.GetType().Name + ": " + ex.Message);
                        break;
                    }
                }
                long? frameReadyAt;
                try { frameReadyAt = await captureSession.WaitForFrameAsync(timer, _stop.Token, idle: false); }
                catch (Exception ex)
                {
                    if (captureSession.IsWindowScoped) Interlocked.Exchange(ref _captureScopeFailed, 1);
                    Log("capture_scope_stopped " + ex.GetType().Name + ": " + ex.Message);
                    break;
                }
                if (!frameReadyAt.HasValue) break;
                if (frameReadyAt.Value == 0)
                {
                    if (captureSession.IsWindowScoped)
                    {
                        Interlocked.Exchange(ref _captureScopeFailed, 1);
                        Log("capture_scope_stopped reason=initial_frame_timeout fallback=disabled");
                        break;
                    }
                    await StopWgcEncoderAsync();
                    captureSession.FallbackToGdi("wgc_frame_timeout");
                    continue;
                }
                if (frameReadyAt.Value < 0)
                {
                    if (captureSession.IsWindowScoped) continue;
                    CapturedFrame? changedFrame;
                    try
                    {
                        changedFrame = captureSession.CaptureGdiIfChanged(Interlocked.Increment(ref _frameSequence));
                        Interlocked.Increment(ref _idleProbeCount);
                        Interlocked.Add(ref _idleProbeCopyUs, captureSession.LastGdiProbeCopyUs);
                        if (captureSession.LastGdiProbeChanged) Interlocked.Increment(ref _idleProbeChangedFrames);
                        if (changedFrame?.CaptureMethod == "GDI idle heartbeat") Interlocked.Increment(ref _idleProbeHeartbeatFrames);
                    }
                    catch (Exception ex)
                    {
                        Log("desktop_capture_idle_probe_failed " + ex.GetType().Name);
                        continue;
                    }
                    if (changedFrame is null) continue;
                    PublishCapturedFrame(changedFrame);
                    continue;
                }
                if (clients.All(client => client.SendGate.CurrentCount == 0))
                {
                    foreach (var client in clients) Interlocked.Increment(ref client.FramesSkippedBusy);
                    continue;
                }

                if (captureSession.UsesSingleMonitorWgc)
                {
                    try
                    {
                        var pending = await captureSession.CaptureLatestSoftwareBitmapAsync(Interlocked.Increment(ref _frameSequence), frameReadyAt.Value);
                        if (pending is not null) encodeMailbox!.Publish(pending);
                    }
                    catch (OperationCanceledException) when (_stop.IsCancellationRequested) { break; }
                    catch (Exception ex)
                    {
                        Log("desktop_capture_failed " + ex.GetType().Name);
                        await StopWgcEncoderAsync();
                        if (captureSession.IsWindowScoped)
                        {
                            Interlocked.Exchange(ref _captureScopeFailed, 1);
                            Log("capture_scope_stopped reason=window_capture_failed fallback=disabled");
                            break;
                        }
                        captureSession.FallbackToGdi("wgc_capture_failed");
                    }
                    continue;
                }

                CapturedFrame frame;
                try
                {
                    var captured = await captureSession.CaptureAsync(Interlocked.Increment(ref _frameSequence), frameReadyAt.Value);
                    if (captured is null) continue;
                    frame = captured;
                }
                catch (OperationCanceledException) when (_stop.IsCancellationRequested) { break; }
                catch (Exception ex)
                {
                    Log("desktop_capture_failed " + ex.GetType().Name);
                    if (captureSession.IsWindowScoped)
                    {
                        Interlocked.Exchange(ref _captureScopeFailed, 1);
                        Log("capture_scope_stopped reason=window_capture_failed fallback=disabled");
                        break;
                    }
                    captureSession.FallbackToGdi("wgc_capture_failed");
                    continue;
                }

                PublishCapturedFrame(frame);
            }
        }
        catch (OperationCanceledException) when (_stop.IsCancellationRequested) { }
        finally
        {
            await StopWgcEncoderAsync();
            lock (_captureLock)
            {
                if (ReferenceEquals(_activeCaptureSession, captureSession)) _activeCaptureSession = null;
                captureSession?.Dispose();
            }
        }
    }

    private sealed class PendingWgcFrame : IDisposable
    {
        public PendingWgcFrame(long sequence, DateTimeOffset capturedUtc, long capturedAt, long frameReadyWaitUs,
            long copyUs, int width, int height, SoftwareBitmap bitmap)
        {
            Sequence = sequence;
            CapturedUtc = capturedUtc;
            CapturedAt = capturedAt;
            FrameReadyWaitUs = frameReadyWaitUs;
            CopyUs = copyUs;
            Width = width;
            Height = height;
            Bitmap = bitmap;
        }

        public long Sequence { get; }
        public DateTimeOffset CapturedUtc { get; }
        public long CapturedAt { get; }
        public long FrameReadyWaitUs { get; }
        public long CopyUs { get; }
        public int Width { get; }
        public int Height { get; }
        public SoftwareBitmap Bitmap { get; }
        public void Dispose() => Bitmap.Dispose();
    }

    private sealed class LatestWgcFrameMailbox : IDisposable
    {
        private readonly object _gate = new();
        private readonly SemaphoreSlim _ready = new(0, 1);
        private readonly Action _onReplace;
        private PendingWgcFrame? _latest;
        private bool _signaled;
        private bool _completed;

        public LatestWgcFrameMailbox(Action onReplace) => _onReplace = onReplace;

        public void Publish(PendingWgcFrame frame)
        {
            PendingWgcFrame? replaced;
            lock (_gate)
            {
                if (_completed)
                {
                    frame.Dispose();
                    return;
                }
                replaced = _latest;
                _latest = frame;
                if (replaced is not null) _onReplace();
                if (!_signaled)
                {
                    _signaled = true;
                    _ready.Release();
                }
            }
            replaced?.Dispose();
        }

        public async Task<PendingWgcFrame?> TakeAsync(CancellationToken cancellationToken)
        {
            await _ready.WaitAsync(cancellationToken);
            lock (_gate)
            {
                _signaled = false;
                var frame = _latest;
                _latest = null;
                return frame;
            }
        }

        public void Complete()
        {
            PendingWgcFrame? discarded;
            lock (_gate)
            {
                if (_completed) return;
                _completed = true;
                discarded = _latest;
                _latest = null;
                if (!_signaled)
                {
                    _signaled = true;
                    _ready.Release();
                }
            }
            discarded?.Dispose();
        }

        public void Dispose()
        {
            Complete();
            _ready.Dispose();
        }
    }

    private sealed class DesktopCaptureSession : IDisposable
    {
        private readonly Rectangle _bounds;
        private readonly CaptureWindowBinding? _captureWindow;
        private Bitmap? _bitmap;
        private Graphics? _graphics;
        private MemoryStream? _output;
        private EncoderParameters? _parameters;
        private WgcMonitorCapture? _wgc;
        private WgcVirtualScreenCapture? _wgcVirtualScreen;
        private readonly Action<string> _log;
        private bool _wgcHasCapturedFrame;
        private byte[]? _lastGdiSampleHash;
        private byte[]? _currentGdiSampleHash;
        private byte[]? _gdiSampleBuffer;
        private long _lastGdiProbeFrameAt;
        public long LastGdiProbeCopyUs { get; private set; }
        public bool LastGdiProbeChanged { get; private set; }

        public DesktopCaptureSession(Rectangle bounds, Action<string> log, bool borderlessCaptureAllowed, CaptureWindowBinding? captureWindow)
        {
            _log = log;
            _captureWindow = captureWindow;
            if (captureWindow is not null)
            {
                _bounds = captureWindow.Validate();
                _wgc = new WgcMonitorCapture(captureWindow.WindowHandle, borderlessCaptureAllowed, log);
                log("capture_backend Windows.Graphics.Capture scope=" + captureWindow.Description + " fallback=disabled");
                return;
            }

            _bounds = bounds;
            var screens = Screen.AllScreens;
            if (screens.Length > 1 && screens.Aggregate(Rectangle.Empty, (current, screen) => Rectangle.Union(current, screen.Bounds)) == bounds)
            {
                try
                {
                    InitializeGdiCapture();
                    _wgcVirtualScreen = new WgcVirtualScreenCapture(screens, bounds, borderlessCaptureAllowed, log);
                    log($"capture_backend Windows.Graphics.Capture monitors={screens.Length} composition=shared-virtual-screen");
                }
                catch (Exception ex)
                {
                    _wgcVirtualScreen?.Dispose();
                    _wgcVirtualScreen = null;
                    log("wgc_unavailable_fallback " + ex);
                }
            }
            else if (screens.Length == 1 && screens[0].Bounds == bounds)
            {
                try
                {
                    _wgc = new WgcMonitorCapture(bounds, borderlessCaptureAllowed, log);
                    InitializeGdiCapture();
                    log("capture_backend Windows.Graphics.Capture monitor=single");
                }
                catch (Exception ex) { log("wgc_unavailable_fallback " + ex); }
            }

            if (_wgc is null)
            {
                InitializeGdiCapture();
                log("capture_backend GDI CopyFromScreen");
            }
        }

        public void EnableBorderlessCapture()
        {
            _wgc?.EnableBorderlessCapture();
            _wgcVirtualScreen?.EnableBorderlessCapture();
        }

        public bool UsesSingleMonitorWgc => _captureWindow is null && _wgc is not null && _wgcVirtualScreen is null;

        public async Task<PendingWgcFrame?> CaptureLatestSoftwareBitmapAsync(long sequence, long frameReadyAt)
        {
            if (!UsesSingleMonitorWgc) return null;
            var frameReadyWaitUs = Math.Max(0, (long)Stopwatch.GetElapsedTime(frameReadyAt).TotalMicroseconds);
            var frame = await _wgc!.CaptureLatestSoftwareBitmapAsync(sequence, frameReadyWaitUs);
            if (frame is not null) _wgcHasCapturedFrame = true;
            return frame;
        }

        public static CapturedFrame CaptureGdiSnapshot(Rectangle bounds, long sequence)
        {
            using var bitmap = new Bitmap(bounds.Width, bounds.Height, PixelFormat.Format24bppRgb);
            using var graphics = Graphics.FromImage(bitmap);
            using var output = new MemoryStream(1024 * 1024);
            using var parameters = new EncoderParameters(1);
            parameters.Param[0] = new EncoderParameter(System.Drawing.Imaging.Encoder.Quality, 72L);

            var capturedAt = Stopwatch.GetTimestamp();
            var capturedUtc = DateTimeOffset.UtcNow;
            var copyStartedAt = Stopwatch.GetTimestamp();
            graphics.CopyFromScreen(bounds.Left, bounds.Top, 0, 0, bounds.Size, CopyPixelOperation.SourceCopy);
            var copyUs = (long)Stopwatch.GetElapsedTime(copyStartedAt).TotalMicroseconds;

            var encodeStartedAt = Stopwatch.GetTimestamp();
            bitmap.Save(output, JpegCodec, parameters);
            var encodeUs = (long)Stopwatch.GetElapsedTime(encodeStartedAt).TotalMicroseconds;
            var bytesReadStartedAt = Stopwatch.GetTimestamp();
            var jpeg = output.ToArray();
            var encodedBytesReadUs = (long)Stopwatch.GetElapsedTime(bytesReadStartedAt).TotalMicroseconds;
            return new CapturedFrame(sequence, capturedUtc, capturedAt, 0, copyUs, encodeUs, encodedBytesReadUs, bounds.Width, bounds.Height, jpeg, "GDI CopyFromScreen connection refresh");
        }

        public async Task<CapturedFrame?> CaptureAsync(long sequence, long frameReadyAt)
        {
            var windowBoundsAtCapture = _captureWindow?.Validate();
            var readyWaitUs = (long)Stopwatch.GetElapsedTime(frameReadyAt).TotalMicroseconds;
            if (_wgcVirtualScreen is not null)
            {
                var composed = await _wgcVirtualScreen.CaptureLatestAsync(sequence, readyWaitUs, _bounds, _bitmap!, _graphics!, _output!, _parameters!);
                if (composed is not null) _wgcHasCapturedFrame = true;
                return composed;
            }
            if (_wgc is not null)
            {
                var frame = await _wgc.CaptureLatestAsync(sequence, readyWaitUs);
                if (frame is not null) _wgcHasCapturedFrame = true;
                if (frame is null || _captureWindow is null) return frame;
                var currentWindowBounds = _captureWindow.Validate();
                if (windowBoundsAtCapture != currentWindowBounds) return null;
                return frame with { OriginX = currentWindowBounds.Left, OriginY = currentWindowBounds.Top };
            }

            var capturedAt = Stopwatch.GetTimestamp();
            var capturedUtc = DateTimeOffset.UtcNow;
            var copyStartedAt = Stopwatch.GetTimestamp();
            _graphics!.CopyFromScreen(_bounds.Left, _bounds.Top, 0, 0, _bounds.Size, CopyPixelOperation.SourceCopy);
            var copyUs = (long)Stopwatch.GetElapsedTime(copyStartedAt).TotalMicroseconds;

            _output!.SetLength(0);
            var encodeStartedAt = Stopwatch.GetTimestamp();
            _bitmap!.Save(_output, JpegCodec, _parameters);
            var encodeUs = (long)Stopwatch.GetElapsedTime(encodeStartedAt).TotalMicroseconds;
            var bytesReadStartedAt = Stopwatch.GetTimestamp();
            var jpeg = _output.ToArray();
            var encodedBytesReadUs = (long)Stopwatch.GetElapsedTime(bytesReadStartedAt).TotalMicroseconds;
            return new CapturedFrame(sequence, capturedUtc, capturedAt, readyWaitUs, copyUs, encodeUs, encodedBytesReadUs, _bounds.Width, _bounds.Height, jpeg, "GDI CopyFromScreen");
        }

        public CapturedFrame? CaptureGdiIfChanged(long sequence)
        {
            if (_captureWindow is not null || (_wgc is null && _wgcVirtualScreen is null) || _bitmap is null || _graphics is null || _output is null || _parameters is null) return null;
            LastGdiProbeChanged = false;
            var capturedAt = Stopwatch.GetTimestamp();
            var capturedUtc = DateTimeOffset.UtcNow;
            var copyStartedAt = Stopwatch.GetTimestamp();
            _graphics.CopyFromScreen(_bounds.Left, _bounds.Top, 0, 0, _bounds.Size, CopyPixelOperation.SourceCopy);
            var copyUs = (long)Stopwatch.GetElapsedTime(copyStartedAt).TotalMicroseconds;
            LastGdiProbeCopyUs = copyUs;
            var bitmapData = _bitmap.LockBits(new Rectangle(0, 0, _bounds.Width, _bounds.Height), ImageLockMode.ReadOnly, PixelFormat.Format24bppRgb);
            try
            {
                var rowBytes = checked(_bounds.Width * 3);
                _gdiSampleBuffer ??= new byte[checked(rowBytes * _bounds.Height)];
                for (var row = 0; row < _bounds.Height; row++)
                    Marshal.Copy(IntPtr.Add(bitmapData.Scan0, row * bitmapData.Stride), _gdiSampleBuffer, row * rowBytes, rowBytes);
                _currentGdiSampleHash ??= new byte[32];
                SHA256.HashData(_gdiSampleBuffer.AsSpan(), _currentGdiSampleHash);
            }
            finally { _bitmap.UnlockBits(bitmapData); }

            var previousHash = _lastGdiSampleHash;
            var currentHash = _currentGdiSampleHash!;
            _lastGdiSampleHash = currentHash;
            _currentGdiSampleHash = previousHash;
            if (previousHash is null)
            {
                _lastGdiProbeFrameAt = capturedAt;
                return null;
            }
            var changed = !previousHash.AsSpan().SequenceEqual(currentHash);
            LastGdiProbeChanged = changed;
            var heartbeatDue = Stopwatch.GetElapsedTime(_lastGdiProbeFrameAt, capturedAt) >= TimeSpan.FromMilliseconds(250);
            if (!changed && !heartbeatDue) return null;
            _lastGdiProbeFrameAt = capturedAt;

            _output.SetLength(0);
            var encodeStartedAt = Stopwatch.GetTimestamp();
            _bitmap.Save(_output, JpegCodec, _parameters);
            var encodeUs = (long)Stopwatch.GetElapsedTime(encodeStartedAt).TotalMicroseconds;
            var bytesReadStartedAt = Stopwatch.GetTimestamp();
            var jpeg = _output.ToArray();
            var encodedBytesReadUs = (long)Stopwatch.GetElapsedTime(bytesReadStartedAt).TotalMicroseconds;
            var source = changed ? "GDI idle change probe" : "GDI idle heartbeat";
            return new CapturedFrame(sequence, capturedUtc, capturedAt, 0, copyUs, encodeUs, encodedBytesReadUs, _bounds.Width, _bounds.Height, jpeg, source);
        }

        public async Task<long?> WaitForFrameAsync(PeriodicTimer timer, CancellationToken cancellationToken, bool idle = true)
        {
            _captureWindow?.Validate();
            if (_wgcVirtualScreen is not null)
            {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                timeout.CancelAfter(idle
                    ? (_wgcHasCapturedFrame ? TimeSpan.FromMilliseconds(250) : TimeSpan.FromSeconds(2))
                    : (_wgcHasCapturedFrame ? TimeSpan.FromMilliseconds(500) : TimeSpan.FromSeconds(2)));
                var frameReadyAt = await _wgcVirtualScreen.WaitForFrameAsync(timeout.Token);
                return !cancellationToken.IsCancellationRequested && !frameReadyAt.HasValue
                    ? (_wgcHasCapturedFrame ? -1 : 0)
                    : frameReadyAt;
            }
            if (_wgc is not null)
            {
                if (idle)
                {
                    using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                    timeout.CancelAfter(_wgcHasCapturedFrame ? TimeSpan.FromMilliseconds(250) : TimeSpan.FromSeconds(2));
                    var idleFrameReadyAt = await _wgc.WaitForFrameAsync(timeout.Token);
                    return !cancellationToken.IsCancellationRequested && !idleFrameReadyAt.HasValue
                        ? (_wgcHasCapturedFrame ? -1 : 0)
                        : idleFrameReadyAt;
                }
                if (!_wgcHasCapturedFrame)
                {
                    using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                    timeout.CancelAfter(TimeSpan.FromSeconds(2));
                    var initialFrameReadyAt = await _wgc.WaitForFrameAsync(timeout.Token);
                    return !cancellationToken.IsCancellationRequested && !initialFrameReadyAt.HasValue
                        ? 0
                        : initialFrameReadyAt;
                }
                using var activeTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                activeTimeout.CancelAfter(TimeSpan.FromMilliseconds(500));
                var activeFrameReadyAt = await _wgc.WaitForFrameAsync(activeTimeout.Token);
                return !cancellationToken.IsCancellationRequested && !activeFrameReadyAt.HasValue
                    ? -1
                    : activeFrameReadyAt;
            }
            if (!await timer.WaitForNextTickAsync(cancellationToken)) return null;
            return Stopwatch.GetTimestamp();
        }

        public void FallbackToGdi(string reason)
        {
            if (_captureWindow is not null)
                throw new InvalidOperationException("Window-scoped capture failed; refusing full-desktop fallback.");
            if (_wgc is null && _wgcVirtualScreen is null) return;
            _wgc?.Dispose();
            _wgc = null;
            _wgcVirtualScreen?.Dispose();
            _wgcVirtualScreen = null;
            InitializeGdiCapture();
            _log($"capture_backend_fallback GDI CopyFromScreen reason={reason}");
        }

        public void DiscardReadyFrames()
        {
            _wgc?.DiscardQueuedFrames();
            _wgcVirtualScreen?.DiscardQueuedFrames();
        }

        public bool IsWindowScoped => _captureWindow is not null;

        private void InitializeGdiCapture()
        {
            _bitmap ??= new Bitmap(_bounds.Width, _bounds.Height, PixelFormat.Format24bppRgb);
            _graphics ??= Graphics.FromImage(_bitmap);
            _output ??= new MemoryStream(1024 * 1024);
            if (_parameters is null)
            {
                _parameters = new EncoderParameters(1);
                _parameters.Param[0] = new EncoderParameter(System.Drawing.Imaging.Encoder.Quality, 72L);
            }
        }

        public void Dispose()
        {
            _wgc?.Dispose();
            _wgcVirtualScreen?.Dispose();
            _parameters?.Dispose();
            _output?.Dispose();
            _graphics?.Dispose();
            _bitmap?.Dispose();
        }
    }

    private sealed class WgcMonitorCapture : IDisposable
    {
        private static readonly Guid GraphicsCaptureAccessStaticsIid = new("743ed370-06ec-5040-a58a-901f0f757095");
        private static readonly Guid GraphicsCaptureSession3Iid = new("f2cdd966-22ae-5ea1-9596-3a289344c3be");
        private static readonly Guid GraphicsCaptureItemIid = new("79C3F95B-31F7-4EC2-A464-632EF5D30760");
        private static readonly Guid GraphicsCaptureItemInteropIid = new("3628E81B-3CAC-4C60-B7F4-23CE0E0C3356");
        private static readonly Guid DxgiDeviceIid = new("54EC77FA-1377-44E6-8C32-88FD5F44C84C");
        private readonly IDirect3DDevice _device;
        private readonly GraphicsCaptureItem _item;
        private readonly Direct3D11CaptureFramePool _pool;
        private readonly GraphicsCaptureSession _session;
        private readonly Action<string> _log;
        private readonly Action<long>? _onFrameArrived;
        private int _borderlessEnabled;
        private readonly Channel<long> _frameSignals = Channel.CreateBounded<long>(new BoundedChannelOptions(1)
        {
            FullMode = BoundedChannelFullMode.DropOldest,
            SingleReader = true,
            SingleWriter = false
        });
        private readonly Windows.Foundation.TypedEventHandler<Direct3D11CaptureFramePool, object> _frameArrivedHandler;
        private SizeInt32 _size;

        public WgcMonitorCapture(Rectangle bounds, bool borderlessCaptureAllowed, Action<string> log, Action<long>? onFrameArrived = null)
        {
            _log = log;
            _onFrameArrived = onFrameArrived;
            if (!GraphicsCaptureSession.IsSupported()) throw new NotSupportedException("Windows Graphics Capture is unavailable.");
            _item = CreateMonitorItem(bounds);
            _size = _item.Size;
            _device = CreateWinRtDevice();
            _pool = Direct3D11CaptureFramePool.CreateFreeThreaded(
                _device, DirectXPixelFormat.B8G8R8A8UIntNormalized, 2, _size);
            _frameArrivedHandler = (_, _) =>
            {
                var timestamp = Stopwatch.GetTimestamp();
                _frameSignals.Writer.TryWrite(timestamp);
                _onFrameArrived?.Invoke(timestamp);
            };
            _pool.FrameArrived += _frameArrivedHandler;
            _session = _pool.CreateCaptureSession(_item);
            if (borderlessCaptureAllowed) EnableBorderlessCapture();
            _session.StartCapture();
        }

        public WgcMonitorCapture(IntPtr windowHandle, bool borderlessCaptureAllowed, Action<string> log)
        {
            _log = log;
            _onFrameArrived = null;
            if (!GraphicsCaptureSession.IsSupported()) throw new NotSupportedException("Windows Graphics Capture is unavailable.");
            _item = CreateWindowItem(windowHandle);
            _size = _item.Size;
            if (_size.Width <= 0 || _size.Height <= 0) throw new InvalidOperationException("Window-scoped capture has no visible content size.");
            _device = CreateWinRtDevice();
            _pool = Direct3D11CaptureFramePool.CreateFreeThreaded(
                _device, DirectXPixelFormat.B8G8R8A8UIntNormalized, 2, _size);
            _frameArrivedHandler = (_, _) => _frameSignals.Writer.TryWrite(Stopwatch.GetTimestamp());
            _pool.FrameArrived += _frameArrivedHandler;
            _session = _pool.CreateCaptureSession(_item);
            if (borderlessCaptureAllowed) EnableBorderlessCapture();
            _session.StartCapture();
        }

        public void EnableBorderlessCapture()
        {
            if (Interlocked.Exchange(ref _borderlessEnabled, 1) != 0) return;
            TryDisableCaptureBorder(_session, _log);
        }

        public static async Task<bool> RequestBorderlessAccessAsync(Action<string> log)
        {
            uint packageNameLength = 0;
            var packageStatus = Native.GetCurrentPackageFullName(ref packageNameLength, null);
            log($"capture_package_identity status={packageStatus} package_name_length={packageNameLength}");
            if (packageStatus == 15700)
            {
                log("capture_borderless_access_not_requested reason=unpackaged_process");
                return false;
            }

            const string runtimeClassName = "Windows.Graphics.Capture.GraphicsCaptureAccess";
            var hresult = Native.WindowsCreateString(runtimeClassName, runtimeClassName.Length, out var className);
            Marshal.ThrowExceptionForHR(hresult);
            IntPtr factoryPointer = IntPtr.Zero;
            try
            {
                var iid = GraphicsCaptureAccessStaticsIid;
                hresult = Native.RoGetActivationFactory(className, ref iid, out factoryPointer);
                Marshal.ThrowExceptionForHR(hresult);
            }
            catch (Exception exception)
            {
                log("capture_borderless_access_factory_failed " + exception.GetType().Name + ":" + exception.Message);
                return false;
            }
            finally { Native.WindowsDeleteString(className); }

            IntPtr operationPointer = IntPtr.Zero;
            try
            {
                var factory = (IGraphicsCaptureAccessStatics)Marshal.GetObjectForIUnknown(factoryPointer);
                Marshal.ThrowExceptionForHR(factory.RequestAccessAsync(0, out operationPointer));
                var operation = WinRT.MarshalInterface<Windows.Foundation.IAsyncOperation<AppCapabilityAccessStatus>>.FromAbi(operationPointer);
                var access = await operation;
                var allowed = access == AppCapabilityAccessStatus.Allowed;
                log("capture_borderless_access_result " + access);
                return allowed;
            }
            catch (Exception exception)
            {
                log("capture_borderless_access_failed " + exception.GetType().Name + ":" + exception.Message);
                return false;
            }
            finally
            {
                if (operationPointer != IntPtr.Zero) Marshal.Release(operationPointer);
                Marshal.Release(factoryPointer);
            }
        }

        private static void TryDisableCaptureBorder(GraphicsCaptureSession session, Action<string> log)
        {
            IntPtr sessionPointer = IntPtr.Zero;
            IntPtr session3Pointer = IntPtr.Zero;
            try
            {
                sessionPointer = Marshal.GetIUnknownForObject(session);
                var iid = GraphicsCaptureSession3Iid;
                var hresult = Marshal.QueryInterface(sessionPointer, ref iid, out session3Pointer);
                if (hresult < 0)
                {
                    log("capture_borderless_session_api_unavailable");
                    return;
                }
                var session3 = (IGraphicsCaptureSession3)Marshal.GetObjectForIUnknown(session3Pointer);
                Marshal.ThrowExceptionForHR(session3.SetIsBorderRequired(false));
                log("capture_borderless_session_enabled");
            }
            catch (Exception exception) { log("capture_borderless_session_failed " + exception.GetType().Name); }
            finally
            {
                if (session3Pointer != IntPtr.Zero) Marshal.Release(session3Pointer);
                if (sessionPointer != IntPtr.Zero) Marshal.Release(sessionPointer);
            }
        }

        public async Task<long?> WaitForFrameAsync(CancellationToken cancellationToken)
        {
            try
            {
                return await _frameSignals.Reader.ReadAsync(cancellationToken);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { return null; }
            catch (ChannelClosedException) { return null; }
        }

        public async Task<CapturedFrame?> CaptureLatestAsync(long sequence, long frameReadyWaitUs)
        {
            var pending = await CaptureLatestSoftwareBitmapAsync(sequence, frameReadyWaitUs);
            if (pending is null) return null;
            using (pending) return await EncodeSoftwareBitmapAsync(pending);
        }

        public async Task<PendingWgcFrame?> CaptureLatestSoftwareBitmapAsync(long sequence, long frameReadyWaitUs)
        {
            Direct3D11CaptureFrame? latest = null;
            while (true)
            {
                var next = _pool.TryGetNextFrame();
                if (next is null) break;
                latest?.Dispose();
                latest = next;
            }
            if (latest is null) return null;

            using (latest)
            {
                var size = latest.ContentSize;
                if (size.Width <= 0 || size.Height <= 0) return null;
                var relativeTime = latest.SystemRelativeTime;
                var capturedAt = relativeTime != TimeSpan.Zero
                    ? (long)(relativeTime.TotalSeconds * Stopwatch.Frequency)
                    : Stopwatch.GetTimestamp();
                var now = Stopwatch.GetTimestamp();
                if (capturedAt <= 0 || capturedAt > now) capturedAt = now;
                var capturedUtc = DateTimeOffset.UtcNow - Stopwatch.GetElapsedTime(capturedAt);
                var surfaceReadStartedAt = Stopwatch.GetTimestamp();
                var softwareBitmap = await SoftwareBitmap.CreateCopyFromSurfaceAsync(latest.Surface);
                var surfaceReadUs = (long)Stopwatch.GetElapsedTime(surfaceReadStartedAt).TotalMicroseconds;
                try
                {
                    if (size.Width != _size.Width || size.Height != _size.Height)
                    {
                        _pool.Recreate(_device, DirectXPixelFormat.B8G8R8A8UIntNormalized, 2, size);
                        _size = size;
                    }

                    return new PendingWgcFrame(sequence, capturedUtc, capturedAt, frameReadyWaitUs, surfaceReadUs,
                        size.Width, size.Height, softwareBitmap);
                }
                catch
                {
                    softwareBitmap.Dispose();
                    throw;
                }
            }
        }

        public static async Task<CapturedFrame> EncodeSoftwareBitmapAsync(PendingWgcFrame pending)
        {
            using var output = new InMemoryRandomAccessStream();
            var encodeStartedAt = Stopwatch.GetTimestamp();
            var encoder = await BitmapEncoder.CreateAsync(BitmapEncoder.JpegEncoderId, output);
            encoder.SetSoftwareBitmap(pending.Bitmap);
            await encoder.FlushAsync();

            var encodeUs = (long)Stopwatch.GetElapsedTime(encodeStartedAt).TotalMicroseconds;
            var bytesReadStartedAt = Stopwatch.GetTimestamp();
            var byteCount = checked((int)output.Size);
            output.Seek(0);
            using var reader = new DataReader(output.GetInputStreamAt(0));
            await reader.LoadAsync((uint)byteCount);
            var jpeg = new byte[byteCount];
            reader.ReadBytes(jpeg);
            var encodedBytesReadUs = (long)Stopwatch.GetElapsedTime(bytesReadStartedAt).TotalMicroseconds;
            return new CapturedFrame(pending.Sequence, pending.CapturedUtc, pending.CapturedAt,
                pending.FrameReadyWaitUs, pending.CopyUs, encodeUs, encodedBytesReadUs, pending.Width,
                pending.Height, jpeg, "Windows.Graphics.Capture");
        }

        public async Task<CapturedPixels?> CaptureLatestPixelsAsync()
        {
            Direct3D11CaptureFrame? latest = null;
            while (true)
            {
                var next = _pool.TryGetNextFrame();
                if (next is null) break;
                latest?.Dispose();
                latest = next;
            }
            if (latest is null) return null;

            using (latest)
            {
                var size = latest.ContentSize;
                if (size.Width <= 0 || size.Height <= 0) return null;
                var relativeTime = latest.SystemRelativeTime;
                var capturedAt = relativeTime != TimeSpan.Zero
                    ? (long)(relativeTime.TotalSeconds * Stopwatch.Frequency)
                    : Stopwatch.GetTimestamp();
                var now = Stopwatch.GetTimestamp();
                if (capturedAt <= 0 || capturedAt > now) capturedAt = now;

                var copyStartedAt = Stopwatch.GetTimestamp();
                using var softwareBitmap = await SoftwareBitmap.CreateCopyFromSurfaceAsync(latest.Surface);
                var buffer = new Windows.Storage.Streams.Buffer(checked((uint)((long)size.Width * size.Height * 4)));
                softwareBitmap.CopyToBuffer(buffer);
                using var reader = DataReader.FromBuffer(buffer);
                var bgra = new byte[checked((int)buffer.Length)];
                reader.ReadBytes(bgra);
                var copyUs = (long)Stopwatch.GetElapsedTime(copyStartedAt).TotalMicroseconds;

                if (size.Width != _size.Width || size.Height != _size.Height)
                {
                    _pool.Recreate(_device, DirectXPixelFormat.B8G8R8A8UIntNormalized, 2, size);
                    _size = size;
                }

                return new CapturedPixels(capturedAt, size.Width, size.Height, bgra, copyUs);
            }
        }

        public void DiscardQueuedFrames()
        {
            while (_pool.TryGetNextFrame() is { } frame) frame.Dispose();
        }

        private static GraphicsCaptureItem CreateMonitorItem(Rectangle bounds)
        {
            var center = new Native.NativePoint { X = bounds.Left + bounds.Width / 2, Y = bounds.Top + bounds.Height / 2 };
            var monitor = Native.MonitorFromPoint(center, 2);
            if (monitor == IntPtr.Zero) throw new InvalidOperationException("Could not resolve the desktop monitor.");

            var iid = GraphicsCaptureItemInteropIid;
            const string runtimeClassName = "Windows.Graphics.Capture.GraphicsCaptureItem";
            var hresult = Native.WindowsCreateString(runtimeClassName, runtimeClassName.Length, out var className);
            Marshal.ThrowExceptionForHR(hresult);
            IntPtr factoryPointer = IntPtr.Zero;
            try
            {
                hresult = Native.RoGetActivationFactory(className, ref iid, out factoryPointer);
                Marshal.ThrowExceptionForHR(hresult);
            }
            finally { Native.WindowsDeleteString(className); }

            try
            {
                var factory = (IGraphicsCaptureItemInterop)Marshal.GetObjectForIUnknown(factoryPointer);
                var itemIid = GraphicsCaptureItemIid;
                hresult = factory.CreateForMonitor(monitor, ref itemIid, out var itemPointer);
                Marshal.ThrowExceptionForHR(hresult);
                try
                {
                    return WinRT.MarshalInterface<GraphicsCaptureItem>.FromAbi(itemPointer);
                }
                finally { Marshal.Release(itemPointer); }
            }
            finally { Marshal.Release(factoryPointer); }
        }

        private static GraphicsCaptureItem CreateWindowItem(IntPtr windowHandle)
        {
            var iid = GraphicsCaptureItemInteropIid;
            const string runtimeClassName = "Windows.Graphics.Capture.GraphicsCaptureItem";
            var hresult = Native.WindowsCreateString(runtimeClassName, runtimeClassName.Length, out var className);
            Marshal.ThrowExceptionForHR(hresult);
            IntPtr factoryPointer = IntPtr.Zero;
            try
            {
                hresult = Native.RoGetActivationFactory(className, ref iid, out factoryPointer);
                Marshal.ThrowExceptionForHR(hresult);
            }
            finally { Native.WindowsDeleteString(className); }

            try
            {
                var factory = (IGraphicsCaptureItemInterop)Marshal.GetObjectForIUnknown(factoryPointer);
                var itemIid = GraphicsCaptureItemIid;
                hresult = factory.CreateForWindow(windowHandle, ref itemIid, out var itemPointer);
                Marshal.ThrowExceptionForHR(hresult);
                try { return WinRT.MarshalInterface<GraphicsCaptureItem>.FromAbi(itemPointer); }
                finally { Marshal.Release(itemPointer); }
            }
            finally { Marshal.Release(factoryPointer); }
        }

        private static IDirect3DDevice CreateWinRtDevice()
        {
            const int DriverTypeHardware = 1;
            const uint DeviceBgraSupport = 0x20;
            const uint SdkVersion = 7;
            var hresult = Native.D3D11CreateDevice(IntPtr.Zero, DriverTypeHardware, IntPtr.Zero, DeviceBgraSupport,
                IntPtr.Zero, 0, SdkVersion, out var devicePointer, out _, out var contextPointer);
            Marshal.ThrowExceptionForHR(hresult);
            try
            {
                var iid = DxgiDeviceIid;
                hresult = Marshal.QueryInterface(devicePointer, ref iid, out var dxgiPointer);
                Marshal.ThrowExceptionForHR(hresult);
                try
                {
                    hresult = Native.CreateDirect3D11DeviceFromDXGIDevice(dxgiPointer, out var winRtPointer);
                    Marshal.ThrowExceptionForHR(hresult);
                    try { return WinRT.MarshalInterface<IDirect3DDevice>.FromAbi(winRtPointer); }
                    finally { Marshal.Release(winRtPointer); }
                }
                finally { Marshal.Release(dxgiPointer); }
            }
            finally
            {
                Marshal.Release(devicePointer);
                Marshal.Release(contextPointer);
            }
        }

        public void Dispose()
        {
            _session.Dispose();
            _pool.FrameArrived -= _frameArrivedHandler;
            _frameSignals.Writer.TryComplete();
            _pool.Dispose();
            _device.Dispose();
        }

        [ComImport]
        [Guid("3628E81B-3CAC-4C60-B7F4-23CE0E0C3356")]
        [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        private interface IGraphicsCaptureItemInterop
        {
            [PreserveSig] int CreateForWindow(IntPtr window, ref Guid iid, out IntPtr item);
            [PreserveSig] int CreateForMonitor(IntPtr monitor, ref Guid iid, out IntPtr item);
        }

        [ComImport]
        [Guid("743ed370-06ec-5040-a58a-901f0f757095")]
        [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        private interface IGraphicsCaptureAccessStatics
        {
            [PreserveSig] int GetIids(out uint iidCount, out IntPtr iids);
            [PreserveSig] int GetRuntimeClassName(out IntPtr className);
            [PreserveSig] int GetTrustLevel(out int trustLevel);
            [PreserveSig] int RequestAccessAsync(int requestKind, out IntPtr operation);
        }

        [ComImport]
        [Guid("f2cdd966-22ae-5ea1-9596-3a289344c3be")]
        [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        private interface IGraphicsCaptureSession3
        {
            [PreserveSig] int GetIids(out uint iidCount, out IntPtr iids);
            [PreserveSig] int GetRuntimeClassName(out IntPtr className);
            [PreserveSig] int GetTrustLevel(out int trustLevel);
            [PreserveSig] int GetIsBorderRequired([MarshalAs(UnmanagedType.I1)] out bool value);
            [PreserveSig] int SetIsBorderRequired([MarshalAs(UnmanagedType.I1)] bool value);
        }
    }

    private sealed class WgcVirtualScreenCapture : IDisposable
    {
        private sealed class MonitorState
        {
            public required Rectangle Bounds { get; init; }
            public required WgcMonitorCapture Capture { get; init; }
            public Bitmap? Bitmap { get; set; }
            public long CapturedAt { get; set; }
        }

        private readonly List<MonitorState> _monitors = new();
        private readonly Channel<long> _frameSignals = Channel.CreateBounded<long>(new BoundedChannelOptions(1)
        {
            FullMode = BoundedChannelFullMode.DropOldest,
            SingleReader = true,
            SingleWriter = false
        });

        public WgcVirtualScreenCapture(Screen[] screens, Rectangle virtualBounds, bool borderlessCaptureAllowed, Action<string> log)
        {
            if (screens.Length < 2) throw new ArgumentException("Virtual-screen WGC requires multiple monitors.", nameof(screens));
            try
            {
                foreach (var screen in screens)
                {
                    var capture = new WgcMonitorCapture(screen.Bounds, borderlessCaptureAllowed, log,
                        timestamp => _frameSignals.Writer.TryWrite(timestamp));
                    _monitors.Add(new MonitorState { Bounds = screen.Bounds, Capture = capture });
                }
            }
            catch
            {
                Dispose();
                throw;
            }
        }

        public async Task<long?> WaitForFrameAsync(CancellationToken cancellationToken)
        {
            try { return await _frameSignals.Reader.ReadAsync(cancellationToken); }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { return null; }
            catch (ChannelClosedException) { return null; }
        }

        public async Task<CapturedFrame?> CaptureLatestAsync(long sequence, long frameReadyWaitUs, Rectangle bounds,
            Bitmap canvas, Graphics graphics, MemoryStream output, EncoderParameters parameters)
        {
            var initialDeadline = Stopwatch.GetTimestamp() + (long)(2 * Stopwatch.Frequency);
            long copyUs = 0;
            while (true)
            {
                var updated = false;
                foreach (var monitor in _monitors)
                {
                    var pixels = await monitor.Capture.CaptureLatestPixelsAsync();
                    if (pixels is null) continue;
                    UpdateMonitorBitmap(monitor, pixels);
                    monitor.CapturedAt = pixels.CapturedAt;
                    copyUs += pixels.CopyUs;
                    updated = true;
                }

                if (_monitors.All(monitor => monitor.Bitmap is not null))
                {
                    if (!updated) return null;
                    break;
                }
                var remainingTicks = initialDeadline - Stopwatch.GetTimestamp();
                if (remainingTicks <= 0) throw new TimeoutException("WGC did not provide an initial frame for every display.");
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(Math.Max(0.001, (double)remainingTicks / Stopwatch.Frequency)));
                var readyAt = await WaitForFrameAsync(timeout.Token);
                if (!readyAt.HasValue) throw new TimeoutException("WGC did not provide an initial frame for every display.");
            }

            graphics.Clear(Color.Black);
            foreach (var monitor in _monitors)
            {
                var destination = new Rectangle(monitor.Bounds.Left - bounds.Left, monitor.Bounds.Top - bounds.Top,
                    monitor.Bounds.Width, monitor.Bounds.Height);
                graphics.DrawImage(monitor.Bitmap!, destination);
            }

            var capturedAt = _monitors.Min(monitor => monitor.CapturedAt);
            var now = Stopwatch.GetTimestamp();
            if (capturedAt <= 0 || capturedAt > now) capturedAt = now;
            var capturedUtc = DateTimeOffset.UtcNow - Stopwatch.GetElapsedTime(capturedAt);
            output.SetLength(0);
            var encodeStartedAt = Stopwatch.GetTimestamp();
            canvas.Save(output, JpegCodec, parameters);
            var encodeUs = (long)Stopwatch.GetElapsedTime(encodeStartedAt).TotalMicroseconds;
            var bytesReadStartedAt = Stopwatch.GetTimestamp();
            var jpeg = output.ToArray();
            var encodedBytesReadUs = (long)Stopwatch.GetElapsedTime(bytesReadStartedAt).TotalMicroseconds;
            return new CapturedFrame(sequence, capturedUtc, capturedAt, frameReadyWaitUs, copyUs, encodeUs,
                encodedBytesReadUs, bounds.Width, bounds.Height, jpeg, $"Windows.Graphics.Capture monitors={_monitors.Count}");
        }

        private static void UpdateMonitorBitmap(MonitorState monitor, CapturedPixels pixels)
        {
            if (monitor.Bitmap is null || monitor.Bitmap.Width != pixels.Width || monitor.Bitmap.Height != pixels.Height)
            {
                monitor.Bitmap?.Dispose();
                monitor.Bitmap = new Bitmap(pixels.Width, pixels.Height, PixelFormat.Format32bppArgb);
            }
            var rectangle = new Rectangle(0, 0, pixels.Width, pixels.Height);
            var data = monitor.Bitmap.LockBits(rectangle, ImageLockMode.WriteOnly, PixelFormat.Format32bppArgb);
            try
            {
                var rowBytes = checked(pixels.Width * 4);
                for (var row = 0; row < pixels.Height; row++)
                    Marshal.Copy(pixels.Bgra, row * rowBytes, IntPtr.Add(data.Scan0, row * data.Stride), rowBytes);
            }
            finally { monitor.Bitmap.UnlockBits(data); }
        }

        public void EnableBorderlessCapture()
        {
            foreach (var monitor in _monitors) monitor.Capture.EnableBorderlessCapture();
        }

        public void DiscardQueuedFrames()
        {
            while (_frameSignals.Reader.TryRead(out _)) { }
            foreach (var monitor in _monitors) monitor.Capture.DiscardQueuedFrames();
        }

        public void Dispose()
        {
            _frameSignals.Writer.TryComplete();
            foreach (var monitor in _monitors)
            {
                monitor.Capture.Dispose();
                monitor.Bitmap?.Dispose();
            }
            _monitors.Clear();
        }
    }

    private void TryScheduleFrameSend(ClientSession session, CachedFrameMessage frame)
    {
        if (frame.Sequence <= Interlocked.Read(ref session.LastScheduledFrameSequence)) return;
        if (!session.SendGate.Wait(0))
        {
            Interlocked.Increment(ref session.FramesSkippedBusy);
            return;
        }
        Interlocked.Exchange(ref session.LastScheduledFrameSequence, frame.Sequence);
        _ = SendFrameAsync(session, frame);
    }

    private void TryScheduleLatestFrame(ClientSession session)
    {
        var latest = Volatile.Read(ref _latestFrameMessage);
        if (latest is null || latest.Sequence <= Interlocked.Read(ref session.LastScheduledFrameSequence) || GetFrameAgeUs(latest) > MaxCachedFrameAgeUs) return;
        TryScheduleFrameSend(session, latest);
    }

    private long GetFrameAgeUs(CachedFrameMessage frame)
        => Math.Max(0, (long)Stopwatch.GetElapsedTime(frame.CapturedAt).TotalMicroseconds);

    private CachedFrameMessage CreateFrameMessage(CapturedFrame frame)
    {
        _captureFrameReadyWaitUs.Add(frame.FrameReadyWaitUs);
        _captureSurfaceCopyUs.Add(frame.CopyUs);
        _captureJpegEncodeUs.Add(frame.EncodeUs);
        _captureEncodedBytesReadUs.Add(frame.EncodedBytesReadUs);
        var frameHumanGeneration = CurrentHumanInputGeneration();
        var capturedAfterHumanInput = WasCapturedAfterHumanInput(frame.CapturedAt);
        var header = JsonSerializer.SerializeToUtf8Bytes(new
        {
            type = "frame",
            protocolVersion = OperatorFrameProtocol.Version,
            sequence = frame.Sequence,
            capturedUtc = frame.CapturedUtc,
            captureTimestampQpcTicks = frame.CapturedAt,
            captureTimestampFrequency = Stopwatch.Frequency,
            width = frame.Width,
            height = frame.Height,
            originX = frame.OriginX ?? Bounds.Left,
            originY = frame.OriginY ?? Bounds.Top,
            format = "jpeg",
            captureMethod = frame.CaptureMethod,
            humanInputGeneration = frameHumanGeneration,
            capturedAfterHumanInput = capturedAfterHumanInput,
            frameReadyWaitUs = frame.FrameReadyWaitUs,
            screenCopyMs = frame.CopyUs / 1000,
            screenCopyUs = frame.CopyUs,
            jpegEncodeMs = frame.EncodeUs / 1000,
            jpegEncodeUs = frame.EncodeUs,
            encodedBytesReadUs = frame.EncodedBytesReadUs,
            totalCaptureEncodeMs = (long)Stopwatch.GetElapsedTime(frame.CapturedAt).TotalMilliseconds
        });
        var headerPrefix = new byte[sizeof(int) + header.Length];
        BinaryPrimitives.WriteInt32BigEndian(headerPrefix.AsSpan(0, sizeof(int)), header.Length);
        header.CopyTo(headerPrefix.AsSpan(sizeof(int)));
        return new CachedFrameMessage(headerPrefix, frame.Jpeg, frame.Sequence, frame.CapturedAt, frame.FrameReadyWaitUs, frameHumanGeneration, capturedAfterHumanInput);
    }

    private async Task SendFrameAsync(ClientSession session, CachedFrameMessage frame)
    {
        var delivered = false;
        try
        {
            if (session.Socket.State == WebSocketState.Open)
            {
                var sendStartedAt = Stopwatch.GetTimestamp();
                session.PendingFrameCaptureTimes[frame.Sequence] = frame.CapturedAt;
                session.PendingFrameSequences.Enqueue(frame.Sequence);
                while (session.PendingFrameSequences.Count > FrameAckWindowCapacity && session.PendingFrameSequences.TryDequeue(out var staleSequence))
                    session.PendingFrameCaptureTimes.TryRemove(staleSequence, out _);
                await session.Socket.SendAsync(frame.HeaderPrefix, WebSocketMessageType.Binary, false, _stop.Token);
                await session.Socket.SendAsync(frame.Jpeg, WebSocketMessageType.Binary, true, _stop.Token);
                var sendUs = (long)Stopwatch.GetElapsedTime(sendStartedAt).TotalMicroseconds;
                Interlocked.Exchange(ref session.LastFrameSendUs, sendUs);
                session.FrameSendLatency.Add(sendUs);
                Volatile.Write(ref session.LastDeliveredFrame, new DeliveredFrameStamp(frame.Sequence, frame.HumanInputGeneration, frame.CapturedAfterHumanInput, frame.CapturedAt));
                Interlocked.Exchange(ref session.LastFrameReadyWaitUs, frame.FrameReadyWaitUs);
                Interlocked.Increment(ref session.FramesSent);
                delivered = true;
            }
        }
        catch (OperationCanceledException) when (_stop.IsCancellationRequested) { session.PendingFrameCaptureTimes.TryRemove(frame.Sequence, out _); }
        catch (WebSocketException) { session.PendingFrameCaptureTimes.TryRemove(frame.Sequence, out _); }
        catch (Exception ex) { session.PendingFrameCaptureTimes.TryRemove(frame.Sequence, out _); Log("frame_send_failed actor=" + session.Actor.Config.Id + " " + ex.GetType().Name); }
        finally
        {
            session.SendGate.Release();
            if (delivered) TryScheduleLatestFrame(session);
        }
    }

    private async Task ProcessInputQueueAsync()
    {
        var nextActorIndex = 0;
        var input = new List<Native.NativeInput>(96);
        var inputInteropBuffer = new Native.NativeInput[96];
        try
        {
            while (!_stop.IsCancellationRequested)
            {
                await _inputQueueSignal.WaitAsync(_stop.Token);
                QueuedBatch? batch = null;
                for (var offset = 0; offset < _inputActors.Length; offset++)
                {
                    var actorIndex = (nextActorIndex + offset) % _inputActors.Length;
                    if (!_actionQueues[_inputActors[actorIndex].Config.Id].Reader.TryRead(out batch)) continue;
                    nextActorIndex = (actorIndex + 1) % _inputActors.Length;
                    break;
                }
                if (batch is null) continue;
                var executorStartedAt = Stopwatch.GetTimestamp();
                Interlocked.Exchange(ref _currentInputSequence, batch.Sequence);
                Interlocked.Exchange(ref _currentInputStartedAt, executorStartedAt);
                Volatile.Write(ref _currentInputActorId, batch.Actor.Config.Id);
                input.Clear();
                try
                {
                    PointF? cursor = null;
                    lock (_stateLock) if (batch.Actor.HasPosition) cursor = batch.Actor.Position;
                    foreach (var ev in batch.Events)
                    {
                        ThrowIfHumanPreempted(batch);
                        ThrowIfActorStopped(batch);
                        var currentScopeBounds = ValidateCaptureWindowScope(requireForeground: true);
                        if (currentScopeBounds is Rectangle scopedBounds && ev.Type is "move" or "click" or "scroll" or "drag"
                            && (!ev.Point.HasValue || !scopedBounds.Contains(Point.Round(ev.Point.Value))
                                || ev.EndPoint is PointF endPoint && !scopedBounds.Contains(Point.Round(endPoint))))
                            throw new InvalidOperationException("Window-scoped pointer coordinates must remain inside the bound window.");
                        switch (ev.Type)
                        {
                            case "move":
                                cursor = ev.Point;
                                AddMove(input, cursor!.Value);
                                break;
                            case "click":
                                if (ev.Point.HasValue) cursor = ev.Point.Value;
                                if (!cursor.HasValue) throw new InvalidOperationException("Send a cursor update or coordinates before clicking.");
                                AddMove(input, cursor.Value);
                                AddClick(input, ev.Button);
                                break;
                            case "scroll":
                                cursor = ev.Point ?? throw new InvalidOperationException("Scroll requires desktop coordinates.");
                                AddMove(input, cursor.Value);
                                AddScroll(input, ev.ScrollDelta);
                                break;
                            case "type":
                                foreach (var codeUnit in ev.Text ?? throw new InvalidDataException("Text input is missing."))
                                {
                                    ThrowIfHumanPreempted(batch);
                                    ThrowIfActorStopped(batch);
                                    if (input.Count + 2 > inputInteropBuffer.Length)
                                        SubmitActorInput(batch, input, inputInteropBuffer);
                                    input.Add(Native.NativeInput.Unicode(codeUnit, 0));
                                    input.Add(Native.NativeInput.Unicode(codeUnit, Native.KeyUp));
                                }
                                break;
                            case "drag":
                                await ExecuteDragAsync(batch, ev, input, inputInteropBuffer);
                                cursor = ev.EndPoint;
                                break;
                            case "key": AddKey(input, ev.Key); break;
                            case "uia":
                                SubmitActorInput(batch, input, inputInteropBuffer);
                                BeginActorUia(batch);
                                ExecuteUia(ev);
                                break;
                        }
                    }
                    ThrowIfHumanPreempted(batch);
                    ThrowIfActorStopped(batch);
                    SubmitActorInput(batch, input, inputInteropBuffer);
                    if (cursor.HasValue)
                    {
                        lock (_stateLock) { batch.Actor.Position = cursor.Value; batch.Actor.HasPosition = true; }
                    }
                    var completedAt = Stopwatch.GetTimestamp();
                    var timing = new ActionTiming(
                        (long)Stopwatch.GetElapsedTime(batch.SubmittedAt, completedAt).TotalMicroseconds,
                        (long)Stopwatch.GetElapsedTime(batch.SubmittedAt, executorStartedAt).TotalMicroseconds,
                        (long)Stopwatch.GetElapsedTime(executorStartedAt, completedAt).TotalMicroseconds);
                    batch.Actor.ActionLatency.Add(timing.BrokerLatencyUs, timing.QueueWaitUs, timing.ExecutorUs);
                    batch.Completion.TrySetResult(timing);
                    var slowBatchProfile = "";
                    if (timing.QueueWaitUs >= 10_000 || timing.ExecutorUs >= 10_000)
                    {
                        var eventTypes = string.Join(",", batch.Events
                            .GroupBy(item => item.Type, StringComparer.Ordinal)
                            .OrderBy(group => group.Key, StringComparer.Ordinal)
                            .Select(group => group.Key + ":" + group.Count()));
                        var textCodeUnits = batch.Events
                            .Where(item => item.Type == "type")
                            .Sum(item => item.Text?.Length ?? 0);
                        slowBatchProfile = " eventTypes=" + eventTypes + " typeCodeUnits=" + textCodeUnits;
                    }
                    Log("action_completed seq=" + batch.Sequence + " actor=" + batch.Actor.Config.Id + " events=" + batch.Events.Count
                        + " queueWaitUs=" + timing.QueueWaitUs + " executorUs=" + timing.ExecutorUs + slowBatchProfile);
                    BeginInvoke(Invalidate);
                }
                catch (Exception ex)
                {
                    batch.Completion.TrySetException(ex);
                    Log("action_failed seq=" + batch.Sequence + " actor=" + batch.Actor.Config.Id + " " + ex.GetType().Name);
                }
                finally
                {
                    Volatile.Write(ref _currentInputActorId, null);
                    Interlocked.Exchange(ref _currentInputSequence, 0);
                    Interlocked.Exchange(ref _currentInputStartedAt, 0);
                }
            }
        }
        catch (OperationCanceledException) { }
    }

    private void ThrowIfHumanPreempted(QueuedBatch batch)
    {
        if (batch.HumanInputGeneration != Interlocked.Read(ref _humanInputGeneration))
            throw new OperationCanceledException("真人輸入已接管，AI 批次已停止。");
    }

    private Rectangle? ValidateCaptureWindowScope(bool requireForeground)
    {
        if (_captureWindow is null) return null;
        if (Volatile.Read(ref _captureScopeFailed) != 0)
            throw new InvalidOperationException("Window-scoped capture has failed; actions are disabled until the operator restarts.");
        Rectangle bounds;
        try { bounds = _captureWindow.Validate(); }
        catch (Exception exception)
        {
            Interlocked.Exchange(ref _captureScopeFailed, 1);
            throw new InvalidOperationException("Bound capture window is no longer valid; scoped actions are disabled.", exception);
        }
        if (!requireForeground) return bounds;
        var foreground = Native.GetForegroundWindow();
        if (foreground == IntPtr.Zero) throw new InvalidOperationException("The bound app is not the foreground window.");
        Native.GetWindowThreadProcessId(foreground, out var foregroundPid);
        if (foregroundPid != _captureWindow.ProcessId)
            throw new InvalidOperationException("Window-scoped actions require the bound app to remain in the foreground.");
        return bounds;
    }

    private static void ThrowIfActorStopped(QueuedBatch batch)
    {
        if (batch.ActionGeneration != Interlocked.Read(ref batch.Actor.ActionGeneration))
            throw new OperationCanceledException("Actor 已要求停止；尚未提交的事件已取消。");
    }

    private void SubmitActorInput(QueuedBatch batch, List<Native.NativeInput> input, Native.NativeInput[] inputInteropBuffer)
    {
        lock (batch.Actor.ActionLock)
        {
            ThrowIfHumanPreempted(batch);
            ThrowIfActorStopped(batch);
            ValidateCaptureWindowScope(requireForeground: true);
            SubmitInput(input, inputInteropBuffer);
        }
    }

    private void BeginActorUia(QueuedBatch batch)
    {
        lock (batch.Actor.ActionLock)
        {
            ThrowIfHumanPreempted(batch);
            ThrowIfActorStopped(batch);
            ValidateCaptureWindowScope(requireForeground: true);
        }
    }

    private void RegisterHumanInput()
    {
        Interlocked.Exchange(ref _lastHumanInputAt, Stopwatch.GetTimestamp());
        if (Interlocked.Exchange(ref _takeoverNoticePending, 1) != 0) return;
        var generation = Interlocked.Increment(ref _humanInputGeneration);
        ClientSession[] sessions;
        lock (_stateLock) sessions = _sessions.Values.ToArray();
        _ = NotifyHumanTakeoverAsync(sessions, generation);
    }

    private long CurrentHumanInputGeneration() => Interlocked.Read(ref _humanInputGeneration);

    private bool WasCapturedAfterHumanInput(long capturedAt)
    {
        var lastHumanInputAt = Interlocked.Read(ref _lastHumanInputAt);
        return lastHumanInputAt == 0 || capturedAt >= lastHumanInputAt;
    }

    private async Task NotifyHumanTakeoverAsync(ClientSession[] sessions, long generation)
    {
        await Task.WhenAll(sessions.Select(async session =>
        {
            try { await SendJsonAsync(session, new { type = "human_takeover", humanInputGeneration = generation, actionsPaused = true }, _stop.Token); }
            catch (OperationCanceledException) when (_stop.IsCancellationRequested) { }
            catch (Exception ex) { Log("takeover_notice_failed actor=" + session.Actor.Config.Id + " " + ex.GetType().Name); }
        }));
    }

    private PointF ParsePoint(JsonElement root)
    {
        var x = root.GetProperty("x").GetSingle();
        var y = root.GetProperty("y").GetSingle();
        if (!float.IsFinite(x) || !float.IsFinite(y) || x < Bounds.Left || x > Bounds.Right || y < Bounds.Top || y > Bounds.Bottom)
            throw new InvalidDataException("Coordinates must be physical screen pixels inside the virtual desktop bounds.");
        return new PointF(x, y);
    }

    private PointF ParsePoint(JsonElement root, string xName, string yName)
    {
        var x = root.GetProperty(xName).GetSingle();
        var y = root.GetProperty(yName).GetSingle();
        if (!float.IsFinite(x) || !float.IsFinite(y) || x < Bounds.Left || x > Bounds.Right || y < Bounds.Top || y > Bounds.Bottom)
            throw new InvalidDataException("Coordinates must be physical screen pixels inside the virtual desktop bounds.");
        return new PointF(x, y);
    }

    private void ExecuteUia(QueuedEvent ev)
    {
        if (ev.Path is null || ev.ExpectedName is null || ev.UiAction is null) throw new InvalidDataException("UIA event is incomplete.");
        if (!ev.Path.StartsWith("0", StringComparison.Ordinal) || ev.Path.Split('.').Any(s => !int.TryParse(s, out _)))
            throw new InvalidDataException("UIA path must be a dot-separated RawView child-index path such as 0.5.4.");
        var root = AutomationElement.FromHandle((IntPtr)ev.Hwnd);
        if (root is null) throw new InvalidOperationException("Windows UIA cannot open the target HWND.");
        if (root.Current.ProcessId != ev.ExpectedPid) throw new InvalidOperationException("UIA HWND does not belong to the supplied PID.");
        var element = root;
        foreach (var part in ev.Path.Split('.').Skip(1))
        {
            var index = int.Parse(part, System.Globalization.CultureInfo.InvariantCulture);
            var child = TreeWalker.RawViewWalker.GetFirstChild(element);
            for (var i = 0; i < index && child is not null; i++) child = TreeWalker.RawViewWalker.GetNextSibling(child);
            element = child ?? throw new InvalidOperationException("UIA RawView path no longer exists; take a fresh snapshot.");
        }
        var current = element.Current;
        if (current.ProcessId != ev.ExpectedPid || !string.Equals(current.Name, ev.ExpectedName, StringComparison.Ordinal))
            throw new InvalidOperationException("UIA target identity changed; expected name and live path do not match.");
        if (!current.IsEnabled || current.IsOffscreen) throw new InvalidOperationException("UIA target is disabled or offscreen.");
        switch (ev.UiAction)
        {
            case "Invoke": ((InvokePattern)element.GetCurrentPattern(InvokePattern.Pattern)).Invoke(); break;
            case "Select": ((SelectionItemPattern)element.GetCurrentPattern(SelectionItemPattern.Pattern)).Select(); break;
            case "Toggle": ((TogglePattern)element.GetCurrentPattern(TogglePattern.Pattern)).Toggle(); break;
            case "SetValue":
                var value = (ValuePattern)element.GetCurrentPattern(ValuePattern.Pattern);
                if (value.Current.IsReadOnly) throw new InvalidOperationException("UIA value is read-only.");
                value.SetValue(ev.Value ?? "");
                break;
        }
    }

    private static UiaSnapshot CaptureUiaSnapshot(long hwnd, int expectedPid, int maxNodes)
    {
        var root = AutomationElement.FromHandle((IntPtr)hwnd)
            ?? throw new InvalidOperationException("Windows UIA cannot open the target HWND.");
        if (root.Current.ProcessId != expectedPid)
            throw new InvalidOperationException("UIA HWND does not belong to the supplied PID.");

        var nodes = new List<object>(Math.Min(maxNodes, 512));
        var stack = new Stack<(AutomationElement Element, string Path)>();
        stack.Push((root, "0"));
        var walker = TreeWalker.RawViewWalker;
        var visited = 0;
        var truncated = false;
        while (stack.Count > 0 && visited < maxNodes)
        {
            var (element, path) = stack.Pop();
            visited++;
            var current = element.Current;
            if (current.ProcessId == expectedPid)
            {
                var rect = current.BoundingRectangle;
                nodes.Add(new
                {
                    path,
                    name = LimitUiaText(current.Name),
                    automationId = LimitUiaText(current.AutomationId),
                    controlType = current.ControlType.ProgrammaticName,
                    enabled = current.IsEnabled,
                    offscreen = current.IsOffscreen,
                    bounds = double.IsFinite(rect.X) && double.IsFinite(rect.Y) && double.IsFinite(rect.Width) && double.IsFinite(rect.Height)
                        ? new[] { rect.X, rect.Y, rect.Width, rect.Height }
                        : null
                });
            }

            var children = new List<AutomationElement>();
            var child = walker.GetFirstChild(element);
            var childLimit = maxNodes - visited + 1;
            while (child is not null && children.Count < childLimit)
            {
                children.Add(child);
                child = walker.GetNextSibling(child);
            }
            if (child is not null) truncated = true;
            for (var index = children.Count - 1; index >= 0; index--)
                stack.Push((children[index], $"{path}.{index}"));
        }
        return new UiaSnapshot(nodes, truncated || stack.Count > 0);
    }

    private static string LimitUiaText(string value) => value.Length <= 512 ? value : value[..512];

    private sealed record UiaSnapshot(List<object> Nodes, bool Truncated);

    private void AddMove(List<Native.NativeInput> input, PointF p)
    {
        var x = (uint)Math.Clamp(Math.Round((p.X - Bounds.Left) * 65535.0 / Math.Max(1, Bounds.Width - 1)), 0, 65535);
        var y = (uint)Math.Clamp(Math.Round((p.Y - Bounds.Top) * 65535.0 / Math.Max(1, Bounds.Height - 1)), 0, 65535);
        input.Add(Native.NativeInput.Mouse(x, y, Native.MouseMove | Native.MouseAbsolute | Native.MouseVirtualDesk));
    }

    private static void AddClick(List<Native.NativeInput> input, int button)
    {
        var (down, up) = button switch
        {
            0 => (Native.LeftDown, Native.LeftUp),
            1 => (Native.RightDown, Native.RightUp),
            _ => (Native.MiddleDown, Native.MiddleUp)
        };
        input.Add(Native.NativeInput.Mouse(0, 0, down));
        input.Add(Native.NativeInput.Mouse(0, 0, up));
    }

    private static void AddScroll(List<Native.NativeInput> input, int delta)
        => input.Add(Native.NativeInput.Mouse(0, 0, Native.Wheel, unchecked((uint)delta)));

    private async Task ExecuteDragAsync(QueuedBatch batch, QueuedEvent ev, List<Native.NativeInput> input, Native.NativeInput[] inputInteropBuffer)
    {
        if (ev.Point is not { } start || ev.EndPoint is not { } end) throw new InvalidDataException("Drag coordinates are incomplete.");
        var (buttonDown, buttonUp) = ev.Button switch
        {
            0 => (Native.LeftDown, Native.LeftUp),
            1 => (Native.RightDown, Native.RightUp),
            2 => (Native.MiddleDown, Native.MiddleUp),
            _ => throw new InvalidDataException("Drag mouse button is invalid.")
        };
        var buttonHeld = false;
        try
        {
            input.Clear();
            AddMove(input, start);
            input.Add(Native.NativeInput.Mouse(0, 0, buttonDown));
            input.CopyTo(inputInteropBuffer, 0);
            var sent = Native.SendInput((uint)input.Count, inputInteropBuffer, Marshal.SizeOf<Native.NativeInput>());
            buttonHeld = sent == input.Count;
            if (!buttonHeld) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "Windows did not accept the drag start events.");
            lock (_stateLock) { batch.Actor.Position = start; batch.Actor.HasPosition = true; }
            BeginInvoke(Invalidate);
            input.Clear();

            const int moveSteps = 8;
            for (var step = 1; step <= moveSteps; step++)
            {
                ThrowIfHumanPreempted(batch);
                ThrowIfActorStopped(batch);
                await Task.Delay(TimeSpan.FromMilliseconds(8), _stop.Token);
                var fraction = (float)step / moveSteps;
                var point = new PointF(start.X + (end.X - start.X) * fraction, start.Y + (end.Y - start.Y) * fraction);
                AddMove(input, point);
                SubmitActorInput(batch, input, inputInteropBuffer);
                lock (_stateLock) { batch.Actor.Position = point; batch.Actor.HasPosition = true; }
                BeginInvoke(Invalidate);
            }
        }
        finally
        {
            if (buttonHeld)
            {
                inputInteropBuffer[0] = Native.NativeInput.Mouse(0, 0, buttonUp);
                var released = Native.SendInput(1, inputInteropBuffer, Marshal.SizeOf<Native.NativeInput>());
                if (released != 1) Log("drag_release_failed actor=" + batch.Actor.Config.Id + " sequence=" + batch.Sequence);
                input.Clear();
            }
        }
    }

    private static void AddKey(List<Native.NativeInput> input, int vk)
    {
        input.Add(Native.NativeInput.Key((ushort)vk, 0));
        input.Add(Native.NativeInput.Key((ushort)vk, Native.KeyUp));
    }

    private static void SubmitInput(List<Native.NativeInput> input, Native.NativeInput[] inputInteropBuffer)
    {
        if (input.Count == 0) return;
        var count = input.Count;
        input.CopyTo(inputInteropBuffer, 0);
        if (Native.SendInput((uint)count, inputInteropBuffer, Marshal.SizeOf<Native.NativeInput>()) != count)
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "Windows rejected part of this input batch (including possible UIPI protection).");
        input.Clear();
    }

    private void ShowStatus()
    {
        string text;
        lock (_stateLock) text = string.Join(Environment.NewLine, _actors.Values.Select(a => $"{a.Config.Id}: {(a.Connected ? "連線中" : "等待連線")}  {a.Config.Color}"));
        MessageBox.Show($"操作層已啟動。動作佇列持續處理，OS 輸入事件不加人工間隔。\n\n{text}\n\n設定檔：{_configPath}", "多 AI 操作層狀態", MessageBoxButtons.OK, MessageBoxIcon.Information);
    }

    private void OpenConfig() => OpenPath(_configPath);
    private void OpenLog() => OpenPath(_logPath);

    private static void OpenPath(string path)
    {
        try { System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("notepad.exe", $"\"{path}\"") { UseShellExecute = true }); }
        catch (Exception ex) { MessageBox.Show(ex.Message, "開啟檔案失敗"); }
    }

    private void StopServices()
    {
        if (_stopping) return;
        _stopping = true;
        if (_systemCursorManaged && Native.SystemParametersInfo(Native.SpiSetCursors, 0, IntPtr.Zero, 0))
            Log("toolkit_system_cursor restored_configured_scheme reason=operator_shutdown");
        _stop.Cancel();
        _paintTimer.Stop();
        _tray.Visible = false;
        _tray.Dispose();
        _listener.Close();
        foreach (var hook in _zOrderHooks) Native.UnhookWinEvent(hook);
        if (_mouseHook != IntPtr.Zero) Native.UnhookWindowsHookEx(_mouseHook);
        if (_keyboardHook != IntPtr.Zero) Native.UnhookWindowsHookEx(_keyboardHook);
        _stop.Dispose();
    }

    private void InstallHumanInputHooks()
    {
        InstallWindowShowDiagnostics();
        _mouseHookProc = (code, message, data) =>
        {
            if (code >= 0)
            {
                var info = Marshal.PtrToStructure<Native.LowLevelMouseInfo>(data);
                if ((info.Flags & Native.LlmhfInjected) == 0) RegisterHumanInput();
            }
            return Native.CallNextHookEx(_mouseHook, code, message, data);
        };
        _mouseHook = Native.SetWindowsHookEx(Native.WhMouseLl, _mouseHookProc, IntPtr.Zero, 0);
        if (_mouseHook == IntPtr.Zero) Log("human_pointer_hook_unavailable");
        _keyboardHookProc = (code, message, data) =>
        {
            if (code >= 0)
            {
                var info = Marshal.PtrToStructure<Native.LowLevelKeyboardInfo>(data);
                if ((info.Flags & Native.LlkhfInjected) == 0) RegisterHumanInput();
            }
            return Native.CallNextHookEx(_keyboardHook, code, message, data);
        };
        _keyboardHook = Native.SetWindowsHookEx(Native.WhKeyboardLl, _keyboardHookProc, IntPtr.Zero, 0);
        if (_keyboardHook == IntPtr.Zero) Log("human_keyboard_hook_unavailable");
    }

    private void Log(string message)
    {
        try { File.AppendAllText(_logPath, $"{DateTime.UtcNow:O} {message}{Environment.NewLine}"); } catch { }
    }

    private static Dictionary<string, ActorState> LoadOrCreateActors(string path)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        if (!File.Exists(path))
        {
            string[] colors = ["#00E5FF", "#FF3D71", "#A6FF00", "#FFB000", "#B388FF", "#00E676", "#FF6D00", "#40C4FF"];
            var generated = Enumerable.Range(1, colors.Length).Select(i => new ActorConfig($"AI-{i:00}", Convert.ToHexString(RandomNumberGenerator.GetBytes(24)).ToLowerInvariant(), colors[i - 1])).ToArray();
            var json = JsonSerializer.Serialize(generated, new JsonSerializerOptions { WriteIndented = true });
            using var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            using var writer = new StreamWriter(file, new UTF8Encoding(false));
            writer.WriteLine(json);
            writer.Flush();
        }
        var actors = JsonSerializer.Deserialize<ActorConfig[]>(File.ReadAllText(path)) ?? throw new InvalidDataException("Actor configuration is empty.");
        if (actors.Length is < 1 or > 32) throw new InvalidDataException("Configure between 1 and 32 AI actors.");
        var result = new Dictionary<string, ActorState>(StringComparer.Ordinal);
        foreach (var actor in actors)
        {
            if (string.IsNullOrWhiteSpace(actor.Id) || actor.Id.Length > 40 || string.IsNullOrWhiteSpace(actor.Token) || !IsHexColor(actor.Color) ||
                (actor.DisplayName is not null && (string.IsNullOrWhiteSpace(actor.DisplayName) || actor.DisplayName.Length > 40 || actor.DisplayName.Any(char.IsControl))))
                throw new InvalidDataException("Each actor needs a short id, token, and HTML color; displayName, when set, must contain 1..40 printable characters.");
            if (!result.TryAdd(actor.Id, new ActorState { Config = actor })) throw new InvalidDataException("Actor ids must be unique.");
        }
        return result;
    }

    private static bool IsHexColor(string color) => color.Length == 7 && color[0] == '#' && color.Skip(1).All(Uri.IsHexDigit);
    private static bool FixedTokenEquals(string expected, string actual)
    {
        var a = Encoding.UTF8.GetBytes(expected);
        var b = Encoding.UTF8.GetBytes(actual);
        return a.Length == b.Length && CryptographicOperations.FixedTimeEquals(a, b);
    }

    private static async Task<string?> ReceiveTextAsync(WebSocket socket, byte[] buffer, CancellationToken token)
    {
        var messageLength = 0;
        while (true)
        {
            var part = await socket.ReceiveAsync(new ArraySegment<byte>(buffer, messageLength, buffer.Length - messageLength), token);
            if (part.MessageType == WebSocketMessageType.Close)
            {
                if (socket.State == WebSocketState.CloseReceived)
                    await socket.CloseOutputAsync(socket.CloseStatus ?? WebSocketCloseStatus.NormalClosure, socket.CloseStatusDescription, token);
                return null;
            }
            if (part.MessageType != WebSocketMessageType.Text) throw new InvalidDataException("Only UTF-8 JSON text messages are supported.");
            messageLength += part.Count;
            if (messageLength > MaxControlMessageBytes) throw new InvalidDataException("Message exceeds 64 KiB.");
            if (part.EndOfMessage) break;
            if (messageLength == buffer.Length) throw new InvalidDataException("Message exceeds 64 KiB.");
        }
        return Encoding.UTF8.GetString(buffer, 0, messageLength);
    }

    private async Task SendJsonAsync(ClientSession session, object value, CancellationToken token)
    {
        await session.SendGate.WaitAsync(token);
        try { await SendJsonAsync(session.Socket, value, token); }
        finally { session.SendGate.Release(); }
        TryScheduleLatestFrame(session);
    }

    private static Task SendJsonAsync(WebSocket socket, object value, CancellationToken token)
    {
        var bytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(value));
        return socket.SendAsync(bytes, WebSocketMessageType.Text, true, token);
    }

    private sealed record QueuedEvent(string Type, PointF? Point, int Button, int Key, long Hwnd = 0, int ExpectedPid = 0, string? Path = null, string? ExpectedName = null, string? UiAction = null, string? Value = null, int ScrollDelta = 0, string? Text = null, PointF? EndPoint = null);
    private sealed record QueuedBatch(long Sequence, ActorState Actor, List<QueuedEvent> Events, TaskCompletionSource<ActionTiming> Completion, long SubmittedAt, long HumanInputGeneration, long ActionGeneration);
    private sealed record ActionTiming(long BrokerLatencyUs, long QueueWaitUs, long ExecutorUs);

    private static class Native
    {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] public static extern int GetCurrentPackageFullName(ref uint packageFullNameLength, StringBuilder? packageFullName);
        public const uint InputMouse = 0, InputKeyboard = 1;
        public const uint MouseMove = 0x0001, MouseAbsolute = 0x8000, MouseVirtualDesk = 0x4000;
        public const uint LeftDown = 0x0002, LeftUp = 0x0004, RightDown = 0x0008, RightUp = 0x0010, MiddleDown = 0x0020, MiddleUp = 0x0040;
        public const uint Wheel = 0x0800;
        public const uint KeyUp = 0x0002;
        public const uint KeyUnicode = 0x0004;
        public const int WhKeyboardLl = 13, WhMouseLl = 14, WmMouseMove = 0x0200;
        public const uint EventSystemDesktopSwitch = 0x0020, EventObjectShow = 0x8002, EventSystemForeground = 0x0003, EventObjectLocationChange = 0x800B, WineventOutOfContext = 0, WineventSkipOwnProcess = 0x0002;
        public const int ObjidWindow = 0, ChildIdSelf = 0, GaRoot = 2;
        public const uint GwHwndNext = 2;
        public const uint LlmhfInjected = 0x00000001;
        public const uint LlkhfInjected = 0x00000010;
        public const uint SwpNoSize = 0x0001, SwpNoMove = 0x0002, SwpNoActivate = 0x0010, SwpNoOwnerZOrder = 0x0200;
        public const uint DesktopReadObjects = 0x0001;
        public const int UserObjectName = 2;
        public const uint SpiSetCursors = 0x0057;
        public static readonly string[] SystemCursorRegistryNames =
        [
            "Arrow", "IBeam", "Wait", "Crosshair", "UpArrow", "SizeNWSE", "SizeNESW", "SizeWE", "SizeNS",
            "SizeAll", "No", "NWPen", "Hand", "AppStarting", "Help", "Person", "Pin"
        ];
        public const uint OcrNormal = 32512;
        public static readonly string InvisibleSystemCursorPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "DesktopAppToolkit", "cursors", "system-invisible.cur");

        [StructLayout(LayoutKind.Sequential)] public struct NativePoint { public int X, Y; }
        [StructLayout(LayoutKind.Sequential)] public struct NativeRect { public int Left, Top, Right, Bottom; }
        [StructLayout(LayoutKind.Sequential)] public struct LowLevelMouseInfo { public Point Point; public uint MouseData, Flags, Time; public IntPtr ExtraInfo; }
        [StructLayout(LayoutKind.Sequential)] public struct LowLevelKeyboardInfo { public uint Vk, Scan, Flags, Time; public IntPtr ExtraInfo; }
        public delegate IntPtr LowLevelMouseProc(int code, IntPtr message, IntPtr data);
        public delegate IntPtr LowLevelKeyboardProc(int code, IntPtr message, IntPtr data);
        public delegate void WinEventProc(IntPtr hook, uint eventType, IntPtr window, int objectId, int childId, uint eventThread, uint eventTime);

        [StructLayout(LayoutKind.Sequential)] public struct MouseInput { public int X, Y; public uint MouseData, Flags, Time; public IntPtr ExtraInfo; }
        [StructLayout(LayoutKind.Sequential)] public struct KeyboardInput { public ushort Vk, Scan; public uint Flags, Time; public IntPtr ExtraInfo; }
        [StructLayout(LayoutKind.Sequential)] public struct HardwareInput { public uint Msg; public ushort ParamL, ParamH; }
        [StructLayout(LayoutKind.Explicit)] public struct InputUnion
        {
            [FieldOffset(0)] public MouseInput Mouse;
            [FieldOffset(0)] public KeyboardInput Keyboard;
            [FieldOffset(0)] public HardwareInput Hardware;
        }
        [StructLayout(LayoutKind.Sequential)] public struct NativeInput { public uint Type; public InputUnion Union;
            public static NativeInput Mouse(uint x, uint y, uint flags, uint mouseData = 0) => new() { Type = InputMouse, Union = new InputUnion { Mouse = new MouseInput { X = (int)x, Y = (int)y, MouseData = mouseData, Flags = flags } } };
            public static NativeInput Key(ushort vk, uint flags) => new() { Type = InputKeyboard, Union = new InputUnion { Keyboard = new KeyboardInput { Vk = vk, Flags = flags } } };
            public static NativeInput Unicode(char codeUnit, uint flags) => new() { Type = InputKeyboard, Union = new InputUnion { Keyboard = new KeyboardInput { Scan = codeUnit, Flags = KeyUnicode | flags } } };
        }
        [DllImport("user32.dll", SetLastError = true)] public static extern uint SendInput(uint count, NativeInput[] inputs, int size);
        [DllImport("user32.dll", SetLastError = true)] public static extern IntPtr SetWindowsHookEx(int idHook, LowLevelMouseProc callback, IntPtr module, uint threadId);
        [DllImport("user32.dll", SetLastError = true, EntryPoint = "SetWindowsHookExW")] public static extern IntPtr SetWindowsHookEx(int idHook, LowLevelKeyboardProc callback, IntPtr module, uint threadId);
        [DllImport("user32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] public static extern bool UnhookWindowsHookEx(IntPtr hook);
        [DllImport("user32.dll")] public static extern IntPtr CallNextHookEx(IntPtr hook, int code, IntPtr message, IntPtr data);
        [DllImport("user32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] public static extern bool SetWindowPos(IntPtr hWnd, IntPtr hWndInsertAfter, int x, int y, int cx, int cy, uint flags);
        [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)] public static extern IntPtr LoadCursorFromFile(string fileName);
        [DllImport("user32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] public static extern bool SetSystemCursor(IntPtr cursor, uint id);
        [DllImport("user32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] public static extern bool DestroyCursor(IntPtr cursor);
        [DllImport("user32.dll", EntryPoint = "SystemParametersInfoW", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] public static extern bool SystemParametersInfo(uint action, uint parameter, IntPtr data, uint flags);
        [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
        [DllImport("user32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] public static extern bool GetCursorPos(out NativePoint point);
        [DllImport("user32.dll")] public static extern IntPtr GetTopWindow(IntPtr hWnd);
        [DllImport("user32.dll")] public static extern IntPtr GetWindow(IntPtr hWnd, uint command);
        [DllImport("user32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] public static extern bool GetWindowRect(IntPtr hWnd, out NativeRect rect);
        [DllImport("user32.dll", SetLastError = true)] public static extern IntPtr SetWinEventHook(uint eventMin, uint eventMax, IntPtr module, WinEventProc callback, uint processId, uint threadId, uint flags);
        [DllImport("user32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] public static extern bool UnhookWinEvent(IntPtr hook);
        [DllImport("user32.dll", SetLastError = true)] public static extern IntPtr OpenInputDesktop(uint flags, [MarshalAs(UnmanagedType.Bool)] bool inherit, uint desiredAccess);
        [DllImport("user32.dll", EntryPoint = "GetUserObjectInformationW", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] public static extern bool GetUserObjectInformation(IntPtr handle, int index, IntPtr information, uint length, out uint needed);
        [DllImport("user32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] public static extern bool CloseDesktop(IntPtr desktop);
        [DllImport("user32.dll")] [return: MarshalAs(UnmanagedType.Bool)] public static extern bool IsWindowVisible(IntPtr hWnd);
        [DllImport("user32.dll")] [return: MarshalAs(UnmanagedType.Bool)] public static extern bool IsWindow(IntPtr hWnd);
        [DllImport("user32.dll")] public static extern IntPtr GetAncestor(IntPtr hWnd, uint flags);
        [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)] public static extern int GetClassName(IntPtr hWnd, StringBuilder className, int maxCount);
        [DllImport("user32.dll", SetLastError = true)] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint processId);
        [DllImport("user32.dll")] public static extern IntPtr MonitorFromPoint(NativePoint point, uint flags);
        [DllImport("combase.dll", CharSet = CharSet.Unicode)] public static extern int WindowsCreateString([MarshalAs(UnmanagedType.LPWStr)] string source, int length, out IntPtr hstring);
        [DllImport("combase.dll")] public static extern int WindowsDeleteString(IntPtr hstring);

        public static bool TryGetInputDesktopName(out string name, out int error)
        {
            name = string.Empty;
            var desktop = OpenInputDesktop(0, false, DesktopReadObjects);
            if (desktop == IntPtr.Zero)
            {
                error = Marshal.GetLastWin32Error();
                return false;
            }

            var buffer = Marshal.AllocHGlobal(512);
            try
            {
                if (!GetUserObjectInformation(desktop, UserObjectName, buffer, 512, out _))
                {
                    error = Marshal.GetLastWin32Error();
                    return false;
                }
                name = Marshal.PtrToStringUni(buffer) ?? string.Empty;
                error = 0;
                return true;
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
                CloseDesktop(desktop);
            }
        }
        [DllImport("combase.dll")] public static extern int RoGetActivationFactory(IntPtr classId, ref Guid iid, out IntPtr factory);
        [DllImport("d3d11.dll", ExactSpelling = true)] public static extern int D3D11CreateDevice(IntPtr adapter, int driverType, IntPtr software, uint flags, IntPtr featureLevels, uint featureLevelCount, uint sdkVersion, out IntPtr device, out int featureLevel, out IntPtr context);
        [DllImport("d3d11.dll", ExactSpelling = true)] public static extern int CreateDirect3D11DeviceFromDXGIDevice(IntPtr dxgiDevice, out IntPtr winRtDevice);
    }
}
