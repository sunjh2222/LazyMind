using System;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

public sealed class ConsoleWindowEvent
{
    public string TimeUtc { get; set; }
    public string Window { get; set; }
    public string Event { get; set; }
    public uint Pid { get; set; }
    public uint ClientPid { get; set; }
    public string Class { get; set; }
    public bool Visible { get; set; }
    public bool Probe { get; set; }
    public bool InstalledPathInTitle { get; set; }
}

public static class ConsoleEvents
{
    private const string Marker = "LazyMindConsoleCaptureProbe";
    private const uint CreateNewConsole = 0x10;
    private const uint ObjectDestroy = 0x8001, ObjectShow = 0x8002, ObjectHide = 0x8003, ObjectNameChange = 0x800C;
    private const uint ConsoleStart = 0x4006, ConsoleEnd = 0x4007;
    private const uint WindowQuit = 0x12;
    private static readonly ConcurrentQueue<ConsoleWindowEvent> Events = new ConcurrentQueue<ConsoleWindowEvent>();
    private static readonly ConcurrentDictionary<IntPtr, ConsoleWindowEvent> Known = new ConcurrentDictionary<IntPtr, ConsoleWindowEvent>();
    private static readonly ManualResetEventSlim Ready = new ManualResetEventSlim(false);
    private static readonly WinEventListener Callback = Record;
    private static Thread listener;
    private static uint threadId;
    private static bool hooked;
    public static string InstalledPathPrefix { get; set; }

    public static string Station { get { return Name(GetProcessWindowStation()); } }
    public static string ThreadDesktop { get { return Name(GetThreadDesktop(GetCurrentThreadId())); } }
    public static string InputDesktop
    {
        get {
            IntPtr handle = OpenInputDesktop(0, false, 1);
            if (handle == IntPtr.Zero) return "";
            try { return Name(handle); } finally { CloseDesktop(handle); }
        }
    }
    public static int SessionId { get { return Process.GetCurrentProcess().SessionId; } }
    public static int SessionState
    {
        get {
            IntPtr value;
            int size;
            if (!WTSQuerySessionInformation(IntPtr.Zero, SessionId, 8, out value, out size)) return -1;
            try { return size >= 4 ? Marshal.ReadInt32(value) : -1; } finally { WTSFreeMemory(value); }
        }
    }

    public static void Start()
    {
        listener = new Thread(Listen);
        listener.IsBackground = true;
        listener.Start();
        if (!Ready.Wait(5000) || !hooked) throw new InvalidOperationException("WinEventHook could not observe this desktop");
    }

    public static void Stop()
    {
        if (threadId != 0) PostThreadMessage(threadId, WindowQuit, UIntPtr.Zero, IntPtr.Zero);
        if (listener != null) listener.Join(5000);
    }

    public static ConsoleWindowEvent[] Snapshot() { return Events.ToArray(); }

    public static uint StartPositiveControl()
    {
        string executable = System.IO.Path.Combine(Environment.SystemDirectory, "cmd.exe");
        var command = new StringBuilder("\"" + executable + "\" /d /c \"title " + Marker + " & ping.exe -n 4 127.0.0.1 >nul\"");
        var startup = new StartupInfo();
        startup.Size = Marshal.SizeOf(typeof(StartupInfo));
        ProcessInfo child;
        if (!CreateProcess(executable, command, IntPtr.Zero, IntPtr.Zero, false, CreateNewConsole, IntPtr.Zero, null, ref startup, out child))
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        CloseHandle(child.Thread);
        CloseHandle(child.Process);
        return child.ProcessId;
    }

    private static void Listen()
    {
        Message message;
        threadId = GetCurrentThreadId();
        PeekMessage(out message, IntPtr.Zero, 0, 0, 0);
        IntPtr life = SetWinEventHook(ObjectDestroy, ObjectHide, IntPtr.Zero, Callback, 0, 0, 2);
        IntPtr names = SetWinEventHook(ObjectNameChange, ObjectNameChange, IntPtr.Zero, Callback, 0, 0, 2);
        IntPtr consoles = SetWinEventHook(ConsoleStart, ConsoleEnd, IntPtr.Zero, Callback, 0, 0, 2);
        hooked = life != IntPtr.Zero && names != IntPtr.Zero && consoles != IntPtr.Zero;
        Ready.Set();
        if (hooked) {
            while (GetMessage(out message, IntPtr.Zero, 0, 0) > 0) DispatchMessage(ref message);
        }
        if (life != IntPtr.Zero) UnhookWinEvent(life);
        if (names != IntPtr.Zero) UnhookWinEvent(names);
        if (consoles != IntPtr.Zero) UnhookWinEvent(consoles);
    }

    private static void Record(IntPtr hook, uint kind, IntPtr window, int objectId, int childId, uint eventThread, uint eventTime)
    {
        bool consoleEvent = kind == ConsoleStart || kind == ConsoleEnd;
        if (window == IntPtr.Zero || (!consoleEvent && (objectId != 0 || childId != 0))) return;
        ConsoleWindowEvent known;
        Known.TryGetValue(window, out known);
        uint pid;
        GetWindowThreadProcessId(window, out pid);
        if (pid == 0 && known == null) return;
        if (!consoleEvent && kind != ObjectDestroy && GetAncestor(window, 2) != window) return;

        var name = new StringBuilder(256);
        var title = new StringBuilder(512);
        GetClassName(window, name, name.Capacity);
        GetWindowText(window, title, title.Capacity);
        bool visible = IsWindowVisible(window);
        string currentTitle = title.ToString();
        bool probe = currentTitle.IndexOf(Marker, StringComparison.Ordinal) >= 0 || (known != null && known.Probe);
        bool installedPath = (!String.IsNullOrEmpty(InstalledPathPrefix) && currentTitle.IndexOf(InstalledPathPrefix, StringComparison.OrdinalIgnoreCase) >= 0)
            || (known != null && known.InstalledPathInTitle);
        if (kind == ObjectNameChange && (!visible || (!probe && !installedPath))) return;
        var item = new ConsoleWindowEvent {
            TimeUtc = DateTime.UtcNow.ToString("o"),
            Window = window.ToInt64().ToString("x"),
            Event = kind == ConsoleStart ? "console-start" : kind == ConsoleEnd ? "console-end" : kind == ObjectShow ? "show" : kind == ObjectNameChange ? "name-change" : kind == ObjectHide ? "hide" : "destroy",
            Pid = pid != 0 ? pid : known.Pid,
            ClientPid = consoleEvent ? unchecked((uint)objectId) : 0,
            Class = name.Length != 0 ? name.ToString() : known == null ? "" : known.Class,
            Visible = visible,
            Probe = probe,
            InstalledPathInTitle = installedPath
        };
        if (kind == ObjectDestroy) Known.TryRemove(window, out known);
        else Known[window] = item;
        Events.Enqueue(item);
    }

    private static string Name(IntPtr handle)
    {
        var name = new StringBuilder(256);
        int needed;
        return handle != IntPtr.Zero && GetUserObjectInformation(handle, 2, name, name.Capacity * 2, out needed) ? name.ToString() : "";
    }

    private delegate void WinEventListener(IntPtr hook, uint kind, IntPtr window, int objectId, int childId, uint eventThread, uint eventTime);

    [StructLayout(LayoutKind.Sequential)]
    private struct Message { public IntPtr Window; public uint Id; public UIntPtr WParam; public IntPtr LParam; public uint Time; public int X, Y; public uint Private; }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct StartupInfo {
        public int Size;
        public string Reserved, Desktop, Title;
        public uint X, Y, Width, Height, XChars, YChars, Fill, Flags;
        public ushort Show, ReservedSize;
        public IntPtr ReservedPtr, StdIn, StdOut, StdErr;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInfo { public IntPtr Process, Thread; public uint ProcessId, ThreadId; }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool CreateProcess(string app, StringBuilder command, IntPtr pa, IntPtr ta, bool inherit, uint flags, IntPtr env, string cwd, ref StartupInfo startup, out ProcessInfo process);
    [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32.dll")] private static extern uint GetCurrentThreadId();
    [DllImport("wtsapi32.dll", EntryPoint = "WTSQuerySessionInformationW")] private static extern bool WTSQuerySessionInformation(IntPtr server, int sessionId, int field, out IntPtr result, out int size);
    [DllImport("wtsapi32.dll")] private static extern void WTSFreeMemory(IntPtr memory);
    [DllImport("user32.dll")] private static extern IntPtr GetProcessWindowStation();
    [DllImport("user32.dll")] private static extern IntPtr GetThreadDesktop(uint threadId);
    [DllImport("user32.dll")] private static extern IntPtr OpenInputDesktop(uint flags, bool inherit, uint access);
    [DllImport("user32.dll")] private static extern bool CloseDesktop(IntPtr desktop);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern bool GetUserObjectInformation(IntPtr handle, int info, StringBuilder value, int length, out int needed);
    [DllImport("user32.dll")] private static extern IntPtr SetWinEventHook(uint first, uint last, IntPtr dll, WinEventListener listener, uint process, uint thread, uint flags);
    [DllImport("user32.dll")] private static extern bool UnhookWinEvent(IntPtr handle);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern bool PeekMessage(out Message message, IntPtr window, uint min, uint max, uint flags);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int GetMessage(out Message message, IntPtr window, uint min, uint max);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern IntPtr DispatchMessage(ref Message message);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern bool PostThreadMessage(uint threadId, uint message, UIntPtr wParam, IntPtr lParam);
    [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr window, out uint pid);
    [DllImport("user32.dll")] private static extern IntPtr GetAncestor(IntPtr window, uint flag);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int GetClassName(IntPtr window, StringBuilder name, int count);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int GetWindowText(IntPtr window, StringBuilder title, int count);
    [DllImport("user32.dll")] private static extern bool IsWindowVisible(IntPtr window);
}
