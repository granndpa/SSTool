<#
    Mod analyzer 0.20.0, part of SSTool.
    Checks the mods of a running Minecraft game, or of a folder.

    It only reads files. It sends file hashes, and the names and versions of mods it does not know, to Modrinth. Nothing else.
    Results are hints, not proof for a ban.

    Run it:   powershell -ExecutionPolicy Bypass -File ModAnalyzer.ps1
    Built from src\ModAnalyzer by build.ps1, so change it there and not here.
#>
param(
    [string]$Path,      # check this folder or jar and don't ask
    [int]$GamePid,      # check this running game and don't ask
    [string]$Report,    # also save the report here
    [switch]$Offline,   # don't ask Modrinth
    [switch]$NoPause    # close at the end
)

$tool = 'Mod Analyzer'

$ErrorActionPreference = 'Stop'

# The checks need the 64-bit Windows PowerShell that is part of Windows.
if ($PSVersionTable.PSVersion.Major -ne 5 -or -not [Environment]::Is64BitProcess) {
    $folder = if ([Environment]::Is64BitProcess) { 'System32' } else { 'Sysnative' }
    $right = "$env:windir\$folder\WindowsPowerShell\v1.0\powershell.exe"
    if (-not $PSCommandPath -or -not (Test-Path $right)) { Write-Host '  Please run this file in Windows PowerShell 5.1 (64-bit).' -ForegroundColor Red; exit 2 }
    $again = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath)
    foreach ($entry in $PSBoundParameters.GetEnumerator()) {
        if ($entry.Value -is [switch]) { if ($entry.Value) { $again += "-$($entry.Key)" } } else { $again += "-$($entry.Key)", "$($entry.Value)" }
    }
    & $right @again
    exit $LASTEXITCODE
}

# ---------------------------------------------------------------- The checks (C#, compiled by PowerShell when it starts)

$engine = @'
namespace SSTool.Engine
{
    using System;
    using System.Collections.Generic;
    using System.Globalization;
    using System.Linq;
    using System.Text;
    using System.Text.RegularExpressions;

    /// <summary>Ordered from most to least important.</summary>
    public enum Verdict { Detected, Suspicious, ServerRules, NotChecked, Info }

    /// <summary>The section a mod is shown in. A mod is in one section only, the most important one.</summary>
    public enum Category { Cheat, Risky, Tampered, Disallowed, Obfuscated, NotChecked, Unknown, Verified }

    /// <summary>One result of a check. All text is masked here, so a token can't reach the screen or the report.</summary>
    public sealed class Finding
    {
        public const int MaxProofLines = 25;
        private const int MaxLineLength = 600;

        public Finding(Verdict verdict, string title, string why, IEnumerable<string> proof) : this(verdict, Usual(verdict), title, why, proof) { }

        public Finding(Verdict verdict, Category category, string title, string why, IEnumerable<string> proof)
        {
            Verdict = verdict;
            Category = category;
            Names = new List<string>();
            Title = Clean(title);
            Why = Clean(why);
            List<string> lines = (proof ?? new string[0]).Select(Clean).Distinct().ToList();
            if (lines.Count > MaxProofLines)
            {
                int more = lines.Count - MaxProofLines;
                lines = lines.Take(MaxProofLines).ToList();
                lines.Add("and " + more + " more");
            }
            Proof = lines;
        }

        public Verdict Verdict { get; private set; }
        /// <summary>Unknown means that this finding doesn't move a mod to another section.</summary>
        public Category Category { get; private set; }
        public string Title { get; private set; }
        public string Why { get; private set; }
        public List<string> Proof { get; private set; }
        /// <summary>Short names the console shows in columns, instead of the reason and the proof.</summary>
        public List<string> Names { get; private set; }

        public static string Label(Verdict verdict)
        {
            switch (verdict)
            {
                case Verdict.Detected: return "Detected";
                case Verdict.Suspicious: return "Suspicious";
                case Verdict.ServerRules: return "Check server rules";
                case Verdict.NotChecked: return "Couldn't check";
                default: return "Info";
            }
        }

        public static string Label(Category category)
        {
            switch (category)
            {
                case Category.Cheat: return "Cheat mods";
                case Category.Risky: return "Risky code";
                case Category.Tampered: return "Tampered mods";
                case Category.Disallowed: return "Disallowed mods";
                case Category.Obfuscated: return "Obfuscated mods";
                case Category.NotChecked: return "Not fully checked";
                case Category.Unknown: return "Unknown mods";
                default: return "Verified mods";
            }
        }

        private static Category Usual(Verdict verdict)
        {
            switch (verdict)
            {
                case Verdict.Detected: return Category.Cheat;
                case Verdict.Suspicious: return Category.Risky;
                case Verdict.ServerRules: return Category.Disallowed;
                case Verdict.NotChecked: return Category.NotChecked;
                default: return Category.Unknown;
            }
        }

        private static string Clean(string text)
        {
            // Mask first: cutting a token in half would make it unrecognisable to the masker.
            string masked = Secrets.Safe(text);
            return masked.Length <= MaxLineLength ? masked : masked.Substring(0, MaxLineLength) + "...";
        }
    }

    /// <summary>Hides login tokens, and characters that could trick the reader.</summary>
    public static class Secrets
    {
        public const string Hidden = "[hidden]";
        private const RegexOptions AnyCase = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;

        private static readonly Regex TokenOption = new Regex("(--(?:accessToken|session|authSession|clientId|xuid|userProperties|profileProperties))(\\s+|=)(\"[^\"]*\"|\\S+)", AnyCase);
        private static readonly Regex JsonWebToken = new Regex(@"\beyJ[A-Za-z0-9_\-]{8,}(?:\.[A-Za-z0-9_\-]*){0,4}");
        private static readonly Regex MicrosoftToken = new Regex("\\bM\\.[A-Z]\\d+_[^\\s\"']{20,}");
        private static readonly Regex Webhook = new Regex("(discord(?:app)?\\.com/api/(?:v\\d+/)?webhooks/)[^\\s\"']+", AnyCase);
        private static readonly Regex TelegramBot = new Regex("(api\\.telegram\\.org/bot)[^\\s\"'/]+", AnyCase);
        private static readonly Regex NamedSecret = new Regex("((?:access_?token|refresh_?token|session_?id|client_?secret|password|api_?key)[\"']?\\s*[:=]\\s*[\"']?)[^\\s\"',;&]{8,}", AnyCase);
        private static readonly Regex UserFolder = new Regex("([A-Za-z]:[\\\\/]+Users[\\\\/]+)[^\\\\/:*?\"<>|\\r\\n]+", AnyCase);

        public static string Mask(string text)
        {
            if (string.IsNullOrEmpty(text)) return "";
            text = TokenOption.Replace(text, m => m.Groups[1].Value + m.Groups[2].Value + Hidden);
            text = JsonWebToken.Replace(text, Hidden);
            text = MicrosoftToken.Replace(text, Hidden);
            text = Webhook.Replace(text, m => m.Groups[1].Value + Hidden);
            text = TelegramBot.Replace(text, m => m.Groups[1].Value + Hidden);
            return NamedSecret.Replace(text, m => m.Groups[1].Value + Hidden);
        }

        /// <summary>Drops characters that can hide or reorder text, or send commands to the console.</summary>
        public static string StripControl(string text)
        {
            if (string.IsNullOrEmpty(text)) return "";
            var clean = new StringBuilder(text.Length);
            foreach (char c in text)
            {
                UnicodeCategory kind = CharUnicodeInfo.GetUnicodeCategory(c);
                if (c == '\n' || c == '\t' || (kind != UnicodeCategory.Control && kind != UnicodeCategory.Format)) clean.Append(c);
            }
            return clean.ToString();
        }

        public static string Safe(string text) { return StripControl(Mask(text)); }

        public static string HideUserName(string text) { return UserFolder.Replace(text ?? "", m => m.Groups[1].Value + "[user]"); }
    }

    /// <summary>One thing the scan looked at, or could not look at.</summary>
    public sealed class Coverage
    {
        public Coverage(string what, bool isChecked, string note) { What = what; Checked = isChecked; Note = Secrets.Safe(note); }
        public string What { get; private set; }
        public bool Checked { get; private set; }
        public string Note { get; private set; }
    }
}

namespace SSTool.Engine
{
    using System;
    using System.Collections.Generic;
    using System.ComponentModel;
    using System.IO;
    using System.Runtime.InteropServices;
    using System.Text;
    using Microsoft.Win32.SafeHandles;

    /// <summary>The few Windows calls this tool needs. Only asks for query and read rights.</summary>
    internal static class Windows
    {
        private const uint QueryLimited = 0x1000, QueryAndRead = 0x0410, GenericRead = 0x80000000;
        private const int CommandLineClass = 60;

        /// <summary>Null when Windows didn't let us look.</summary>
        public static string CommandLineOf(int pid)
        {
            IntPtr process = OpenProcess(QueryLimited, false, pid);
            if (process == IntPtr.Zero) return null;
            try
            {
                int size;
                NtQueryInformationProcess(process, CommandLineClass, IntPtr.Zero, 0, out size);
                if (size <= 0) return null;
                size += 256;
                IntPtr buffer = Marshal.AllocHGlobal(size);
                try
                {
                    int needed;
                    if (NtQueryInformationProcess(process, CommandLineClass, buffer, size, out needed) != 0) return null;
                    int length = (ushort)Marshal.ReadInt16(buffer) / 2;
                    return length == 0 ? "" : Marshal.PtrToStringUni(Marshal.ReadIntPtr(buffer, 8), length);
                }
                finally { Marshal.FreeHGlobal(buffer); }
            }
            finally { CloseHandle(process); }
        }

        /// <summary>Some launchers (Prism) never put the game folder on the command line, only here.</summary>
        public static string WorkingFolderOf(int pid)
        {
            IntPtr process = OpenProcess(QueryAndRead, false, pid);
            if (process == IntPtr.Zero) return null;
            IntPtr info = Marshal.AllocHGlobal(48);
            try
            {
                int needed;
                if (NtQueryInformationProcess(process, 0, info, 48, out needed) != 0) return null;
                byte[] pointer = Read(process, Marshal.ReadIntPtr(info, 8).ToInt64() + 0x20, 8);
                if (pointer == null) return null;
                byte[] header = Read(process, BitConverter.ToInt64(pointer, 0) + 0x38, 16);
                if (header == null) return null;
                int bytes = BitConverter.ToUInt16(header, 0);
                byte[] text = bytes == 0 ? null : Read(process, BitConverter.ToInt64(header, 8), bytes);
                return text == null ? null : Encoding.Unicode.GetString(text);
            }
            finally
            {
                Marshal.FreeHGlobal(info);
                CloseHandle(process);
            }
        }

        /// <summary>The environment variables a program was started with. Null when Windows didn't let us look.</summary>
        public static Dictionary<string, string> EnvironmentOf(int pid)
        {
            IntPtr process = OpenProcess(QueryAndRead, false, pid);
            if (process == IntPtr.Zero) return null;
            IntPtr info = Marshal.AllocHGlobal(48);
            try
            {
                int needed;
                if (NtQueryInformationProcess(process, 0, info, 48, out needed) != 0) return null;
                byte[] pointer = Read(process, Marshal.ReadIntPtr(info, 8).ToInt64() + 0x20, 8);
                if (pointer == null) return null;
                long parameters = BitConverter.ToInt64(pointer, 0);
                byte[] block = Read(process, parameters + 0x80, 8), size = Read(process, parameters + 0x3F0, 8);
                if (block == null || size == null) return null;
                byte[] text = Read(process, BitConverter.ToInt64(block, 0), (int)Math.Min(BitConverter.ToInt64(size, 0), 1 << 20));
                if (text == null) return null;
                var all = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                foreach (string line in Encoding.Unicode.GetString(text).Split('\0'))
                {
                    int equals = line.IndexOf('=', Math.Min(1, line.Length));
                    if (equals > 0) all[line.Substring(0, equals)] = line.Substring(equals + 1);
                }
                return all;
            }
            finally
            {
                Marshal.FreeHGlobal(info);
                CloseHandle(process);
            }
        }

        /// <summary>The address in the note Windows adds to downloads. It can be edited or removed, so it's only a hint.</summary>
        public static string DownloadedFrom(string path)
        {
            using (SafeFileHandle file = CreateFile(path + ":Zone.Identifier", GenericRead, 7, IntPtr.Zero, 3, 0, IntPtr.Zero))
            {
                if (file.IsInvalid) return null;
                try
                {
                    using (var reader = new StreamReader(new FileStream(file, FileAccess.Read)))
                    {
                        string line;
                        for (int i = 0; i < 20 && (line = reader.ReadLine()) != null; i++)
                        {
                            if (!line.StartsWith("HostUrl=", StringComparison.OrdinalIgnoreCase)) continue;
                            string url = line.Substring(8).Trim();
                            int query = url.IndexOf('?'); // the part after it can hold a private download key
                            return query < 0 ? url : url.Substring(0, query);
                        }
                    }
                }
                catch (IOException) { }
                return null;
            }
        }

        private static byte[] Read(IntPtr process, long address, int size)
        {
            var data = new byte[size];
            IntPtr read;
            return address != 0 && ReadProcessMemory(process, new IntPtr(address), data, new IntPtr(size), out read) && read.ToInt64() == size ? data : null;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
        [DllImport("kernel32.dll")]
        private static extern bool CloseHandle(IntPtr handle);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool ReadProcessMemory(IntPtr process, IntPtr address, [Out] byte[] buffer, IntPtr size, out IntPtr read);
        [DllImport("ntdll.dll")]
        private static extern int NtQueryInformationProcess(IntPtr process, int infoClass, IntPtr buffer, int size, out int needed);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFile(string path, uint access, uint share, IntPtr security, uint mode, uint flags, IntPtr template);
    }
}

namespace SSTool.Engine
{
    using System;
    using System.Collections.Generic;
    using System.ComponentModel;
    using System.Diagnostics;
    using System.IO;
    using System.Linq;
    using System.Text;
    using System.Text.RegularExpressions;

    /// <summary>Splits a Windows command line and looks up options.</summary>
    public sealed class CommandLine
    {
        public CommandLine(string raw) { Arguments = Split(raw); }
        private CommandLine(List<string> arguments) { Arguments = arguments; }

        public List<string> Arguments { get; private set; }

        /// <summary>Value of "--name value" or "--name=value".</summary>
        public string Option(string name)
        {
            for (int i = 0; i < Arguments.Count; i++)
            {
                if (Arguments[i].Equals(name, StringComparison.OrdinalIgnoreCase) && i + 1 < Arguments.Count) return Arguments[i + 1];
                if (Arguments[i].StartsWith(name + "=", StringComparison.OrdinalIgnoreCase)) return Arguments[i].Substring(name.Length + 1);
            }
            return null;
        }

        /// <summary>Value of "-Dname=value".</summary>
        public string Property(string name) { return Option("-D" + name); }

        /// <summary>Java can read options from a text file given as @file.</summary>
        public CommandLine WithArgumentFiles(string baseFolder)
        {
            var all = new List<string>();
            for (int i = 0; i < Arguments.Count; i++)
            {
                string argument = Arguments[i];
                string path = i > 0 && argument.Length > 1 && argument[0] == '@' && argument[1] != '@' ? Paths.Full(argument.Substring(1), baseFolder) : null;
                try
                {
                    if (path != null && File.Exists(path) && new FileInfo(path).Length < 4 * 1024 * 1024)
                    {
                        all.AddRange(SplitArgumentFile(File.ReadAllText(path)));
                        continue;
                    }
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
                all.Add(argument);
            }
            return new CommandLine(all);
        }

        private static List<string> Split(string raw)
        {
            var result = new List<string>();
            var current = new StringBuilder();
            bool quoted = false, any = false;
            for (int i = 0; i < raw.Length; i++)
            {
                char c = raw[i];
                if (c == '\\')
                {
                    int slashes = 0;
                    while (i < raw.Length && raw[i] == '\\') { slashes++; i++; }
                    bool quote = i < raw.Length && raw[i] == '"';
                    current.Append('\\', quote ? slashes / 2 : slashes);
                    if (quote && slashes % 2 == 1) current.Append('"'); else i--;
                    any = true;
                }
                else if (c == '"') { quoted = !quoted; any = true; }
                else if (char.IsWhiteSpace(c) && !quoted)
                {
                    if (any) result.Add(current.ToString());
                    current.Clear();
                    any = false;
                }
                else { current.Append(c); any = true; }
            }
            if (any) result.Add(current.ToString());
            return result;
        }

        private static List<string> SplitArgumentFile(string text)
        {
            var result = new List<string>();
            foreach (string rawLine in text.Split('\n'))
            {
                string line = rawLine.Trim();
                if (line.Length == 0 || line[0] == '#') continue;
                var current = new StringBuilder();
                char quote = '\0';
                bool any = false;
                for (int i = 0; i < line.Length; i++)
                {
                    char c = line[i];
                    if (quote != '\0' && c == '\\' && i + 1 < line.Length) current.Append(line[++i]);
                    else if (quote != '\0' && c == quote) quote = '\0';
                    else if (quote == '\0' && (c == '"' || c == '\'')) { quote = c; any = true; }
                    else if (quote == '\0' && char.IsWhiteSpace(c))
                    {
                        if (any) result.Add(current.ToString());
                        current.Clear();
                        any = false;
                    }
                    else { current.Append(c); any = true; }
                }
                if (any) result.Add(current.ToString());
            }
            return result;
        }
    }

    internal static class Paths
    {
        /// <summary>Null when the text is not a usable path.</summary>
        public static string Full(string path, string baseFolder)
        {
            if (string.IsNullOrWhiteSpace(path)) return null;
            try
            {
                path = path.Trim().Trim('"');
                string full = Path.GetFullPath(baseFolder == null ? path : Path.Combine(baseFolder, path));
                return full.Length > 3 ? full.TrimEnd('\\', '/') : full;
            }
            catch (ArgumentException) { return null; }
            catch (NotSupportedException) { return null; }
            catch (IOException) { return null; }
        }
    }

    /// <summary>A running Minecraft game.</summary>
    public sealed class RunningGame
    {
        public int Pid { get; set; }
        public DateTime Started { get; set; }
        public CommandLine Command { get; set; }
        public string GameFolder { get; set; }
        public string Launcher { get; set; }
        public List<string> ModFolders { get; set; }
        public List<string> ExtraMods { get; set; }
        public string LogFile { get { return GameFolder == null ? null : Path.Combine(GameFolder, "logs", "latest.log"); } }

        public override string ToString()
        {
            return string.Format(System.Globalization.CultureInfo.InvariantCulture, "{0}, {1} (PID {2}, started {3:HH:mm:ss})", Launcher, GameFolder ?? "game folder not found", Pid, Started);
        }
    }

    public sealed class GameSearch
    {
        public List<RunningGame> Games { get; set; }
        /// <summary>Java programs Windows did not let us look at.</summary>
        public int Unreadable { get; set; }
    }

    public static class GameFinder
    {
        private const string Unknown = "Unknown launcher";

        /// <summary>The one somebody plays first. A server or a test on the same PC has no launcher.</summary>
        public static IEnumerable<RunningGame> Sort(IEnumerable<RunningGame> games)
        {
            return games.OrderBy(g => g.Launcher == Unknown).ThenByDescending(g => g.Started);
        }

        private static readonly string[] GameMarkers =
        {
            "net.minecraft.", "net.fabricmc.loader", "org.quiltmc.loader", "cpw.mods.", "net.neoforged.", "net.minecraftforge.",
            "org.prismlauncher.", "org.multimc.", "com.modrinth.theseus", "com.moonsworth.lunar", "net.digitalingot.feather", "--accessToken"
        };

        // Marker, name. The first match wins.
        private static readonly string[,] Launchers =
        {
            { "lunar", "Lunar Client" }, { "feather", "Feather" }, { "badlion", "Badlion" }, { "labymod", "LabyMod" }, { "modrinth", "Modrinth App" },
            { "prismlauncher", "Prism Launcher" }, { "multimc", "MultiMC" }, { "curseforge", "CurseForge" }, { "atlauncher", "ATLauncher" },
            { "gdlauncher", "GDLauncher" }, { "tlauncher", "TLauncher" }, { "launcher.brand=minecraft-launcher", "Minecraft Launcher" },
            { @"\.minecraft", "Minecraft Launcher" }, { "/.minecraft", "Minecraft Launcher" } // not ".minecraft" alone, that is in every "net.minecraft."
        };

        public static GameSearch Find()
        {
            var games = new List<RunningGame>();
            int unreadable = 0;
            foreach (Process process in Process.GetProcessesByName("javaw").Concat(Process.GetProcessesByName("java")))
            {
                using (process)
                {
                    string command = Windows.CommandLineOf(process.Id);
                    if (command == null) { unreadable++; continue; }
                    DateTime started;
                    try { started = process.StartTime; }
                    catch (Win32Exception) { unreadable++; continue; }
                    catch (InvalidOperationException) { continue; } // closed meanwhile

                    string folder = Windows.WorkingFolderOf(process.Id);
                    // The game can hide behind "java @options.txt", so look at the expanded options too.
                    if (IsGame(new CommandLine(command).WithArgumentFiles(folder)))
                        games.Add(Describe(process.Id, started, command, folder));
                }
            }
            return new GameSearch { Games = Sort(games).ToList(), Unreadable = unreadable };
        }

        // Build tools and servers. They name Minecraft too, but nobody plays in them.
        private static readonly Regex NotPlayed = new Regex(@"^((worker\.)?org\.gradle\.|org\.jetbrains\.|com\.intellij\.|org\.codehaus\.|org\.apache\.maven\.|net\.minecraft\.(server|bundler|data|gametest)\.)|\.KnotServer$|\.java$|(^|[\\/])gradle-[^\\/]*\.jar$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        private static readonly string[] WithValue = { "-cp", "-classpath", "--class-path", "-p", "--module-path", "--upgrade-module-path", "--add-opens", "--add-exports", "--add-modules", "--add-reads", "--limit-modules", "--patch-module" };

        /// <summary>The libraries don't count: a project that only builds a mod has Minecraft among them as well.</summary>
        public static bool IsGame(CommandLine command)
        {
            var said = new List<string>();
            string main = null;
            for (int i = 1; i < command.Arguments.Count; i++)
            {
                string argument = command.Arguments[i];
                if (main == null && WithValue.Contains(argument)) { i++; continue; }
                if (main == null && WithValue.Any(o => o.StartsWith("--", StringComparison.Ordinal) && argument.StartsWith(o + "=", StringComparison.Ordinal))) continue;
                said.Add(argument);
                if (main != null) continue;
                if ((argument == "-jar" || argument == "-m" || argument == "--module") && i + 1 < command.Arguments.Count) said.Add(main = command.Arguments[++i]);
                else if (argument.Length > 0 && argument[0] != '-' && argument[0] != '@') main = argument;
            }
            // Only a game gets the login of a player.
            if (main != null && NotPlayed.IsMatch(main) && !said.Contains("--accessToken")) return false;
            return said.Any(IsMinecraft);
        }

        public static bool IsMinecraft(string commandLine)
        {
            return GameMarkers.Any(marker => commandLine.IndexOf(marker, StringComparison.OrdinalIgnoreCase) >= 0);
        }

        public static RunningGame Describe(int pid, DateTime started, string commandLine, string workingFolder)
        {
            CommandLine command = new CommandLine(commandLine).WithArgumentFiles(workingFolder);
            string gameFolder = PickGameFolder(command, workingFolder);

            var mods = new List<string>();
            string custom = Paths.Full(command.Property("fabric.modsFolder") ?? command.Property("loader.modsDir"), workingFolder);
            if (custom != null) mods.Add(custom);
            if (gameFolder != null) mods.Add(Path.Combine(gameFolder, "mods"));

            string extra = command.Property("fabric.addMods") ?? command.Option("--fabric.addMods") ?? command.Property("loader.addMods");
            return new RunningGame
            {
                Pid = pid,
                Started = started,
                Command = command,
                GameFolder = gameFolder,
                ModFolders = mods.Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
                ExtraMods = ExpandExtraMods(extra, workingFolder),
                Launcher = LauncherName(commandLine + "|" + gameFolder)
            };
        }

        private static string PickGameFolder(CommandLine command, string workingFolder)
        {
            var candidates = new List<string> { Paths.Full(command.Option("--gameDir"), workingFolder), Paths.Full(workingFolder, null) };
            string natives = Paths.Full(command.Property("java.library.path"), workingFolder);
            if (natives != null)
            {
                // Prism style: <instance>\natives next to <instance>\minecraft
                candidates.Add(Paths.Full(Path.Combine(natives, "..", "minecraft"), null));
                candidates.Add(Paths.Full(Path.Combine(natives, "..", ".minecraft"), null));
            }
            return candidates.FirstOrDefault(c => c != null && File.Exists(Path.Combine(c, "logs", "latest.log")))
                ?? candidates.FirstOrDefault(c => c != null && Directory.Exists(Path.Combine(c, "mods")))
                ?? candidates[0];
        }

        /// <summary>Fabric takes a list split by ";", where an entry can also be "@file" with one path per line.</summary>
        private static List<string> ExpandExtraMods(string value, string baseFolder)
        {
            var paths = new List<string>();
            foreach (string part in (value ?? "").Split(';').Select(p => p.Trim()).Where(p => p.Length > 0))
            {
                string list = part[0] == '@' ? Paths.Full(part.Substring(1), baseFolder) : null;
                if (list == null || !File.Exists(list)) { paths.Add(part.TrimStart('@')); continue; }
                try { paths.AddRange(File.ReadAllLines(list)); }
                catch (IOException) { paths.Add(list); }
                catch (UnauthorizedAccessException) { paths.Add(list); }
            }
            return paths.Select(p => Paths.Full(p.Trim().TrimEnd('*'), baseFolder)).Where(p => p != null).ToList();
        }

        private static string LauncherName(string text)
        {
            for (int i = 0; i < Launchers.GetLength(0); i++)
                if (text.IndexOf(Launchers[i, 0], StringComparison.OrdinalIgnoreCase) >= 0) return Launchers[i, 1];
            return Unknown;
        }
    }

    public sealed class LoadedMod
    {
        public LoadedMod(string id, string version) { Id = id; Version = version; }
        public string Id { get; private set; }
        public string Version { get; private set; }
    }

    public static class LogReader
    {
        private const long MaxCharacters = 64L * 1024 * 1024;
        private static readonly Regex LoadingLine = new Regex(@"^\[[^\]]*\] \[[^\]]*\](?: ?\([^)]*\))?:? .*?Loading \d+ mods?:?\s*$");
        private static readonly Regex ModLine = new Regex(@"^[\s|]+(?:-|\|--|\\--)\s+([a-z][a-z0-9_\-]{1,63})\s+(\S+)");

        /// <summary>The mods Fabric or Quilt wrote to the log at start. Null when the log has no such list.</summary>
        public static List<LoadedMod> LoadedMods(IEnumerable<string> lines)
        {
            List<LoadedMod> mods = null;
            foreach (string line in lines)
            {
                if (mods == null) { if (LoadingLine.IsMatch(line)) mods = new List<LoadedMod>(); continue; }
                Match match = ModLine.Match(line);
                if (!match.Success) break; // the first list is the real one, later text could be made up in chat
                mods.Add(new LoadedMod(match.Groups[1].Value, match.Groups[2].Value));
            }
            return mods;
        }

        /// <summary>All logs of a running game, the oldest first. It packs its log at midnight and starts another one. The log of the session before is packed right at the start.</summary>
        public static List<string> Of(RunningGame game)
        {
            if (game.LogFile == null || !File.Exists(game.LogFile)) return new List<string>();
            return new DirectoryInfo(Path.GetDirectoryName(game.LogFile)).GetFiles("*.log.gz").Where(f => f.LastWriteTime > game.Started.AddMinutes(1)).OrderBy(f => f.LastWriteTime).Select(f => f.FullName).Concat(new[] { game.LogFile }).ToList();
        }

        public static IEnumerable<string> ReadLines(string path)
        {
            using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            using (var reader = new StreamReader(path.EndsWith(".gz", StringComparison.OrdinalIgnoreCase) ? new System.IO.Compression.GZipStream(stream, System.IO.Compression.CompressionMode.Decompress) : (Stream)stream, Encoding.UTF8))
            {
                long read = 0;
                string line;
                while (read < MaxCharacters && (line = reader.ReadLine()) != null) { read += line.Length; yield return line; }
            }
        }
    }
}

namespace SSTool.Engine
{
    using System.Collections.Generic;
    using System.Linq;
    using System.Web.Script.Serialization;

    /// <summary>Small helpers to read JSON without failing on missing parts.</summary>
    internal static class Json
    {
        public static object Parse(string text) { return new JavaScriptSerializer { MaxJsonLength = int.MaxValue }.DeserializeObject(text); }

        public static object Get(object item, string name)
        {
            var map = item as Dictionary<string, object>;
            object value;
            return map != null && map.TryGetValue(name, out value) ? value : null;
        }

        public static string Text(object item, string name) { return Get(item, name) as string ?? ""; }
        public static object[] List(object item, string name) { return Get(item, name) as object[] ?? new object[0]; }
        public static List<string> Strings(object item, string name) { return List(item, name).OfType<string>().ToList(); }
    }
}

namespace SSTool.Engine
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.IO.Compression;
    using System.Linq;
    using System.Text;
    using System.Text.RegularExpressions;

    public sealed class FoldedWord
    {
        public const int MaxLength = 48;
        // Letters from other alphabets that look like Latin ones, and what they look like.
        private const string LookAlikeFrom = "\u0430\u0441\u0435\u043E\u0440\u0445\u0443\u0456\u0455\u0458\u0501\u04BB\u04CF\u043F\u0410\u0412\u0421\u0415\u041D\u0406\u0408\u041A\u041C\u041E\u0420\u0405\u0422\u0425\u0423\u03B1\u03BF\u03B5\u03C1\u03BD\u03B9\u03BA\u03C4";
        private const string LookAlikeTo = "aceopxyisjdhlnABCEHIJKMOPSTXYaoepvikt";

        /// <summary>The word in one fixed form, so "Auto Crystal", "auto_crystal" and "Aut0Cryst4l" are equal.</summary>
        public string Key;
        /// <summary>True when it was written with look-alike characters.</summary>
        public bool Disguised;

        /// <summary>Null when the text can't be a single feature name.</summary>
        public static FoldedWord Fold(string text)
        {
            if (text.Length == 0 || text.Length > MaxLength) return null;
            bool disguised = false;
            string plain = text;
            if (text.Any(c => c > 127))
            {
                try { plain = text.Normalize(NormalizationForm.FormKC); }
                catch (ArgumentException) { return null; } // broken characters
                disguised = true;
            }
            var key = new StringBuilder(plain.Length);
            foreach (char original in plain.TrimEnd('0', '1', '2', '3', '4', '5', '6', '7', '8', '9')) // AutoCrystal2
            {
                int lookAlike = LookAlikeFrom.IndexOf(original);
                char c = lookAlike >= 0 ? LookAlikeTo[lookAlike] : original;
                if (" _-.\u200B\u200C\u200D\u2060\uFEFF".IndexOf(c) >= 0) continue;
                c = char.ToLowerInvariant(c);
                char mapped = c;
                switch (c)
                {
                    case '0': mapped = 'o'; break;
                    case '1': case '!': case '|': mapped = 'i'; break;
                    case '3': mapped = 'e'; break;
                    case '4': case '@': mapped = 'a'; break;
                    case '5': case '$': mapped = 's'; break;
                    case '7': mapped = 't'; break;
                }
                if (mapped != c) disguised = true;
                if (mapped < 'a' || mapped > 'z') return null;
                key.Append(mapped == 'l' ? 'i' : mapped); // l, I and 1 look the same
            }
            return key.Length == 0 ? null : new FoldedWord { Key = key.ToString(), Disguised = disguised };
        }
    }

    public sealed class ClientSignature
    {
        public string Name;
        public List<string> Packages, Ids;
        /// <summary>Form of a full class name, for clients that scramble their names. Null when not used.</summary>
        public Regex Classes;
        /// <summary>Forms of file names. One jar has to have a match for each of them.</summary>
        public List<Regex> Files;
        /// <summary>Exact text only this client has. Two of them count as a sign.</summary>
        public List<string> Texts;
        /// <summary>What it leaves on the PC, as "place:path". The places are in Traces.</summary>
        public List<string> Traces;
        /// <summary>Websites it uses. Windows remembers for a while which ones were looked up.</summary>
        public List<string> Hosts;
        /// <summary>This many different texts make it certain.</summary>
        public int Needs;
        /// <summary>One sign alone is too common to mention.</summary>
        public bool Weak;
        /// <summary>It gives its classes new names on every start, with control characters in them. Its folders are only right in the jar.</summary>
        public bool ScrambledNames;
        /// <summary>We never had the client, so its signs are only a hint.</summary>
        public bool Untested;
    }

    /// <summary>A program that matters in a check, known only by its name.</summary>
    public sealed class KnownProgram
    {
        /// <summary>Kind is cheat, clicker, injector or cleaner.</summary>
        public string Name, Kind, Why;
        /// <summary>Common on normal PCs, so it only counts when it ran in the last 24 hours.</summary>
        public bool OnlyRecent;
        public Regex Form;
        public bool Matches(string fileName) { return Form.IsMatch(fileName); }
    }

    public sealed class ServerRule
    {
        public List<string> Ids;
        public string Why;
    }

    /// <summary>The settings file of a normal mod, and which of its settings are cheats.</summary>
    public sealed class ModSettings
    {
        public string Id, File;
        /// <summary>"group.setting" to the name shown to people.</summary>
        public Dictionary<string, string> Cheats;

        /// <summary>Names of what is switched on.</summary>
        public List<string> On(string json)
        {
            object settings = Json.Parse(json);
            return Cheats.Where(c => { string[] at = c.Key.Split('.'); return true.Equals(Json.Get(Json.Get(settings, at[0]), at[1])); }).Select(c => c.Value).Distinct().ToList();
        }
    }

    /// <summary>The lists the rules use. Sources are in signatures/SOURCES.md.</summary>
    public sealed class SignatureSet
    {
        public int Version;
        /// <summary>Folded word to the name shown to people.</summary>
        public Dictionary<string, string> Features;
        public List<ClientSignature> Clients;

        /// <summary>Does this line name a website of a client?</summary>
        public bool IsHost(string line) { return Clients.Any(c => c.Hosts.Any(h => line.IndexOf(h, StringComparison.OrdinalIgnoreCase) >= 0)); }
        public List<ServerRule> ServerRules;
        public List<ModSettings> ModSettings;
        public List<KnownProgram> Programs;
        public Dictionary<string, List<string>> RealPackages;
        /// <summary>Known libraries that load code while running.</summary>
        public List<string> CodeLibraries;
        public List<string> Obfuscators;
        /// <summary>Functions of the game a cheat needs, as "class.function", by what they do. They can't be renamed or encrypted.</summary>
        public Dictionary<string, HashSet<string>> GameActions;

        private static Regex Form(string pattern) { return new Regex(pattern, RegexOptions.CultureInvariant); }

        /// <summary>Opens the packed list build.ps1 makes. Packing only keeps the names out of plain sight, it's no protection.</summary>
        public static SignatureSet Open(string packed)
        {
            byte[] data = Convert.FromBase64String(packed);
            for (int i = 0; i < data.Length; i++) data[i] ^= (byte)(i * 31 + 90);
            using (var reader = new StreamReader(new DeflateStream(new MemoryStream(data), CompressionMode.Decompress), Encoding.UTF8)) return Parse(reader.ReadToEnd());
        }

        public static SignatureSet Parse(string json)
        {
            object file = Json.Parse(json);
            var real = (Dictionary<string, object>)Json.Get(file, "realPackages");
            var actions = (Dictionary<string, object>)Json.Get(file, "gameActions");
            return new SignatureSet
            {
                Version = (int)Json.Get(file, "version"),
                Features = Json.Strings(file, "features").ToDictionary(f => FoldedWord.Fold(f).Key),
                Clients = ReadClients(file),
                ServerRules = Json.List(file, "serverRules").Select(r => new ServerRule { Ids = Json.Strings(r, "ids"), Why = Json.Text(r, "why") }).ToList(),
                ModSettings = Json.List(file, "modSettings").Select(m => new ModSettings { Id = Json.Text(m, "id"), File = Json.Text(m, "file"), Cheats = ((Dictionary<string, object>)Json.Get(m, "cheats")).ToDictionary(c => c.Key, c => (string)c.Value) }).ToList(),
                Programs = Json.List(file, "programs").Select(p => new KnownProgram
                {
                    Name = Json.Text(p, "name"), Kind = Json.Text(p, "kind"), Why = Json.Text(p, "why"), OnlyRecent = true.Equals(Json.Get(p, "onlyRecent")),
                    Form = new Regex(Json.Text(p, "file"), RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)
                }).ToList(),
                RealPackages = real.Keys.ToDictionary(id => id, id => Json.Strings(real, id)),
                CodeLibraries = Json.Strings(file, "codeLibraries"),
                Obfuscators = Json.Strings(file, "obfuscators"),
                GameActions = actions.Keys.ToDictionary(a => a, a => new HashSet<string>(Json.Strings(actions, a)))
            };
        }

        /// <summary>The same list with our own signs in it, which only the server has. They take the place of the client with that name.</summary>
        public SignatureSet With(string own)
        {
            List<ClientSignature> more = ReadClients(Json.Parse(own));
            var all = (SignatureSet)MemberwiseClone();
            all.Clients = Clients.Where(c => !more.Any(m => m.Name == c.Name)).Concat(more).ToList();
            return all;
        }

        private static List<ClientSignature> ReadClients(object file)
        {
            return Json.List(file, "clients").Select(c => new ClientSignature
            {
                Name = Json.Text(c, "name"), Packages = Json.Strings(c, "packages"), Ids = Json.Strings(c, "ids"),
                Classes = Json.Text(c, "classes").Length == 0 ? null : Form(Json.Text(c, "classes")),
                Files = Json.Strings(c, "files").Select(Form).ToList(), Texts = Json.Strings(c, "texts"), Traces = Json.Strings(c, "traces"), Hosts = Json.Strings(c, "hosts"), Needs = Json.Get(c, "needs") is int ? (int)Json.Get(c, "needs") : 2, Weak = true.Equals(Json.Get(c, "weak")),
                ScrambledNames = true.Equals(Json.Get(c, "scrambledNames")), Untested = true.Equals(Json.Get(c, "untested"))
            }).ToList();
        }
    }
}

namespace SSTool.Engine
{
    using System;
    using System.Collections.Generic;
    using System.Globalization;
    using System.Linq;
    using System.Net;
    using System.Text;

    /// <summary>The parts every report has: one local HTML file in the look of the SSTool window. No scripts, nothing loaded from the internet.</summary>
    internal static class Page
    {
        private const string Style =
            "*{box-sizing:border-box}body{margin:0;background:#202020;color:#fff;font:14px/1.45 'Segoe UI Variable Text','Segoe UI',sans-serif}" +
            "main{max-width:920px;margin:0 auto;padding:44px 24px 64px}h1{margin:0 0 20px;font:600 30px/1.2 'Segoe UI Variable Display','Segoe UI',sans-serif}" +
            "h2{margin:34px 0 10px;font-size:17px;font-weight:600}h2 span{color:#b4b4b4;font-weight:400;margin-left:4px}" +
            ".box{background:#2b2b2b;border:1px solid #3a3a3a;border-radius:8px;margin:0 0 6px}.pad{padding:16px 20px}" +
            ".counts{display:grid;grid-template-columns:repeat(4,1fr);gap:14px 20px}.counts div{display:flex;justify-content:space-between;padding-right:20px}" +
            ".counts .none{color:#8a8a8a}.counts b{font-weight:600}.red{color:#f0736a}.yellow{color:#e0b040}.green{color:#7cc05a}" +
            "table{border-collapse:collapse;width:100%}td{padding:4px 16px 4px 0;vertical-align:top;overflow-wrap:anywhere}td:first-child{white-space:nowrap}.facts td:first-child{width:170px;color:#b4b4b4}" +
            ".dim{color:#b4b4b4}summary{display:flex;align-items:center;gap:12px;padding:13px 20px;cursor:pointer;list-style:none;border-radius:8px}summary::-webkit-details-marker{display:none}" +
            "summary:hover{background:#333}summary:after{content:'';width:7px;height:7px;margin:-3px 2px 0 auto;border:solid #b4b4b4;border-width:0 1.5px 1.5px 0;transform:rotate(45deg);flex:none}" +
            "details[open]>summary:after{transform:rotate(225deg);margin-top:4px}summary b{font-weight:600}summary .dim{overflow-wrap:anywhere}" +
            ".tag{padding:2px 9px 3px;border-radius:5px;font-size:12.5px;font-weight:600;white-space:nowrap}.tag.red{background:#b3372e;color:#fff}.tag.yellow{background:#d2a02f;color:#1c1600}" +
            ".more{padding:2px 20px 16px}.finding{padding:12px 0;border-top:1px solid #3a3a3a}.box.more>.finding:first-child{border-top:0}.finding p{margin:2px 0 0;color:#b4b4b4}" +
            "pre{margin:8px 0 0;padding:10px 14px;background:#202020;border-radius:6px;white-space:pre-wrap;overflow-wrap:anywhere;font:12.5px/1.55 'Cascadia Mono',Consolas,monospace}" +
            ".more table{margin-top:4px}@media(max-width:700px){.counts{grid-template-columns:1fr 1fr}}";

        private const int MaxProof = 12;

        public static StringBuilder Start(string title, string headline, string moreStyle = "")
        {
            return new StringBuilder().Append("<!doctype html><html lang='en'><head><meta charset='utf-8'>")
                .Append("<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'\">")
                .Append("<meta name='viewport' content='width=device-width,initial-scale=1'><title>").Append(E(title)).Append("</title><style>").Append(Style).Append(moreStyle).Append("</style></head><body><main>")
                .Append("<h1>").Append(E(headline)).Append("</h1>");
        }

        public static string End(StringBuilder html) { return html.Append("</main></body></html>").ToString(); }

        public static void Count(StringBuilder html, string name, int count, string color)
        {
            html.Append(count == 0 ? "<div class='none'>" : "<div>").Append(E(name)).Append("<b class='").Append(count == 0 ? "" : color).Append("'>").Append(count).Append("</b></div>");
        }

        public static void Coverage(StringBuilder html, IEnumerable<Coverage> lines)
        {
            foreach (Coverage line in lines)
                html.Append("<tr><td>").Append(E(line.What)).Append("</td><td").Append(line.Checked ? ">" : " class='yellow'>Not checked: ").Append(E(line.Note)).Append("</td></tr>");
        }

        public static string Many(int count, string what) { return count + " " + what + (count == 1 ? "" : what.EndsWith("s", StringComparison.Ordinal) ? "es" : "s"); }

        public static void Findings(StringBuilder html, IEnumerable<Finding> findings)
        {
            foreach (Finding finding in findings.OrderBy(f => f.Verdict).ThenBy(f => f.Category))
            {
                html.Append("<div class='finding'><b>").Append(E(finding.Title)).Append("</b>");
                if (finding.Why.Length > 0 && finding.Proof.Count == 0) html.Append("<p>").Append(E(finding.Why)).Append("</p>");
                if (finding.Proof.Count > 0) html.Append("<pre>").Append(string.Join("\n", finding.Proof.Take(MaxProof).Select(E))).Append(finding.Proof.Count > MaxProof ? "\nand " + (finding.Proof.Count - MaxProof) + " more" : "").Append("</pre>");
                html.Append("</div>");
            }
        }

        public static string Time(DateTime time) { return time.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture); }

        public static string E(string text) { return WebUtility.HtmlEncode(Secrets.HideUserName(Secrets.Safe(text))); }

        public static void Row(StringBuilder html, string name, string value)
        {
            if (!string.IsNullOrEmpty(value)) html.Append("<tr><td>").Append(name).Append("</td><td>").Append(E(value)).Append("</td></tr>");
        }
    }
}

namespace SSTool.Engine
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Linq;
    using System.Text.RegularExpressions;
    using Microsoft.Win32;

    /// <summary>The file that sends websites somewhere else. Windows comes with comments in it and nothing more.</summary>
    public static class HostsFile
    {
        private static readonly Regex Spaces = new Regex(@"\s+");
        private static string Normal { get { return Path.Combine(Environment.SystemDirectory, @"drivers\etc"); } }

        /// <param name="first">Lines to show first, because block lists can have thousands.</param>
        /// <param name="since">Also report a file that was written after this, even when it's clean again.</param>
        public static List<Finding> OnThisPc(Func<string, bool> first, DateTime since)
        {
            string folder = null;
            using (RegistryKey key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters"))
                if (key != null) folder = key.GetValue("DataBasePath") as string;
            return Check(Normal, folder, first, since);
        }

        /// <param name="used">The folder Windows takes the file from. Null when it isn't set.</param>
        public static List<Finding> Check(string normal, string used, Func<string, bool> first, DateTime since)
        {
            var found = new List<Finding>();
            var folders = new List<string> { normal };
            used = Environment.ExpandEnvironmentVariables(used ?? "").Trim().TrimEnd('\\');
            if (used.Length > 0 && !used.Equals(normal, StringComparison.OrdinalIgnoreCase))
            {
                folders.Add(used);
                found.Add(new Finding(Verdict.Suspicious, "Windows uses another hosts file", "The normal one is ignored.", new[] { used + "\\hosts" }));
            }
            foreach (string path in folders.Select(f => f + "\\hosts"))
                try
                {
                    if (!File.Exists(path)) continue;
                    List<string> lines = Active(LogReader.ReadLines(path)).OrderBy(l => first(l) ? 0 : 1).ToList();
                    DateTime written = File.GetLastWriteTime(path);
                    if (lines.Count == 0 && written < since) continue;
                    var proof = new List<string> { written.ToString("yyyy-MM-dd HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture) + "\t" + path };
                    proof.AddRange(lines);
                    found.Add(new Finding(Verdict.Suspicious, "The hosts file was changed", "It can block websites or send them somewhere else.", proof));
                }
                catch (Exception e)
                {
                    if (!(e is IOException || e is UnauthorizedAccessException)) throw;
                    found.Add(new Finding(Verdict.NotChecked, "The hosts file couldn't be opened", e.Message, new[] { path }));
                }
            return found;
        }

        /// <summary>Lines that do something. Old versions of Windows have localhost in it.</summary>
        public static IEnumerable<string> Active(IEnumerable<string> lines)
        {
            foreach (string line in lines)
            {
                string text = Spaces.Replace(line.Split('#')[0], " ").Trim();
                string[] parts = text.Split(' ');
                if (text.Length == 0 || (parts[0] == "127.0.0.1" || parts[0] == "::1") && parts.Skip(1).All(p => p.Equals("localhost", StringComparison.OrdinalIgnoreCase))) continue;
                yield return text;
            }
        }
    }
}

namespace SSTool.Engine
{
    using System;
    using System.Collections.Generic;
    using System.Linq;

    /// <summary>One mod file with everything found in it.</summary>
    public sealed class ModFile
    {
        public ModFile() { Findings = new List<Finding>(); Sha512 = ModId = Name = Version = ""; }

        public string Path { get; set; }
        public string FileName { get { return Secrets.StripControl(System.IO.Path.GetFileName(Path)); } }
        public long Size { get; set; }
        public DateTime Modified { get; set; }
        public string Sha512 { get; set; }
        public string ModId { get; set; }
        public string Name { get; set; }
        public string Version { get; set; }
        public string DownloadedFrom { get; set; }
        public PublishedFile Published { get; set; }
        public List<Finding> Findings { get; private set; }

        public string DisplayName
        {
            get { return Secrets.Safe(Name.Length > 0 ? Name : Published != null ? Published.Title : FileName); }
        }
        public Verdict Worst { get { return Findings.Count == 0 ? Verdict.Info : Findings.Min(f => f.Verdict); } }
        /// <summary>Strong signs decide first, so a hidden cheat can't pass as a mod that is only disallowed.</summary>
        public Category Category
        {
            get
            {
                Finding main = Findings.Where(f => f.Category != Category.Unknown).OrderBy(f => f.Verdict <= Verdict.Suspicious ? 0 : 1).ThenBy(f => f.Category).FirstOrDefault();
                return main != null ? main.Category : Published != null && !LittleKnown ? Category.Verified : Category.Unknown;
            }
        }
        public bool LittleKnown { get; set; }
        /// <summary>The short word in front of the file name.</summary>
        public string Tag
        {
            get
            {
                switch (Category)
                {
                    case Category.Cheat: return Worst == Verdict.Detected ? "CHEAT" : "POSSIBLE CHEAT";
                    case Category.NotChecked: return "NOT CHECKED";
                    default: return Category.ToString().ToUpperInvariant();
                }
            }
        }
    }

    public sealed class ScanResult
    {
        public ScanResult() { Mods = new List<ModFile>(); General = new List<Finding>(); Coverage = new List<Coverage>(); Started = DateTime.Now; }

        public DateTime Started { get; private set; }
        public DateTime Finished { get; set; }
        public string Target { get; set; }
        public int RulesVersion { get; set; }
        public List<ModFile> Mods { get; private set; }
        /// <summary>Findings that are not about one single mod file.</summary>
        public List<Finding> General { get; private set; }
        public List<Coverage> Coverage { get; private set; }

        /// <summary>Mods whose worst finding is this one. The game itself counts as one.</summary>
        public int Items(Verdict verdict)
        {
            return Mods.Count(m => m.Findings.Count > 0 && m.Worst == verdict) + (General.Count > 0 && General.Min(f => f.Verdict) == verdict ? 1 : 0);
        }
        public int Count(Category category) { return Mods.Count(m => m.Category == category); }
        public bool Complete { get { return Coverage.All(c => c.Checked) && Items(Verdict.NotChecked) == 0; } }
    }
}

namespace SSTool.Engine
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.IO.Compression;
    using System.Linq;
    using System.Security.Cryptography;
    using System.Text;

    public sealed class ZipLayout
    {
        /// <summary>False when the zip uses a layout this check doesn't understand (such as zip64).</summary>
        public bool Readable;
        public List<string> DuplicateNames = new List<string>();
        public long HiddenBytes, HiddenAt, BytesBefore, BytesAfter;

        private const uint EndSignature = 0x06054b50, EntrySignature = 0x02014b50, LocalSignature = 0x04034b50;
        private const int EndSize = 22, EntrySize = 46, LocalSize = 30, MaxComment = 65535, DescriptorSize = 24;

        /// <summary>
        /// Looks at the raw zip structure for data that the file list doesn't mention.
        /// Normal zip programs never show such data, so it is a good place to hide something.
        /// </summary>
        public static ZipLayout Check(byte[] zip)
        {
            try { return Parse(zip); }
            catch (ArgumentException) { return new ZipLayout(); }
            catch (IndexOutOfRangeException) { return new ZipLayout(); }
            catch (OverflowException) { return new ZipLayout(); }
        }

        private static ZipLayout Parse(byte[] zip)
        {
            var unknown = new ZipLayout();
            int end = -1;
            for (int i = zip.Length - EndSize; i >= 0 && i >= zip.Length - EndSize - MaxComment; i--)
                if (U32(zip, i) == EndSignature && i + EndSize + U16(zip, i + 20) <= zip.Length) { end = i; break; }
            if (end < 0) return unknown;

            int count = U16(zip, end + 10);
            long size = U32(zip, end + 12), offset = U32(zip, end + 16);
            if (count == 0xFFFF || size == 0xFFFFFFFF || offset == 0xFFFFFFFF) return unknown;
            long list = end - size, shift = list - offset; // shift: bytes put in front of the zip
            if (list < 0 || shift < 0) return unknown;

            var result = new ZipLayout { Readable = true, BytesBefore = shift, BytesAfter = zip.Length - (end + EndSize + U16(zip, end + 20)) };
            var names = new HashSet<string>(StringComparer.Ordinal);
            var ranges = new List<KeyValuePair<long, long>>();
            long position = list;
            for (int i = 0; i < count; i++)
            {
                if (position + EntrySize > end || U32(zip, position) != EntrySignature) return unknown;
                long packed = U32(zip, position + 20), local = U32(zip, position + 42);
                int nameLength = U16(zip, position + 28);
                if (packed == 0xFFFFFFFF || local == 0xFFFFFFFF) return unknown;
                string name = Encoding.UTF8.GetString(zip, checked((int)position + EntrySize), nameLength);
                if (!names.Add(name) && !name.EndsWith("/", StringComparison.Ordinal)) result.DuplicateNames.Add(name);

                long start = local + shift;
                if (start + LocalSize > list || U32(zip, start) != LocalSignature) return unknown;
                ranges.Add(new KeyValuePair<long, long>(start, start + LocalSize + U16(zip, start + 26) + U16(zip, start + 28) + packed));
                position += EntrySize + nameLength + U16(zip, position + 30) + U16(zip, position + 32);
            }

            long previous = shift;
            foreach (KeyValuePair<long, long> range in ranges.OrderBy(r => r.Key).Concat(new[] { new KeyValuePair<long, long>(list, list) }))
            {
                long gap = range.Key - previous;
                // Up to 24 bytes is the normal size note after an entry. Padding made of zeros is normal too.
                if (gap > DescriptorSize && !OnlyZeros(zip, previous, range.Key))
                {
                    if (result.HiddenBytes == 0) result.HiddenAt = previous;
                    result.HiddenBytes += gap;
                }
                previous = Math.Max(previous, range.Value);
            }
            return result;
        }

        private static bool OnlyZeros(byte[] data, long from, long to)
        {
            for (long i = from; i < to; i++) if (data[i] != 0) return false;
            return true;
        }

        private static int U16(byte[] data, long at) { return data[at] | data[at + 1] << 8; }
        private static uint U32(byte[] data, long at) { return (uint)(data[at] | data[at + 1] << 8 | data[at + 2] << 16 | data[at + 3] << 24); }
    }

    public sealed class ClassInfo
    {
        /// <summary>Where the file is, including the jar it is in.</summary>
        public string Path;
        public string Name;
        public string Parent;
        /// <summary>Text written in the code, such as "Kill Aura".</summary>
        public List<string> Strings;
        /// <summary>Every piece of text in the class file, including names of classes and methods it uses.</summary>
        public HashSet<string> AllText;
        /// <summary>Parts of the game this class really uses, as "class.function".</summary>
        public HashSet<string> GameCalls;

        public string SimpleName { get { return Name.Substring(Name.LastIndexOf('/') + 1); } }
        public bool Uses(string text) { return AllText.Contains(text); }
    }

    /// <summary>Reads names and text from a Java class file. Never loads or runs it.</summary>
    public static class ClassReader
    {
        public static bool LooksLikeClass(byte[] data)
        {
            // A Mac program starts the same way, but has a small number where the Java version is.
            return data.Length >= 8 && data[0] == 0xCA && data[1] == 0xFE && data[2] == 0xBA && data[3] == 0xBE && (data[6] << 8 | data[7]) >= 45;
        }

        /// <summary>Null when the file is not a well formed class.</summary>
        public static ClassInfo Read(string path, byte[] data)
        {
            try { return Parse(path, data); }
            catch (ArgumentException) { return null; }
            catch (IndexOutOfRangeException) { return null; }
        }

        private static ClassInfo Parse(string path, byte[] data)
        {
            int count = U2(data, 8), position = 10;
            var text = new string[count];
            var classes = new int[count];
            var strings = new List<int>();
            var members = new List<int[]>();
            var names = new int[count];
            for (int i = 1; i < count; i++)
            {
                byte tag = data[position++];
                switch (tag)
                {
                    case 1:
                        int length = U2(data, position);
                        text[i] = ModifiedUtf8(data, position + 2, length);
                        position += 2 + length;
                        break;
                    case 7: classes[i] = U2(data, position); position += 2; break;
                    case 8: strings.Add(U2(data, position)); position += 2; break;
                    case 16: case 19: case 20: position += 2; break;
                    case 15: position += 3; break;
                    case 9: case 10: case 11: members.Add(new[] { U2(data, position), U2(data, position + 2) }); position += 4; break;
                    case 12: names[i] = U2(data, position); position += 4; break;
                    case 3: case 4: case 17: case 18: position += 4; break;
                    case 5: case 6: position += 8; i++; break;
                    default: return null;
                }
            }
            string name = text[classes[U2(data, position + 2)]];
            if (name == null) return null;
            // Walk through the fields and methods, only to be sure the file is whole.
            int at = position + 8 + 2 * U2(data, position + 6);
            for (int kind = 0; kind < 2; kind++)
            {
                int parts = U2(data, at);
                at += 2;
                for (int i = 0; i < parts; i++)
                {
                    int attributes = U2(data, at + 6);
                    at += 8;
                    for (int a = 0; a < attributes; a++) at = checked(at + 6 + (U2(data, at + 2) << 16 | U2(data, at + 4)));
                }
            }
            U2(data, at);

            return new ClassInfo
            {
                Path = path,
                Name = name,
                Parent = text[classes[U2(data, position + 4)]] ?? "",
                Strings = strings.Select(i => text[i]).Where(s => s != null).ToList(),
                AllText = new HashSet<string>(text.Where(t => t != null)),
                GameCalls = new HashSet<string>(members.Where(m => (text[classes[m[0]]] ?? "").StartsWith("net/minecraft/", StringComparison.Ordinal)).Select(m => text[classes[m[0]]] + "." + text[names[m[1]]]))
            };
        }

        private static int U2(byte[] data, int at) { return data[at] << 8 | data[at + 1]; }

        private static string ModifiedUtf8(byte[] data, int start, int length)
        {
            int end = start + length;
            if (end > data.Length) throw new ArgumentException();
            var result = new StringBuilder(length);
            for (int i = start; i < end;)
            {
                int b = data[i];
                if (b < 0x80) { result.Append((char)b); i++; }
                else if ((b & 0xE0) == 0xC0 && i + 1 < end) { result.Append((char)((b & 0x1F) << 6 | data[i + 1] & 0x3F)); i += 2; }
                else if ((b & 0xF0) == 0xE0 && i + 2 < end) { result.Append((char)((b & 0x0F) << 12 | (data[i + 1] & 0x3F) << 6 | data[i + 2] & 0x3F)); i += 3; }
                else { result.Append('\uFFFD'); i++; }
            }
            return result.ToString();
        }
    }

    /// <summary>One jar: the mod file itself, or a jar inside it.</summary>
    public sealed class JarLayer
    {
        /// <summary>Empty for the mod file itself.</summary>
        public string Path = "";
        public int Depth;
        public string Sha512 = "";
        public ModMetadata Metadata = new ModMetadata();
        public Dictionary<string, string> Manifest = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        public List<ClassInfo> Classes = new List<ClassInfo>();
        public List<string> Files = new List<string>();
        /// <summary>Programs and DLLs inside, with their content.</summary>
        public Dictionary<string, byte[]> Programs = new Dictionary<string, byte[]>();
        public ZipLayout Layout;
        public string Shown(string name) { return Path.Length == 0 ? name : Path + "!/" + name; }
    }

    public sealed class JarContent
    {
        public List<JarLayer> Layers = new List<JarLayer>();
        public List<string> DisguisedClasses = new List<string>();
        public List<string> DisguisedFiles = new List<string>();
        public List<string> Programs = new List<string>();
        public List<string> FolderClasses = new List<string>();
        /// <summary>Everything that could not be read, with the reason.</summary>
        public List<string> Problems = new List<string>();
        public JarLayer Root { get { return Layers[0]; } }
        public IEnumerable<ClassInfo> Classes { get { return Layers.SelectMany(l => l.Classes); } }
    }

    /// <summary>Opens a jar and every jar inside it, in memory. Nothing is written to disk.</summary>
    public sealed class JarReader
    {
        /// <summary>Kotlin's own library ships this one class as DebugProbesKt.bin.</summary>
        private const string KotlinDebugClass = "kotlin/coroutines/jvm/internal/DebugProbesKt";
        private static readonly string[] ProgramExtensions = { ".exe", ".bat", ".cmd", ".ps1", ".vbs", ".msi", ".scr", ".hta", ".lnk" };
        private static readonly string[] NativeExtensions = { ".dll", ".so", ".dylib", ".jnilib" };

        public int MaxDepth = 5;
        public long MaxEntry = 64L << 20;
        public long MaxTotal = 1L << 30;
        public int MaxEntries = 200000;

        private readonly JarContent _content = new JarContent();
        private long _read;
        private int _entries;
        private bool _full;

        /// <summary>Throws InvalidDataException when the file is not a readable zip. Use one reader per file.</summary>
        public JarContent Read(byte[] file)
        {
            ReadLayer(file, new JarLayer());
            return _content;
        }

        private void ReadLayer(byte[] data, JarLayer layer)
        {
            using (var zip = new ZipArchive(new MemoryStream(data, false), ZipArchiveMode.Read))
            {
                var entries = zip.Entries; // throws here when the zip is broken
                _content.Layers.Add(layer);
                foreach (ZipArchiveEntry entry in entries)
                {
                    if (++_entries > MaxEntries || _full)
                    {
                        _content.Problems.Add(layer.Shown(entry.FullName) + ": too much data, the rest of this jar was skipped");
                        _full = true;
                        return;
                    }
                    ReadEntry(layer, entry);
                }
            }
            layer.Layout = ZipLayout.Check(data);
            if (!layer.Layout.Readable) _content.Problems.Add(layer.Shown("") + "unusual zip structure, hidden data can't be ruled out");
        }

        private void ReadEntry(JarLayer layer, ZipArchiveEntry entry)
        {
            string name = entry.FullName;
            if (name.EndsWith("/", StringComparison.Ordinal))
            {
                if (entry.Length == 0) return;
                name = name.TrimEnd('/'); // Java can still load "Some.class/", most zip programs show an empty folder
                _content.FolderClasses.Add(layer.Shown(name));
            }
            layer.Files.Add(name);
            string shown = layer.Shown(name), extension = Extension(name);
            if (ProgramExtensions.Contains(extension)) _content.Programs.Add(shown);

            byte[] data;
            try { data = ReadData(entry, shown); }
            catch (Exception e)
            {
                if (!(e is InvalidDataException || e is IOException || e is NotSupportedException || e is ArgumentException)) throw;
                _content.Problems.Add(shown + ": can't be read (" + e.Message + ")");
                return;
            }
            if (data == null || data.Length < 4) return;

            if (ClassReader.LooksLikeClass(data))
            {
                ClassInfo info = ClassReader.Read(shown, data);
                if (extension != ".class" && (info == null || info.Name != KotlinDebugClass)) _content.DisguisedClasses.Add(shown);
                if (info != null) layer.Classes.Add(info); else _content.Problems.Add(shown + ": broken class file");
            }
            else if (extension == ".class") _content.Problems.Add(shown + ": named .class but is not a Java class");
            else if (data[0] == 'P' && data[1] == 'K' && data[2] == 3 && data[3] == 4)
            {
                if (extension != ".jar" && extension != ".zip") _content.DisguisedFiles.Add(shown + " (jar or zip)");
                if (layer.Depth >= MaxDepth) { _content.Problems.Add(shown + ": jars inside jars go too deep"); return; }
                try { ReadLayer(data, new JarLayer { Path = shown, Depth = layer.Depth + 1, Sha512 = Hash(data) }); }
                catch (InvalidDataException) { _content.Problems.Add(shown + ": broken jar inside this mod"); }
            }
            else if (IsProgram(data))
            {
                layer.Programs[name] = data;
                if (!NativeExtensions.Contains(extension) && !ProgramExtensions.Contains(extension)) _content.DisguisedFiles.Add(shown + " (program)");
            }
            else ReadText(layer, name, data);
        }

        private static bool IsProgram(byte[] data)
        {
            if (data[0] == 0x7F && data[1] == 'E' && data[2] == 'L' && data[3] == 'F') return true;
            if (data.Length < 0x44 || data[0] != 'M' || data[1] != 'Z') return false;
            int header = BitConverter.ToInt32(data, 0x3C);
            return header > 0 && header < data.Length - 4 && data[header] == 'P' && data[header + 1] == 'E' && data[header + 2] == 0 && data[header + 3] == 0;
        }

        private void ReadText(JarLayer layer, string name, byte[] data)
        {
            if (ModMetadata.FileNames.Contains(name))
            {
                if (!layer.Metadata.Read(name, Encoding.UTF8.GetString(data))) _content.Problems.Add(layer.Shown(name) + ": broken mod description");
            }
            else if (name.Equals("META-INF/MANIFEST.MF", StringComparison.OrdinalIgnoreCase))
            {
                foreach (string line in Encoding.UTF8.GetString(data).Replace("\r\n", "\n").Replace("\n ", "").Split('\n'))
                {
                    if (line.Length == 0) break; // only the main part, not the list of file hashes
                    int colon = line.IndexOf(':');
                    if (colon > 0) layer.Manifest[line.Substring(0, colon).Trim()] = line.Substring(colon + 1).Trim();
                }
            }
        }

        /// <summary>Counts real bytes, because a zip can lie about its sizes.</summary>
        private byte[] ReadData(ZipArchiveEntry entry, string shown)
        {
            using (Stream stream = entry.Open())
            using (var memory = new MemoryStream((int)Math.Max(0, Math.Min(entry.Length, 1 << 20))))
            {
                var buffer = new byte[81920];
                int read;
                while ((read = stream.Read(buffer, 0, buffer.Length)) > 0)
                {
                    _read += read;
                    if (memory.Length + read > MaxEntry) { _content.Problems.Add(shown + ": larger than " + (MaxEntry >> 20) + " MB, skipped"); return null; }
                    if (_read > MaxTotal) { _full = true; _content.Problems.Add(shown + ": too much data in this jar, skipped"); return null; }
                    memory.Write(buffer, 0, read);
                }
                return memory.ToArray();
            }
        }

        // Path.GetExtension fails on names that Windows doesn't allow but a zip does.
        private static string Extension(string name)
        {
            int dot = name.LastIndexOf('.');
            return dot <= name.LastIndexOf('/') ? "" : name.Substring(dot).ToLowerInvariant();
        }

        public static string Hash(byte[] data)
        {
            using (var sha = new SHA512Cng()) return BitConverter.ToString(sha.ComputeHash(data)).Replace("-", "").ToLowerInvariant();
        }
    }
}

namespace SSTool.Engine
{
    using System;
    using System.Collections.Generic;
    using System.Linq;
    using System.Text;
    using System.Text.RegularExpressions;
    using System.Web.Script.Serialization;

    /// <summary>What a mod says about itself.</summary>
    public sealed class ModMetadata
    {
        public static readonly string[] FileNames =
        {
            "fabric.mod.json", "quilt.mod.json", "META-INF/neoforge.mods.toml", "META-INF/mods.toml", "mcmod.info", "META-INF/jarjar/metadata.json"
        };

        private static readonly Regex JarPath = new Regex("\"path\"\\s*:\\s*\"([^\"]+\\.jar)\"");
        private static readonly Regex ModrinthLink = new Regex("modrinth\\.com/(?:mod|project)/([A-Za-z0-9_-]+)");
        private static readonly Regex TomlModId = new Regex("^\\s*\\[\\[mods\\]\\][^\\[]*?^\\s*modId\\s*=\\s*[\"']([^\"']+)[\"']", RegexOptions.Multiline);

        public string Id = "", Name = "", Version = "";
        public List<string> ProvidedIds = new List<string>();
        public List<string> DeclaredJars = new List<string>();
        /// <summary>Classes the mod loader starts, written with slashes.</summary>
        public List<string> StartClasses = new List<string>();
        /// <summary>Name of the project on Modrinth, when the mod links to it.</summary>
        public string Slug = "";

        public HashSet<string> Ids { get { return new HashSet<string>(ProvidedIds.Concat(new[] { Id }).Where(i => i.Length > 0)); } }

        /// <summary>Adds what one metadata file says. False when it can't be read.</summary>
        public bool Read(string fileName, string text)
        {
            try
            {
                if (Slug.Length == 0) Slug = ModrinthLink.Match(text).Groups[1].Value;
                switch (fileName)
                {
                    case "fabric.mod.json":
                        object fabric = Json.Parse(EscapeLineBreaks(text));
                        SetIdentity(Json.Text(fabric, "id"), Json.Text(fabric, "name"), Json.Text(fabric, "version"));
                        ProvidedIds.AddRange(Json.Strings(fabric, "provides"));
                        ReadStarts(Json.Get(fabric, "entrypoints") as Dictionary<string, object>);
                        DeclaredJars.AddRange(Json.List(fabric, "jars").Select(j => Json.Text(j, "file")).Where(f => f.Length > 0));
                        break;
                    case "quilt.mod.json":
                        object quilt = Json.Get(Json.Parse(EscapeLineBreaks(text)), "quilt_loader");
                        SetIdentity(Json.Text(quilt, "id"), Json.Text(Json.Get(quilt, "metadata"), "name"), Json.Text(quilt, "version"));
                        DeclaredJars.AddRange(Json.Strings(quilt, "jars"));
                        break;
                    case "META-INF/jarjar/metadata.json":
                        foreach (Match match in JarPath.Matches(text)) DeclaredJars.Add(match.Groups[1].Value);
                        break;
                    case "mcmod.info":
                        SetIdentity(Quoted(text, "\"modid\"\\s*:"), Quoted(text, "\"name\"\\s*:"), Quoted(text, "\"version\"\\s*:"));
                        break;
                    default:
                        int start = text.IndexOf("[[mods]]", StringComparison.Ordinal);
                        string part = start < 0 ? text : text.Substring(start);
                        SetIdentity(Quoted(part, "^\\s*modId\\s*="), Quoted(part, "^\\s*displayName\\s*="), Quoted(part, "^\\s*version\\s*="));
                        foreach (Match match in TomlModId.Matches(text)) ProvidedIds.Add(match.Groups[1].Value);
                        break;
                }
                return true;
            }
            catch (ArgumentException) { return false; }
            catch (InvalidOperationException) { return false; }
        }

        /// <summary>"client": ["a.b.Main", { "value": "a.b.Other::start" }]</summary>
        private void ReadStarts(Dictionary<string, object> starts)
        {
            if (starts == null) return;
            foreach (object start in starts.Values.SelectMany(v => v as object[] ?? new[] { v }))
            {
                string name = start as string ?? Json.Text(start, "value");
                if (name.Length > 0) StartClasses.Add(name.Split(new[] { "::" }, StringSplitOptions.None)[0].Replace('.', '/'));
            }
        }

        /// <summary>The first metadata file wins: one jar can carry files for several loaders.</summary>
        private void SetIdentity(string id, string name, string version)
        {
            if (id.Length == 0) return;
            if (Id.Length > 0) { ProvidedIds.Add(id); return; }
            Id = id;
            Name = name;
            Version = version;
        }

        private static string Quoted(string text, string before)
        {
            return Regex.Match(text, before + "\\s*[\"']([^\"']*)[\"']", RegexOptions.Multiline).Groups[1].Value;
        }

        // Real mods sometimes have line breaks inside text, which Fabric accepts.
        private static string EscapeLineBreaks(string text)
        {
            var result = new StringBuilder(text.Length);
            bool quoted = false;
            for (int i = 0; i < text.Length; i++)
            {
                char c = text[i];
                if (c == '\uFEFF') continue;
                if (quoted && c == '\\' && i + 1 < text.Length) { result.Append(c).Append(text[++i]); continue; }
                if (c == '"') quoted = !quoted;
                if (quoted && c < ' ') result.Append(c == '\n' ? "\\n" : c == '\t' ? "\\t" : "");
                else result.Append(c);
            }
            return result.ToString();
        }
    }
}

namespace SSTool.Engine
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Linq;
    using System.Net;
    using System.Text;
    using System.Text.RegularExpressions;
    using System.Threading;
    using System.Web.Script.Serialization;

    public sealed class PublishedFile
    {
        public string Title, Slug;
        public long Downloads;
        /// <summary>False for projects that are hidden, withdrawn or still waiting for review.</summary>
        public bool Public;
        public string Url { get { return "https://modrinth.com/project/" + Slug; } }
    }

    public sealed class ModrinthAnswer
    {
        public Dictionary<string, PublishedFile> Files = new Dictionary<string, PublishedFile>(StringComparer.OrdinalIgnoreCase);
        /// <summary>Null when every hash was looked up.</summary>
        public string Error;
    }

    /// <summary>Asks Modrinth which files it has published. Sends file hashes, and the mod name of files it doesn't know. Never files.</summary>
    public class ModrinthClient
    {
        private const string Address = "https://api.modrinth.com/v2/";
        private const int BatchSize = 200;

        public ModrinthAnswer LookUp(IEnumerable<string> sha512)
        {
            var answer = new ModrinthAnswer();
            try
            {
                string[] hashes = sha512.Where(h => h.Length == 128).Distinct().ToArray();
                for (int start = 0; start < hashes.Length; start += BatchSize)
                {
                    var question = new Dictionary<string, object> { { "hashes", hashes.Skip(start).Take(BatchSize).ToArray() }, { "algorithm", "sha512" } };
                    var versions = Json.Parse(Send("version_files", new JavaScriptSerializer().Serialize(question))) as Dictionary<string, object>;
                    if (versions == null) throw new InvalidOperationException("unexpected answer");
                    if (versions.Count == 0) continue;

                    string ids = new JavaScriptSerializer().Serialize(versions.Values.Select(v => Json.Text(v, "project_id")).Distinct());
                    var projects = Json.Parse(Send("projects?ids=" + Uri.EscapeDataString(ids), null)) as object[];
                    if (projects == null) throw new InvalidOperationException("unexpected answer");
                    var byId = projects.ToDictionary(p => Json.Text(p, "id"));
                    foreach (KeyValuePair<string, object> version in versions)
                    {
                        object project;
                        if (!byId.TryGetValue(Json.Text(version.Value, "project_id"), out project)) continue;
                        string slug = Json.Text(project, "slug"), status = Json.Text(project, "status");
                        answer.Files[version.Key] = new PublishedFile
                        {
                            Title = Json.Text(project, "title"), Slug = slug.Length > 0 ? slug : Json.Text(project, "id"),
                            Downloads = Convert.ToInt64(Json.Get(project, "downloads") ?? 0), Public = status == "approved" || status == "archived"
                        };
                    }
                }
            }
            catch (Exception e)
            {
                if (!(e is WebException || e is IOException || e is ArgumentException || e is InvalidOperationException || e is FormatException)) throw;
                answer.Error = "Modrinth lookup failed: " + e.Message;
            }
            return answer;
        }

        /// <summary>The published files this one says it is: the same file name, or else the same version. Empty when the project isn't there.</summary>
        public Dictionary<string, long> SameVersion(string project, string fileName, string version)
        {
            var found = new Dictionary<string, long>();
            if (!Regex.IsMatch(project, "^[A-Za-z0-9_-]{2,64}$")) return found;
            try
            {
                List<object> versions = (Json.Parse(Send("project/" + project + "/version", null)) as object[] ?? new object[0]).ToList();
                List<object> named = versions.SelectMany(v => Json.List(v, "files")).Where(f => Json.Text(f, "filename").Equals(fileName, StringComparison.OrdinalIgnoreCase)).ToList();
                if (named.Count == 0) named = versions.Where(v => version.Length > 2 && Json.Text(v, "version_number").Equals(version, StringComparison.OrdinalIgnoreCase)).SelectMany(v => Json.List(v, "files")).ToList();
                foreach (object file in named) found[Json.Text(file, "filename")] = Convert.ToInt64(Json.Get(file, "size") ?? 0);
            }
            catch (Exception e)
            {
                // Most mods that aren't found by their hash aren't there at all.
                if (!(e is WebException || e is IOException || e is ArgumentException || e is InvalidOperationException || e is FormatException)) throw;
            }
            return found;
        }

        /// <param name="body">Null for a plain GET.</param>
        protected virtual string Send(string path, string body)
        {
            for (int attempt = 0; ; attempt++)
            {
                try
                {
                    ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
                    var request = (HttpWebRequest)WebRequest.Create(Address + path);
                    request.UserAgent = "SSTool-ModAnalyzer/0.2";
                    request.Timeout = request.ReadWriteTimeout = 20000;
                    request.AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate;
                    if (body != null)
                    {
                        byte[] data = Encoding.UTF8.GetBytes(body);
                        request.Method = "POST";
                        request.ContentType = "application/json";
                        using (Stream stream = request.GetRequestStream()) stream.Write(data, 0, data.Length);
                    }
                    using (WebResponse response = request.GetResponse())
                    using (var reader = new StreamReader(response.GetResponseStream(), Encoding.UTF8)) return reader.ReadToEnd();
                }
                catch (WebException e)
                {
                    var response = e.Response as HttpWebResponse;
                    if (response == null || (int)response.StatusCode != 429 || attempt >= 2) throw;
                    int wait;
                    if (!int.TryParse(response.Headers["X-Ratelimit-Reset"], out wait)) wait = 5;
                    Thread.Sleep(Math.Max(1, Math.Min(wait, 30)) * 1000);
                }
            }
        }
    }
}

namespace SSTool.Engine
{
    using System;
    using System.Collections.Generic;
    using System.Globalization;
    using System.Linq;
    using System.Text;
    using System.Text.RegularExpressions;

    /// <summary>What Modrinth said about one mod file.</summary>
    public enum Origin { Published, LittleKnown, NotFound, NotLookedUp }

    /// <summary>Turns the content of one jar into findings.</summary>
    public sealed class ModRules
    {
        public const int FeaturesForSuspicious = 3;
        public const long TrustedDownloads = 10000;
        private const int MinClassesForStatistics = 20;
        private const int MinUnreadableTexts = 15, ManyClasses = 8, ManyTexts = 5;
        private static readonly string[] NameEndings = { "module", "hack", "cheat", "feature" };
        private static readonly string[] AgentKeys = { "Premain-Class", "Agent-Class", "Launcher-Agent-Class" };

        private readonly SignatureSet _signatures;
        private readonly JarContent _jar;
        private readonly List<JarLayer> _layers;
        private readonly List<ClassInfo> _classes;
        /// <summary>Texts of clients that a program or DLL inside the jar has.</summary>
        private readonly HashSet<string> _programTexts;
        private readonly List<Finding> _findings = new List<Finding>();

        private ModRules(SignatureSet signatures, JarContent jar, HashSet<string> trustedLayers)
        {
            _signatures = signatures;
            _jar = jar;
            _layers = jar.Layers.Where(l => l.Depth == 0 || !trustedLayers.Contains(l.Sha512)).ToList();
            _classes = _layers.SelectMany(l => l.Classes).ToList();
            List<byte[]> programs = _layers.SelectMany(l => l.Programs.Values).ToList();
            _programTexts = programs.Count == 0 ? new HashSet<string>() : TextsIn(programs, signatures.Clients.SelectMany(c => c.Texts).Concat(HidesWindow).Concat(Clicks));
        }

        /// <param name="trustedLayers">SHA-512 of nested jars that are published mods themselves.</param>
        public static List<Finding> Apply(SignatureSet signatures, JarContent jar, Origin origin, HashSet<string> trustedLayers)
        {
            var rules = new ModRules(signatures, jar, trustedLayers);
            if (jar.Problems.Count > 0)
                rules.Add(Verdict.NotChecked, Category.NotChecked, "Parts of this jar couldn't be read", "These parts were not analyzed, so this result is incomplete.", jar.Problems);
            rules.CheckServerRules();
            rules.CheckClients();
            // A widely used published file is byte for byte what everyone else runs, so guesses about it only cause false flags.
            if (origin == Origin.Published) return rules._findings;
            rules.CheckFeatures();
            rules.CheckGameActions();
            rules.CheckPing();
            rules.CheckIdentity();
            rules.CheckBehaviour();
            rules.CheckStructure();
            rules.CheckHiddenText();
            rules.CheckNames();
            return rules._findings;
        }

        private Finding Add(Verdict verdict, Category category, string title, string why, IEnumerable<string> proof)
        {
            var finding = new Finding(verdict, category, title, why, proof);
            _findings.Add(finding);
            return finding;
        }

        /// <summary>Adds the finding only when there is proof for it.</summary>
        private void AddIfAny(Verdict verdict, Category category, string title, string why, IEnumerable<string> proof)
        {
            List<string> lines = proof.ToList();
            if (lines.Count > 0) Add(verdict, category, title, why, lines);
        }

        private void CheckServerRules()
        {
            HashSet<string> ids = _jar.Root.Metadata.Ids;
            foreach (ServerRule rule in _signatures.ServerRules)
                AddIfAny(Verdict.ServerRules, Category.Disallowed, "Many servers forbid this mod", "It's a normal mod, so check your server's rules.", rule.Ids.Where(ids.Contains).Select(i => rule.Why));
        }

        private void CheckClients()
        {
            NameClients();
            // The features of a known client look like an unknown one too.
            if (_findings.Any(f => f.Verdict == Verdict.Detected && !IsUnknown(f))) _findings.RemoveAll(IsUnknown);
        }

        private static bool IsUnknown(Finding finding) { return Has(finding.Title, "Unknown cheat client"); }

        private void NameClients()
        {
            foreach (ClientSignature client in _signatures.Clients)
            {
                var signs = new List<List<string>>
                {
                    _jar.Layers.SelectMany(l => l.Metadata.Ids).Where(client.Ids.Contains).Distinct().Select(i => "Mod id: " + i).ToList(),
                    _jar.Classes.Where(c => client.Packages.Any(p => Starts(c.Name, p)) || IsWhole(client.Classes, c.Name)).Take(5).Select(c => "Class: " + c.Path).ToList(),
                    _jar.Layers.Select(l => FilesOf(client, l)).FirstOrDefault(f => f.Count > 0) ?? new List<string>(),
                    TextsOf(client)
                };
                // A renamed copy keeps the sentences of its menu.
                bool own = !client.Untested && signs[3].Count >= ManyTexts;
                signs.RemoveAll(s => s.Count == 0);
                IEnumerable<string> proof = signs.SelectMany(s => s);
                // An addon names a few classes of a client, only the client itself has this many.
                bool many = !client.Weak && _jar.Classes.Count(c => client.Packages.Any(p => Starts(c.Name, p))) >= ManyClasses;
                if (signs.Count > 1 || many || own) Add(Verdict.Detected, Category.Cheat, (client.Name.StartsWith("Unknown", StringComparison.Ordinal) ? "" : "Known cheat client: ") + client.Name, "Several separate signs in this file belong to this cheat client.", proof);
                else if (!client.Weak) AddIfAny(Verdict.Suspicious, Category.Cheat, "One sign of " + client.Name, "A copy or an addon of this cheat client can have it too.", proof);
            }
        }

        /// <summary>One file per form, or nothing when a form has no match in this jar.</summary>
        private static List<string> FilesOf(ClientSignature client, JarLayer layer)
        {
            List<string> found = client.Files.Select(form => layer.Files.FirstOrDefault(f => form.IsMatch(f))).Where(f => f != null).ToList();
            return found.Count == client.Files.Count ? found.Select(f => "File: " + layer.Shown(f)).ToList() : new List<string>();
        }

        private List<string> TextsOf(ClientSignature client)
        {
            if (client.Texts.Count == 0) return new List<string>();
            List<string> found = client.Texts.Where(t => _jar.Classes.Any(c => c.AllText.Contains(t)) || _programTexts.Contains(t) || t.IndexOf('.') > 0 && _jar.Layers.Any(l => l.Files.Any(f => f == t || f.EndsWith("/" + t, StringComparison.Ordinal)))).ToList();
            return found.Count >= client.Needs ? found.Take(ManyTexts).Select(t => "Text: " + t).ToList() : new List<string>();
        }

        /// <summary>What a class can be named after: "KillAuraHack" and "ModuleKillAura" are also "KillAura".</summary>
        private static IEnumerable<string> NamesOf(string simpleName)
        {
            string name = simpleName.Substring(simpleName.LastIndexOf('$') + 1);
            return new[] { name }.Concat(NameEndings.Where(e => name.Length > e.Length && name.EndsWith(e, StringComparison.OrdinalIgnoreCase)).Select(e => name.Substring(0, name.Length - e.Length)))
                .Concat(name.StartsWith("Module", StringComparison.Ordinal) && name.Length > 6 ? new[] { name.Substring(6) } : new string[0]);
        }

        /// <summary>The cheat features these classes are named after.</summary>
        public static List<string> FeaturesOf(SignatureSet signatures, IEnumerable<string> simpleNames)
        {
            var found = new SortedSet<string>(StringComparer.Ordinal);
            foreach (string name in simpleNames.SelectMany(NamesOf))
            {
                FoldedWord word = FoldedWord.Fold(name);
                string feature;
                if (word != null && signatures.Features.TryGetValue(word.Key, out feature)) found.Add(feature);
            }
            return found.ToList();
        }

        private void CheckFeatures()
        {
            var found = new Dictionary<string, string>();
            var disguised = new List<string>();
            Action<string, string> match = (text, where) =>
            {
                FoldedWord word = FoldedWord.Fold(text);
                string feature;
                if (word == null || !_signatures.Features.TryGetValue(word.Key, out feature)) return;
                if (!found.ContainsKey(feature)) found[feature] = where;
                if (word.Disguised) disguised.Add(feature + ": " + where);
            };
            foreach (ClassInfo info in _classes)
            {
                foreach (string text in info.Strings) match(text, "Text \"" + text + "\" in " + info.Path);
                foreach (string name in NamesOf(info.SimpleName)) match(name, "Class " + info.Path);
            }

            string names = string.Join(", ", found.Keys.OrderBy(k => k));
            AddIfAny(Verdict.Suspicious, Category.Cheat, "Cheat names written with look-alike characters", "Normal mods have no reason to hide a feature name this way.", disguised);
            if (found.Count >= FeaturesForSuspicious) Add(Verdict.Suspicious, Category.Cheat, found.Count + " cheat feature names", "Found: " + names + ".", found.Values).Names.AddRange(found.Keys.OrderBy(k => k));
            else AddIfAny(Verdict.Info, Category.Unknown, "Cheat feature name: " + names, "Too little to mean anything alone. Harmless mods use such names too.", found.Values);
        }

        /// <summary>What a mod does in the game. A cheat can encrypt its texts and rename itself, but not the functions of Minecraft.</summary>
        private void CheckGameActions()
        {
            Func<string, List<string>> where = action => _classes.Where(c => c.GameCalls.Overlaps(_signatures.GameActions[action])).Select(c => c.Path).ToList();
            List<string> attacks = where("attack"), turns = where("turn"), moves = where("move");
            if (attacks.Count == 0 || turns.Count + moves.Count == 0) return;
            Func<string, List<string>, IEnumerable<string>> lines = (what, classes) => classes.Take(3).Select(c => what + ": " + c);
            Add(Verdict.Suspicious, Category.Cheat, "Can fight by itself", "Its code attacks and also " + (turns.Count > 0 ? "turns the camera." : "sends made-up movement."),
                lines("Attacks", attacks).Concat(lines("Turns the camera", turns)).Concat(lines("Sends made-up movement", moves)));
        }

        // The server sends a number and measures how long the answer takes. Whoever holds back the answer chooses the ping.
        private static readonly string[] PingAnswers = { "net/minecraft/class_2827", "net/minecraft/network/protocol/common/ServerboundKeepAlivePacket", "net/minecraft/network/protocol/game/ServerboundKeepAlivePacket", "net/minecraft/network/play/client/C00PacketKeepAlive", "net/minecraft/network/play/client/CPacketKeepAlive", "net/minecraft/network/play/client/CKeepAlivePacket" };
        private static readonly string[] PingQuestions = { "net/minecraft/class_2670", "net/minecraft/network/protocol/common/ClientboundKeepAlivePacket", "net/minecraft/network/protocol/game/ClientboundKeepAlivePacket" };

        private void CheckPing()
        {
            List<string> found = _classes.Where(c => PingAnswers.Any(p => c.AllText.Contains(p)) || PingQuestions.Any(q => c.AllText.Any(t => t.StartsWith("(L" + q + ";Lorg/spongepowered/asm/mixin/injection/callback/CallbackInfo", StringComparison.Ordinal)))).Select(c => c.Path).ToList();
            AddIfAny(Verdict.Suspicious, Category.Cheat, "Can fake the ping", "It uses the packet the server measures the ping with. Replay and version mods can do this too.", found);
        }

        private void CheckIdentity()
        {
            string id = _jar.Root.Metadata.Id;
            List<string> packages;
            if (!_signatures.RealPackages.TryGetValue(id, out packages) || !_jar.Classes.Any() || _jar.Classes.Any(c => packages.Any(p => Starts(c.Name, p)))) return;
            Add(Verdict.Suspicious, Category.Tampered, "Says it is " + id + ", but isn't", "None of the real mod's code is inside.",
                new[] { "Expected code in: " + string.Join(", ", packages) }.Concat(_jar.Classes.Take(5).Select(c => "Found class: " + c.Path)));
        }

        private void CheckBehaviour()
        {
            AddIfAny(Verdict.Suspicious, Category.Risky, "Sends messages to Discord or Telegram", "Account stealers send data this way. A few honest mods do it for chat links.",
                _classes.Where(c => c.AllText.Any(t => Has(t, "/api/webhooks/") || Has(t, "api.telegram.org/bot"))).Select(c => c.Path));

            // Known libraries do this for honest reasons. A cheat could borrow their names, so it's still shown as info.
            List<ClassInfo> loaders = _classes.Where(LoadsCode).ToList();
            List<ClassInfo> remote = loaders.Where(c => UsesWeb(c) && !_signatures.CodeLibraries.Any(l => Starts(c.Name, l))).ToList();
            AddIfAny(Verdict.Suspicious, Category.Risky, "Can run code from the internet", "The same class talks to the web and loads new code. This file doesn't show what it loads.", remote.Select(c => c.Path));
            if (remote.Count == 0) AddIfAny(Verdict.Info, Category.Unknown, "Loads code while running", "Some libraries do this too.", loaders.Select(c => c.Path));

            AddIfAny(Verdict.Suspicious, Category.Risky, "Can hide a window from screen sharing", "Discord and AnyDesk don't show that window.", Users(HidesWindow));
            AddIfAny(Verdict.Suspicious, Category.Risky, "Can click and press keys by itself", "It sends them to Windows, like a macro.", Users(Clicks));
            AddIfAny(Verdict.Suspicious, Category.Risky, "Can add other mods while the game starts", "They don't have to be in the mods folder.", _classes.Where(c => c.Uses("addToClassPath")).Select(c => c.Path));
            // Broken classes are missing in the list too, so then it's not sure.
            var have = new HashSet<string>(_jar.Classes.Select(c => c.Name));
            if (_jar.Problems.Count == 0) AddIfAny(Verdict.Suspicious, Category.Risky, "Starts code that isn't in the file", "It has to come from somewhere else.", _jar.Root.Metadata.StartClasses.Where(c => !have.Contains(c)).Distinct());

            AddIfAny(Verdict.Suspicious, Category.Risky, "Starts Windows commands", "A client mod rarely needs the command line.",
                _classes.Where(c => (c.Uses("java/lang/ProcessBuilder") || (c.Uses("java/lang/Runtime") && c.Uses("exec")))
                    && c.Strings.Any(s => Has(s, "cmd.exe") || Has(s, "powershell") || Has(s, "cmd /c"))).Select(c => c.Path));
        }

        private static readonly string[] HidesWindow = { "SetWindowDisplayAffinity" };
        private static readonly string[] Clicks = { "SendInput", "mouse_event", "keybd_event", "java/awt/Robot" };

        /// <summary>Classes and DLLs that use one of these. JNA and LWJGL only list every function of Windows.</summary>
        private IEnumerable<string> Users(string[] functions)
        {
            return _classes.Where(c => !Starts(c.Name, "com/sun/jna/") && !Starts(c.Name, "org/lwjgl/") && functions.Any(c.Uses)).Select(c => c.Path)
                .Concat(functions.Where(_programTexts.Contains).Select(f => f + " in a DLL"));
        }

        /// <summary>The texts that are in one of these files. One pass per file, by the first four letters.</summary>
        private static HashSet<string> TextsIn(List<byte[]> files, IEnumerable<string> texts)
        {
            var found = new HashSet<string>();
            Dictionary<int, KeyValuePair<string, byte[]>[]> starts = texts.Where(t => t.Length >= 9).Distinct().Select(t => new KeyValuePair<string, byte[]>(t, Encoding.UTF8.GetBytes(t)))
                .GroupBy(t => BitConverter.ToInt32(t.Value, 0)).ToDictionary(g => g.Key, g => g.ToArray());
            foreach (byte[] file in files)
                for (int i = 0; i + 4 <= file.Length; i++)
                {
                    KeyValuePair<string, byte[]>[] candidates;
                    if (!starts.TryGetValue(file[i] | file[i + 1] << 8 | file[i + 2] << 16 | file[i + 3] << 24, out candidates)) continue;
                    foreach (KeyValuePair<string, byte[]> text in candidates)
                    {
                        int k = 4;
                        while (k < text.Value.Length && i + k < file.Length && file[i + k] == text.Value[k]) k++;
                        if (k == text.Value.Length) found.Add(text.Key);
                    }
                }
            return found;
        }

        private static bool UsesWeb(ClassInfo c) { return c.Uses("java/net/URL") || c.Uses("java/net/http/HttpClient") || c.Uses("java/net/HttpURLConnection"); }

        private static bool LoadsCode(ClassInfo c)
        {
            return c.Uses("defineHiddenClass") || c.Uses("defineAnonymousClass")
                || (c.Uses("defineClass") && (c.Uses("java/lang/invoke/MethodHandles$Lookup") || c.Uses("sun/misc/Unsafe") || c.Parent == "java/lang/ClassLoader"));
        }

        private void CheckStructure()
        {
            Func<JarLayer, IEnumerable<string>> agent = l => AgentKeys.Where(l.Manifest.ContainsKey).Select(k => l.Shown("META-INF/MANIFEST.MF") + ": " + k + " = " + l.Manifest[k]);
            AddIfAny(Verdict.Suspicious, Category.Risky, "This mod is also a Java agent", "An agent can change any code in the game. Normal mods don't need that.", _layers.Where(l => l.Depth == 0).SelectMany(agent));
            AddIfAny(Verdict.Info, Category.Unknown, "A library inside can work as a Java agent", "Normal for some libraries, such as Kotlin's.", _layers.Where(l => l.Depth > 0).SelectMany(agent));

            AddIfAny(Verdict.Suspicious, Category.Tampered, "Files dressed up as folders", "Java can load them, but zip programs show an empty folder.", _jar.FolderClasses);
            AddIfAny(Verdict.Suspicious, Category.Tampered, "Java code with a false file type", "Code was stored under another name.", _jar.DisguisedClasses);
            AddIfAny(Verdict.Info, Category.Unknown, "Jars or programs with another file type", "Can be a normal data file, or something hidden.", _jar.DisguisedFiles);
            AddIfAny(Verdict.Suspicious, Category.Risky, "Windows program or script inside", "A mod has no normal reason to carry one.", _jar.Programs);

            List<JarLayer> known = _layers.Where(l => l.Layout != null).ToList();
            AddIfAny(Verdict.Suspicious, Category.Tampered, "Data the file list doesn't mention", "Zip programs don't show this data.",
                known.Where(l => l.Layout.HiddenBytes > 0).Select(l => l.Shown("") + l.Layout.HiddenBytes + " bytes at " + l.Layout.HiddenAt));
            AddIfAny(Verdict.Info, Category.Unknown, "Extra data around the zip", "Java ignores it, but something can be stored there.",
                known.Where(l => l.Layout.BytesBefore > 0 || l.Layout.BytesAfter > 0).Select(l => l.Shown("") + l.Layout.BytesBefore + " bytes before, " + l.Layout.BytesAfter + " bytes after"));
            AddIfAny(Verdict.Info, Category.Unknown, "Same file name twice in the jar", "Tools can show one copy while the game loads the other.", known.SelectMany(l => l.Layout.DuplicateNames.Select(l.Shown)));
            AddIfAny(Verdict.Info, Category.Unknown, "Jars inside that the mod doesn't declare", "The mod loader won't load these by itself.",
                _jar.Layers.Where(l => l.Depth == 1 && !_jar.Root.Metadata.DeclaredJars.Contains(l.Path)).Select(l => l.Path));
        }

        private void CheckHiddenText()
        {
            foreach (JarLayer layer in _layers)
            {
                List<string> texts = layer.Classes.SelectMany(c => c.Strings).Where(s => s.Length >= 4).Distinct().ToList();
                int unreadable = texts.Count(IsUnreadable);
                if (unreadable < MinUnreadableTexts || unreadable * 100 < texts.Count * 20) continue;
                Add(Verdict.Suspicious, Category.Obfuscated, "The text in the code is encrypted", "Someone hid the text, so the name checks can't read it. Paid mods sometimes do this too.",
                    new[] { (layer.Path.Length == 0 ? "This jar" : layer.Path) + ": " + unreadable + " of " + texts.Count + " texts are unreadable" });
            }
        }

        /// <summary>Encrypted text is full of control characters and code points that no language uses.
        /// Characters 1 and 2 don't count: Java uses them as placeholders when it joins text.</summary>
        private static bool IsUnreadable(string text)
        {
            int bad = 0;
            foreach (char c in text)
            {
                if (c == '\n' || c == '\r' || c == '\t' || c == '\u0001' || c == '\u0002') continue;
                UnicodeCategory kind = CharUnicodeInfo.GetUnicodeCategory(c);
                if (c >= '\uFFF0' || kind == UnicodeCategory.Control || kind == UnicodeCategory.OtherNotAssigned || kind == UnicodeCategory.PrivateUse) bad++;
            }
            return bad > 0 && bad * 100 >= text.Length * 5;
        }

        private void CheckNames()
        {
            AddIfAny(Verdict.Info, Category.Obfuscated, "Marks of an obfuscator", "The code was scrambled with a known tool.",
                _signatures.Obfuscators.Where(o => _classes.Any(c => Has(c.Name, o) || c.Strings.Any(s => Has(s, o + " obfuscator")))));

            // Per package group, so libraries packed into the same jar don't water it down.
            var lines = new List<string>();
            foreach (IGrouping<string, ClassInfo> group in _jar.Root.Classes.GroupBy(c => PackageGroup(c.Name)))
            {
                int total = group.Count(), odd = group.Count(c => IsOddName(c.SimpleName));
                if (total >= MinClassesForStatistics && odd * 100 >= total * 40) lines.Add((group.Key.Length == 0 ? "(no package)" : group.Key) + ": " + odd + " of " + total + " classes");
            }
            AddIfAny(Verdict.Info, Category.Obfuscated, "Scrambled class names", "The names mean nothing, so the name checks see less in this mod.", lines);
        }

        private static string PackageGroup(string name)
        {
            string[] parts = name.Split('/');
            return string.Join("/", parts.Take(Math.Min(2, parts.Length - 1)));
        }

        private static bool IsOddName(string name)
        {
            if (name.Length > 0 && name[0] >= '0' && name[0] <= '9') return true; // can't be written in Java source code
            string last = name.Substring(name.LastIndexOf('$') + 1);
            if (last.Length > 0 && last.All(c => c >= '0' && c <= '9')) last = name.Split('$')[0]; // Outer$1 is a normal unnamed class
            return last.Length <= 2 || last.Any(c => c > 127) || last.All(c => "Il1O0_".IndexOf(c) >= 0);
        }

        private static bool IsWhole(Regex form, string name)
        {
            Match match = form == null ? Match.Empty : form.Match(name);
            return match.Success && match.Length == name.Length;
        }

        private static bool Starts(string text, string start) { return text.StartsWith(start, StringComparison.Ordinal); }
        private static bool Has(string text, string part) { return text.IndexOf(part, StringComparison.OrdinalIgnoreCase) >= 0; }
    }
}

namespace SSTool.Engine
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Linq;
    using System.Threading;
    using System.Threading.Tasks;

    public sealed class FoundFile
    {
        public string Path;
        public long Size;
        public DateTime Modified, Created;
        /// <summary>LoadedByName is false when the name doesn't end in .jar, so the mod loader skips it.</summary>
        public bool Hidden, LoadedByName, InSubfolder;
    }

    /// <summary>Finds every jar in the mod folders by content, whatever its name is.</summary>
    public sealed class ModCollector
    {
        private const int MaxFolderDepth = 6;
        private readonly Dictionary<string, FoundFile> _files = new Dictionary<string, FoundFile>(StringComparer.OrdinalIgnoreCase);
        public readonly List<string> Problems = new List<string>();
        public List<FoundFile> Files { get { return _files.Values.OrderBy(f => f.Path, StringComparer.OrdinalIgnoreCase).ToList(); } }

        public ModCollector(IEnumerable<string> folders, IEnumerable<string> extras)
        {
            foreach (string folder in folders)
                if (File.Exists(folder)) Add(folder, false); else Walk(folder, 0);
            foreach (string extra in extras)
            {
                if (Directory.Exists(extra)) Walk(extra, 0);
                else if (File.Exists(extra)) Add(extra, false);
                else Problems.Add(extra + ": named in the start options, but not there");
            }
        }

        private void Walk(string folder, int depth)
        {
            try
            {
                foreach (string file in Directory.GetFiles(folder)) Add(file, depth > 0);
                foreach (string child in Directory.GetDirectories(folder))
                {
                    if (depth < MaxFolderDepth) Walk(child, depth + 1); else Problems.Add(child + ": folders go too deep");
                }
            }
            catch (IOException e) { Problems.Add(folder + ": " + e.Message); }
            catch (UnauthorizedAccessException e) { Problems.Add(folder + ": " + e.Message); }
        }

        private void Add(string path, bool inSubfolder)
        {
            try
            {
                var info = new FileInfo(path);
                bool jarName = info.Extension.Equals(".jar", StringComparison.OrdinalIgnoreCase);
                if ((!jarName && !StartsLikeZip(path)) || _files.ContainsKey(info.FullName)) return;
                _files[info.FullName] = new FoundFile
                {
                    Path = info.FullName, Size = info.Length, Modified = info.LastWriteTime, Created = info.CreationTime,
                    Hidden = (info.Attributes & FileAttributes.Hidden) != 0, LoadedByName = jarName, InSubfolder = inSubfolder
                };
            }
            catch (IOException e) { Problems.Add(path + ": " + e.Message); }
            catch (UnauthorizedAccessException e) { Problems.Add(path + ": " + e.Message); }
        }

        private static bool StartsLikeZip(string path)
        {
            using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                return stream.ReadByte() == 'P' && stream.ReadByte() == 'K' && stream.ReadByte() == 3 && stream.ReadByte() == 4;
        }
    }

    /// <summary>Runs the whole mod check on another thread. Only reads files.</summary>
    public sealed class ModScan
    {
        private const long MaxFile = 512L << 20, SizeMargin = 20 << 10;
        private const int MaxCompared = 60;
        private static readonly string[] BuiltInIds = { "java", "minecraft", "fabricloader", "quilt_loader", "mixinextras" };

        private sealed class Opened
        {
            public FoundFile File;
            public ModFile Mod;
            public JarContent Jar;
        }

        private readonly SignatureSet _signatures;
        private readonly ModrinthClient _modrinth;
        private readonly RunningGame _game;
        private readonly List<string> _folders;
        private int _done;

        /// <param name="modrinth">Null to work without internet.</param>
        /// <param name="game">Null when a folder is checked.</param>
        public ModScan(SignatureSet signatures, ModrinthClient modrinth, RunningGame game, string folder)
        {
            _signatures = signatures;
            _modrinth = modrinth;
            _game = game;
            _folders = game != null ? game.ModFolders : new List<string> { folder };
            Step = "Looking for mods";
        }

        /// <summary>Where to look for leftovers of cheat clients. Null means this PC.</summary>
        public Dictionary<string, string> Places;

        /// <summary>The scanner checks the start options and the hosts file itself.</summary>
        public bool OnlyMods;

        // Read by the console while the check runs.
        public volatile string Step;
        public volatile int Total;
        public int Done { get { return _done; } }

        public Task<ScanResult> Start() { return Task.Factory.StartNew<ScanResult>(Run, TaskCreationOptions.LongRunning); }

        public ScanResult Run()
        {
            var result = new ScanResult { RulesVersion = _signatures.Version, Target = Secrets.Safe(_game != null ? _game.ToString() : _folders[0]) };
            var collected = new ModCollector(_folders, _game != null ? _game.ExtraMods : new List<string>());
            List<FoundFile> files = collected.Files;
            result.Coverage.Add(new Coverage("Mod files", _folders.Count > 0 && collected.Problems.Count == 0, _folders.Count == 0 ? "mods folder not found" : files.Count + " found"));
            if (collected.Problems.Count > 0) result.General.Add(new Finding(Verdict.NotChecked, "Some folders or files couldn't be opened", "They were not analyzed.", collected.Problems));

            Total = files.Count;
            var opened = new Opened[files.Count];
            var parallel = new ParallelOptions { MaxDegreeOfParallelism = Math.Max(1, Math.Min(4, Environment.ProcessorCount / 2)) };
            Parallel.For(0, files.Count, parallel, i =>
            {
                Step = System.IO.Path.GetFileName(files[i].Path);
                opened[i] = Open(files[i]);
                Interlocked.Increment(ref _done);
            });

            Step = "Asking Modrinth";
            ModrinthAnswer answer = AskModrinth(opened, result);
            var trusted = new HashSet<string>(answer.Files.Where(f => IsTrusted(f.Value)).Select(f => f.Key), StringComparer.OrdinalIgnoreCase);
            if (_modrinth != null && answer.Error == null)
                Parallel.ForEach(opened.Where(o => o.Jar != null && !answer.Files.ContainsKey(o.Mod.Sha512)).Take(MaxCompared), parallel, CompareSize);
            Step = "Checking the code";
            Parallel.ForEach(opened, parallel, item => Judge(item, answer, trusted));
            result.Mods.AddRange(opened.Select(o => o.Mod));

            if (_game != null)
            {
                if (!OnlyMods) CheckStartOptions(result);
                CompareWithLog(opened, result);
            }
            if (!OnlyMods) result.General.AddRange(HostsFile.OnThisPc(l => l.IndexOf("modrinth", StringComparison.OrdinalIgnoreCase) >= 0 || _signatures.IsHost(l), DateTime.MaxValue));
            LookForTraces(result);
            result.Finished = DateTime.Now;
            return result;
        }

        private void LookForTraces(ScanResult result)
        {
            Dictionary<string, string> places = Places ?? Traces.PlacesOnThisPc(GameFolder());
            List<ClientSignature> clients = _signatures.Clients.Where(c => c.Traces.Count > 0).ToList();
            List<Finding> found = clients.Select(c => Traces.Find(c, places)).Where(f => f != null).ToList();
            result.General.AddRange(found);
            result.Coverage.Add(new Coverage("Leftovers of cheats", true, found.Count + " of " + clients.Count + " known clients left files on this PC"));
        }

        private string GameFolder()
        {
            if (_game != null) return _game.GameFolder;
            string folder = _folders[0].TrimEnd('\\', '/');
            return Path.GetFileName(folder).Equals("mods", StringComparison.OrdinalIgnoreCase) ? Path.GetDirectoryName(folder) : null;
        }

        private static Opened Open(FoundFile file)
        {
            var mod = new ModFile { Path = file.Path, Size = file.Size, Modified = file.Modified, DownloadedFrom = Windows.DownloadedFrom(file.Path) };
            var item = new Opened { File = file, Mod = mod };
            try
            {
                if (file.Size > MaxFile) throw new InvalidDataException("larger than " + (MaxFile >> 20) + " MB");
                byte[] data; // one read, so the hash and the content are of the same file
                using (var stream = new FileStream(file.Path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                using (var memory = new MemoryStream((int)stream.Length)) { stream.CopyTo(memory); data = memory.ToArray(); }
                mod.Sha512 = JarReader.Hash(data);
                JarContent jar = new JarReader().Read(data);
                mod.ModId = jar.Root.Metadata.Id;
                mod.Name = jar.Root.Metadata.Name;
                mod.Version = jar.Root.Metadata.Version;
                item.Jar = jar;
            }
            // Any error at all: one crafted jar must never stop the check of the others.
            catch (Exception e) { mod.Findings.Add(new Finding(Verdict.NotChecked, "This file couldn't be opened", "It was not analyzed: " + e.Message, null)); }
            return item;
        }

        private ModrinthAnswer AskModrinth(Opened[] opened, ScanResult result)
        {
            if (_modrinth == null)
            {
                result.Coverage.Add(new Coverage("Modrinth lookup", false, "switched off"));
                return new ModrinthAnswer { Error = "switched off" };
            }
            IEnumerable<string> nested = opened.Where(o => o.Jar != null).SelectMany(o => o.Jar.Layers.Skip(1).Select(l => l.Sha512));
            ModrinthAnswer answer = _modrinth.LookUp(opened.Select(o => o.Mod.Sha512).Concat(nested));
            result.Coverage.Add(new Coverage("Modrinth lookup", answer.Error == null, answer.Error ?? opened.Count(o => answer.Files.ContainsKey(o.Mod.Sha512)) + " of " + opened.Length + " files are published there"));
            return answer;
        }

        /// <summary>A cheat packed into a real mod makes the file bigger than the one on Modrinth.</summary>
        private void CompareSize(Opened item)
        {
            ModMetadata about = item.Jar.Root.Metadata;
            string name = System.Text.RegularExpressions.Regex.Replace(item.Mod.FileName, @"( \(\d+\))?\.jar(\.disabled)?$", ".jar", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
            foreach (string project in new[] { about.Slug, about.Id }.Where(p => p.Length > 0).Distinct())
            {
                Dictionary<string, long> real = _modrinth.SameVersion(project, name, about.Version);
                if (real.Count == 0) continue;
                KeyValuePair<string, long> biggest = real.OrderByDescending(f => f.Value).First();
                if (item.Mod.Size > biggest.Value + biggest.Value / 5 + SizeMargin)
                    item.Mod.Findings.Add(new Finding(Verdict.Suspicious, Category.Tampered, "Bigger than the real mod", "Something was added to it.",
                        new[] { "This file: " + (item.Mod.Size >> 10) + " KB", "On Modrinth: " + (biggest.Value >> 10) + " KB, " + biggest.Key }));
                return;
            }
        }

        private static bool IsTrusted(PublishedFile file) { return file.Public && file.Downloads >= ModRules.TrustedDownloads; }

        private void Judge(Opened item, ModrinthAnswer answer, HashSet<string> trusted)
        {
            FoundFile file = item.File;
            ModFile mod = item.Mod;
            Action<Verdict, string, string, string[]> add = (verdict, title, why, proof) => mod.Findings.Add(new Finding(verdict, title, why, proof));
            PublishedFile published;
            answer.Files.TryGetValue(mod.Sha512, out published);
            mod.Published = published;
            mod.LittleKnown = published != null && !IsTrusted(published);
            Origin origin = published != null ? (IsTrusted(published) ? Origin.Published : Origin.LittleKnown) : answer.Error == null ? Origin.NotFound : Origin.NotLookedUp;

            if (item.Jar != null)
            {
                try { mod.Findings.AddRange(ModRules.Apply(_signatures, item.Jar, origin, trusted)); }
                catch (Exception e) { add(Verdict.NotChecked, "The rules failed on this file", "It was not fully analyzed: " + e.Message, null); }
            }
            if (origin == Origin.NotLookedUp && mod.Sha512.Length > 0) add(Verdict.NotChecked, "Not compared with Modrinth", "Can't tell if this is a published mod.", null);
            else if (origin == Origin.NotFound) add(Verdict.Info, "Not on Modrinth", "Can be from CurseForge or GitHub, or a private or changed mod.", null);
            else if (origin == Origin.LittleKnown)
                add(Verdict.Info, "Little known mod", published.Downloads + " downloads on Modrinth" + (published.Public ? "" : ", not listed publicly") + ". Anyone can upload there.", null);

            CheckSettings(mod);
            if (!file.LoadedByName) add(Verdict.Info, "Not named .jar", "The mod loader skips it under this name. It may have been switched off or renamed.", null);
            if (file.InSubfolder) add(Verdict.Info, "In a subfolder", "Fabric doesn't load mods from subfolders, Quilt and Forge can.", null);
            if (file.Hidden) add(Verdict.Info, "Hidden file", "The file is marked as hidden in Windows.", null);
            if (_game != null && (file.Modified > _game.Started || file.Created > _game.Started))
                mod.Findings.Add(new Finding(Verdict.Suspicious, Category.Tampered, "Changed or added after the game started", "The game may be running another version of this file.", new[]
                {
                    "Game started: " + _game.Started.ToString("yyyy-MM-dd HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture), "File changed: " + file.Modified.ToString("yyyy-MM-dd HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture), "File created here: " + file.Created.ToString("yyyy-MM-dd HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture)
                }));
        }

        /// <summary>Some normal mods can cheat when a setting is on. They save it when their menu is closed or the player leaves the world.</summary>
        private void CheckSettings(ModFile mod)
        {
            string game = GameFolder();
            if (game == null) return;
            foreach (ModSettings known in _signatures.ModSettings.Where(m => m.Id == mod.ModId))
            {
                string path = Path.Combine(game, "config", known.File);
                try
                {
                    if (!File.Exists(path)) continue;
                    List<string> on = known.On(string.Join("\n", LogReader.ReadLines(path)));
                    if (on.Count == 0) continue;
                    // First, so the scanner takes it as the title.
                    mod.Findings.Insert(0, new Finding(Verdict.ServerRules, Category.Disallowed, on.Count == 1 ? on[0] + " is switched on" : on.Count + " cheat functions are switched on", "", on.Concat(new[] { "Settings: " + path })));
                }
                catch (Exception e)
                {
                    if (!(e is IOException || e is UnauthorizedAccessException || e is ArgumentException || e is InvalidOperationException)) throw;
                    mod.Findings.Add(new Finding(Verdict.NotChecked, "The settings of this mod couldn't be read", e.Message, new[] { path }));
                }
            }
        }

        private void CheckStartOptions(ScanResult result)
        {
            string[] starts = { "-javaagent:", "-agentpath:", "-agentlib:", "-Xbootclasspath" };
            List<string> agents = _game.Command.Arguments.Where(a => starts.Any(s => a.StartsWith(s, StringComparison.OrdinalIgnoreCase))).ToList();
            // The Modrinth App starts every game with its own agent.
            List<string> known = agents.Where(a => a.IndexOf("theseus", StringComparison.OrdinalIgnoreCase) >= 0 && _game.Launcher == "Modrinth App").ToList();
            List<string> unknown = agents.Except(known).ToList();
            if (known.Count > 0) result.General.Add(new Finding(Verdict.Info, "Launcher's own Java agent", "Normal for the Modrinth App. Check the path if in doubt.", known));
            if (unknown.Count > 0) result.General.Add(new Finding(Verdict.Suspicious, "Extra code loaded by the start options", "This can change any code in the game. Some launchers do it too, so check the file.", unknown));
            if (_game.ExtraMods.Count > 0) result.General.Add(new Finding(Verdict.Suspicious, "Mods loaded from outside the mods folder", "The start options add these.", _game.ExtraMods));

            var variables = new List<string>();
            foreach (string name in new[] { "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS" })
                foreach (EnvironmentVariableTarget target in new[] { EnvironmentVariableTarget.User, EnvironmentVariableTarget.Machine })
                {
                    string value = Environment.GetEnvironmentVariable(name, target);
                    if (!string.IsNullOrEmpty(value)) variables.Add(name + " (" + target + ") = " + value);
                }
            if (variables.Count > 0)
                result.General.Add(new Finding(variables.Any(v => v.IndexOf("agent", StringComparison.OrdinalIgnoreCase) >= 0) ? Verdict.Suspicious : Verdict.Info,
                    "Windows adds options to every Java program", "Set in the Windows environment variables.", variables));
            result.Coverage.Add(new Coverage("Start options", true, _game.Command.Arguments.Count + " options"));
        }

        private void CompareWithLog(Opened[] opened, ScanResult result)
        {
            List<LoadedMod> loaded = null;
            string note = "no log file", log = _game.LogFile;
            try
            {
                if (log != null && File.Exists(log))
                {
                    // An old log says nothing about the game that runs now.
                    if (File.GetLastWriteTime(log) < _game.Started) note = "the log is older than this game";
                    else if ((loaded = LogReader.Of(_game).Select(l => LogReader.LoadedMods(LogReader.ReadLines(l))).FirstOrDefault(m => m != null)) == null) note = "the log has no list of loaded mods (normal for Forge)";
                }
            }
            catch (IOException e) { note = e.Message; }
            catch (InvalidDataException e) { note = e.Message; }
            catch (UnauthorizedAccessException e) { note = e.Message; }
            if (loaded == null) { result.Coverage.Add(new Coverage("Loaded mods in the log", false, note)); return; }

            List<LoadedMod> missing = MissingFiles(loaded, opened.Where(o => o.Jar != null).Select(o => o.Jar));
            result.Coverage.Add(new Coverage("Loaded mods in the log", true, loaded.Count + " mods loaded, " + missing.Count + " without a file"));
            if (missing.Count > 0)
                result.General.Add(new Finding(Verdict.Suspicious, "Loaded mods without a file", "The game loaded these, but no file in the mods folder has them. It may have been deleted or replaced after the start.", missing.Select(m => m.Id + " " + m.Version)));
        }

        public static List<LoadedMod> MissingFiles(IEnumerable<LoadedMod> loaded, IEnumerable<JarContent> jars)
        {
            List<JarLayer> layers = jars.SelectMany(j => j.Layers).ToList();
            var ids = new HashSet<string>(BuiltInIds.Concat(layers.SelectMany(l => l.Metadata.Ids)));
            // Fabric makes up ids such as "com_typesafe_config" for plain libraries inside a mod.
            List<string> libraries = layers.Where(l => l.Depth > 0 && l.Metadata.Id.Length == 0).Select(l => Plain(l.Path.Substring(l.Path.LastIndexOf('/') + 1))).ToList();
            return loaded.Where(m => !ids.Contains(m.Id) && !(m.Id.Contains("_") && libraries.Any(l => IsLibrary(m.Id, l)))).ToList();
        }

        private static string Plain(string text) { return text.ToLowerInvariant().Replace('.', '_').Replace('-', '_'); }

        private static bool IsLibrary(string id, string library)
        {
            string[] parts = Plain(id).Split('_');
            return Enumerable.Range(1, parts.Length - 1).Any(i => library.StartsWith(string.Join("_", parts.Skip(i)), StringComparison.Ordinal));
        }
    }
}

namespace SSTool.Engine
{
    using System;
    using System.Collections.Generic;
    using System.Globalization;
    using System.IO;
    using System.Linq;

    /// <summary>Looks for files a cheat client leaves behind, also after its jar was deleted. Reads names and dates only.</summary>
    public static class Traces
    {
        /// <param name="gameFolder">Null when it isn't known.</param>
        public static Dictionary<string, string> PlacesOnThisPc(string gameFolder)
        {
            return new Dictionary<string, string>
            {
                { "game", gameFolder },
                { "home", Environment.GetFolderPath(Environment.SpecialFolder.UserProfile) },
                { "local", Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData) },
                { "roaming", Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData) },
                { "temp", Path.GetTempPath() },
                { "tempProgram", Path.GetTempPath() } // only files that are a Windows program, whatever they are called
            };
        }

        public static Finding Find(ClientSignature client, Dictionary<string, string> places)
        {
            List<KeyValuePair<DateTime, string>> found = Look(client, places);
            return found.Count == 0 ? null : new Finding(Verdict.Suspicious, Category.Cheat, client.Name + " left files on this PC", "This cheat client was on this PC at some point. Look at the dates, it doesn't have to be in use now.", found.Select(f => f.Value.Replace("\t", "  ")));
        }

        /// <summary>When each kind of file was last written, and the line to show. A tab is between the time, the path and the rest.</summary>
        public static List<KeyValuePair<DateTime, string>> Look(ClientSignature client, Dictionary<string, string> places)
        {
            var proof = new List<KeyValuePair<DateTime, string>>();
            foreach (string trace in client.Traces)
            {
                string[] parts = trace.Split(new[] { ':' }, 2);
                string root = places[parts[0]];
                if (string.IsNullOrEmpty(root)) continue;
                List<FileSystemInfo> found = Match(root, parts[1].Replace('/', '\\'));
                if (parts[0] == "tempProgram") found.RemoveAll(f => !IsProgram(f));
                if (found.Count == 0) continue;
                FileSystemInfo newest = found.OrderByDescending(f => f.LastWriteTime).First();
                proof.Add(new KeyValuePair<DateTime, string>(newest.LastWriteTime, newest.LastWriteTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) + "\t" + newest.FullName + (found.Count > 1 ? "\tand " + (found.Count - 1) + " more in this folder" : "")));
            }
            return proof;
        }

        /// <summary>Only the last part of the path can have a wildcard.</summary>
        private static List<FileSystemInfo> Match(string root, string path)
        {
            try
            {
                string full = Path.Combine(root, path.Substring(0, path.LastIndexOf('\\') + 1));
                var folder = new DirectoryInfo(full);
                return folder.Exists ? folder.GetFileSystemInfos(path.Substring(path.LastIndexOf('\\') + 1)).ToList() : new List<FileSystemInfo>();
            }
            catch (IOException) { return new List<FileSystemInfo>(); }
            catch (UnauthorizedAccessException) { return new List<FileSystemInfo>(); }
        }

        private static bool IsProgram(FileSystemInfo file)
        {
            try
            {
                using (var stream = new FileStream(file.FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                    return stream.ReadByte() == 'M' && stream.ReadByte() == 'Z';
            }
            catch (IOException) { return false; }
            catch (UnauthorizedAccessException) { return false; }
        }
    }
}

namespace SSTool.Engine
{
    using System;
    using System.Collections.Generic;
    using System.Globalization;
    using System.Linq;
    using System.Text;

    /// <summary>The report of the mod analyzer.</summary>
    public static class HtmlReport
    {
        // In the order of Category. Same three colors as the console: green is fine, yellow needs a look, red is bad.
        private static readonly string[] Colors = { "red", "red", "red", "red", "yellow", "yellow", "yellow", "green" };

        private static readonly Category[] Categories = (Category[])Enum.GetValues(typeof(Category));

        public static string Build(ScanResult result)
        {
            StringBuilder html = Page.Start("Mod analyzer report", Headline(result));

            html.Append("<div class='box pad counts'>");
            foreach (Category category in Categories) Page.Count(html, Finding.Label(category), result.Count(category), Colors[(int)category]);
            html.Append("</div>");

            html.Append("<div class='box pad'><table class='facts'>");
            Page.Row(html, "Checked", result.Target);
            Page.Row(html, "Time", Page.Time(result.Started));
            Page.Coverage(html, result.Coverage);
            html.Append("</table></div>");

            if (result.General.Count > 0)
            {
                html.Append("<h2>Game and PC<span>").Append(result.General.Count).Append("</span></h2><div class='box more'>");
                Page.Findings(html, result.General);
                html.Append("</div>");
            }
            foreach (Category category in Categories)
            {
                List<ModFile> mods = result.Mods.Where(m => m.Category == category).OrderBy(m => m.Worst).ThenBy(m => m.DisplayName, StringComparer.OrdinalIgnoreCase).ToList();
                if (mods.Count == 0) continue;
                html.Append("<h2>").Append(Page.E(Finding.Label(category))).Append("<span>").Append(mods.Count).Append("</span></h2>");
                if (category == Category.Verified) Verified(html, mods);
                else foreach (ModFile mod in mods) Mod(html, mod);
            }
            return Page.End(html);
        }

        private static string Headline(ScanResult result)
        {
            int cheats = result.Count(Category.Cheat);
            int sure = result.Mods.Count(m => m.Category == Category.Cheat && m.Worst == Verdict.Detected);
            if (sure > 0) return Page.Many(sure, "cheat mod") + " found" + (cheats > sure ? ", " + (cheats - sure) + " more possible" : "");
            if (cheats > 0) return Page.Many(cheats, "possible cheat mod");
            int look = result.Count(Category.Risky) + result.Count(Category.Tampered) + result.Count(Category.Disallowed) + result.Count(Category.Obfuscated);
            if (look > 0) return "No known cheats, " + Page.Many(look, "mod") + " to look at";
            if (result.General.Any(f => f.Category == Category.Cheat)) return "No cheat mods, but a cheat left files on this PC";
            Finding odd = result.General.FirstOrDefault(f => f.Verdict < Verdict.NotChecked);
            if (odd != null) return "No cheat mods. " + odd.Title;
            if (result.Mods.Count == 0) return "No mods found";
            return result.Complete ? "No cheats found" : "Nothing found, but not everything was checked";
        }

        private static void Verified(StringBuilder html, List<ModFile> mods)
        {
            html.Append("<details class='box'><summary>Show the list</summary><div class='more'><table>");
            foreach (ModFile mod in mods)
            {
                html.Append("<tr><td>").Append(Page.E(mod.DisplayName)).Append("</td><td class='dim'>").Append(Page.E(mod.FileName));
                foreach (Finding finding in mod.Findings) html.Append("<br><span class='yellow'>").Append(Page.E(finding.Title)).Append("</span>");
                html.Append("</td></tr>");
            }
            html.Append("</table></div></details>");
        }

        private static void Mod(StringBuilder html, ModFile mod)
        {
            html.Append(mod.Category < Category.NotChecked ? "<details class='box' open><summary>" : "<details class='box'><summary>");
            if (mod.Category != Category.Unknown) html.Append("<span class='tag ").Append(Colors[(int)mod.Category]).Append("'>").Append(Page.E(mod.Tag.Substring(0, 1) + mod.Tag.Substring(1).ToLowerInvariant())).Append("</span>");
            html.Append("<b>").Append(Page.E(mod.DisplayName)).Append("</b>");
            if (mod.DisplayName != mod.FileName) html.Append("<span class='dim'>").Append(Page.E(mod.FileName)).Append("</span>");
            html.Append("</summary><div class='more'>");
            Page.Findings(html, mod.Findings);
            html.Append("<div class='finding'><table class='facts'>");
            Page.Row(html, "Mod id", mod.ModId);
            Page.Row(html, "Version", mod.Version);
            Page.Row(html, "Size", mod.Size >= 1 << 20 ? (mod.Size / 1048576.0).ToString("0.0", CultureInfo.InvariantCulture) + " MB" : (mod.Size + 1023) / 1024 + " KB");
            Page.Row(html, "Changed", Page.Time(mod.Modified));
            Page.Row(html, "Downloaded from", mod.DownloadedFrom);
            if (mod.Published != null) Page.Row(html, "Modrinth", mod.Published.Title + ", " + mod.Published.Downloads + " downloads, " + mod.Published.Url);
            Page.Row(html, "Path", mod.Path);
            Page.Row(html, "SHA-512", mod.Sha512);
            html.Append("</table></div></div></details>");
        }
    }
}
'@

$signatures = @'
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
'@

# ---------------------------------------------------------------- Screen

# Three colors, each with one meaning: green is fine, yellow needs a look, red is bad.
$styles = @{
    Verified   = @{ Color = 'DarkGreen' }
    Unknown    = @{ Color = 'DarkYellow' }
    NotChecked = @{ Color = 'DarkYellow'; Letters = 'Black' }
    Obfuscated = @{ Color = 'DarkYellow'; Letters = 'Black' }
    Disallowed = @{ Color = 'DarkRed'; Letters = 'White' }
    Tampered   = @{ Color = 'DarkRed'; Letters = 'White' }
    Risky      = @{ Color = 'DarkRed'; Letters = 'White' }
    Cheat      = @{ Color = 'DarkRed'; Letters = 'White' }
}
# Only characters that every console font has. A nicer check mark or round corners show as empty boxes on some PCs.
$line = [string][char]0x2500; $side = [string][char]0x2502; $bullet = [string][char]0x2022; $check = [string][char]0x221A; $arrow = [string][char]0x25BA
$full = [string][char]0x2588; $empty = [string][char]0x2591
$corner = @{ TopLeft = [string][char]0x250C; BottomLeft = [string][char]0x2514 }
$live = -not [Console]::IsOutputRedirected
$proofOnScreen = 3

function Get-Width {
    $width = 110
    if ($live) { $width = [Console]::WindowWidth }
    [Math]::Max(60, [Math]::Min($width, 100)) - 2
}

function Hide([string]$text) { [SSTool.Engine.Secrets]::HideUserName([SSTool.Engine.Secrets]::Safe($text)) }

function Limit([string]$text, [int]$length) { if ($text.Length -gt $length) { $text.Substring(0, $length - 2) + '..' } else { $text } }

function Split-Text([string]$text, [int]$room) {
    foreach ($rest in (Hide $text).Split("`n")) {
        while ($rest.Length -gt $room) {
            $cut = $rest.LastIndexOf(' ', $room)
            if ($cut -lt $room / 2) { $cut = $room }
            $rest.Substring(0, $cut)
            $rest = $rest.Substring($cut).TrimStart()
        }
        $rest
    }
}

function Write-Text([string]$text, [string]$color = 'Gray', [int]$indent = 2) {
    foreach ($part in Split-Text $text ((Get-Width) - $indent)) { Write-Host (' ' * $indent + $part) -ForegroundColor $color }
}

function Write-Section([string]$title) {
    Write-Host ''
    Write-Host "  $title " -ForegroundColor White -NoNewline
    Write-Host ($line * [Math]::Max(3, (Get-Width) - $title.Length - 3)) -ForegroundColor DarkGray
}

function Write-Heading([string]$title, [int]$count, [string]$color) {
    Write-Host ''
    Write-Host "  $arrow " -ForegroundColor $color -NoNewline
    Write-Host "$title " -ForegroundColor White -NoNewline
    Write-Host "($count)" -ForegroundColor DarkGray
}

function Write-Title {
    if ($live) { Clear-Host }
    Write-Host ''
    Write-Host "  $tool" -ForegroundColor White -NoNewline
    Write-Host ' 0.20.0' -ForegroundColor DarkGray
}

# One line inside a card, with the colored edge in front.
function Write-Edge([string]$edge, [string]$text, [string]$color, [int]$indent = 2) {
    $first = $true
    foreach ($part in Split-Text $text ((Get-Width) - $indent - 4)) {
        Write-Host "  $side" -ForegroundColor $edge -NoNewline
        Write-Host (' ' * $(if ($first) { $indent } else { $indent + 2 * [int]$text.StartsWith($bullet) }) + $part) -ForegroundColor $color
        $first = $false
    }
}

function Write-Card([string]$tag, $style, [string]$title, [string]$about, $findings, [string]$footer) {
    $edge = $style.Color
    Write-Host ''
    Write-Host "  $($corner.TopLeft)$line " -ForegroundColor $edge -NoNewline
    Write-Host " $tag " -ForegroundColor $style.Letters -BackgroundColor $style.Color -NoNewline
    $room = (Get-Width) - $tag.Length - 9
    $title = Limit (Hide $title) $room
    Write-Host "  $title" -ForegroundColor White -NoNewline
    $room -= $title.Length + 3
    if ($about -and $room -gt 12) { Write-Host "   $(Limit (Hide $about) $room)" -ForegroundColor DarkGray } else { Write-Host '' }

    foreach ($finding in $findings | Where-Object { $_.Verdict -ne 'Info' -or $_.Category -eq 'Obfuscated' } | Sort-Object Verdict, Category) {
        Write-Edge $edge '' $edge 0
        Write-Edge $edge $finding.Title 'White'
        $names = @($finding.Names)
        if ($names.Count) {
            $columns = [Math]::Max(1, [Math]::Floor(((Get-Width) - 8) / 24))
            for ($i = 0; $i -lt $names.Count; $i += $columns) {
                $row = $names[$i..([Math]::Min($i + $columns, $names.Count) - 1)] | ForEach-Object { "$bullet $(Limit $_ 20)".PadRight(24) }
                Write-Edge $edge (-join $row).TrimEnd() 'Gray' 4
            }
            continue
        }
        $proof = @($finding.Proof)
        # The report explains every finding. Here only what was found counts.
        if (-not $proof.Count -and $finding.Why) { Write-Edge $edge $finding.Why 'Gray' 4 }
        $room = (Get-Width) - 10
        # Unreadable text says nothing on the screen, it's in the report.
        $shown = @($proof | Where-Object { $_ -notmatch '[^\u0020-\u024F]' } | Select-Object -First $proofOnScreen)
        foreach ($text in $shown) { Write-Edge $edge "$bullet $(Limit (Hide $text) $room)" 'Gray' 4 }
        if ($shown.Count -and $proof.Count -gt $shown.Count) { Write-Edge $edge "  +$($proof.Count - $shown.Count) more in the report" 'DarkGray' 4 }
    }
    if ($footer) { Write-Edge $edge '' $edge 0; Write-Edge $edge $footer 'DarkGray' }
    Write-Host ("  $($corner.BottomLeft)" + $line * ((Get-Width) - 3)) -ForegroundColor $edge
}

function Write-Progress-Line([double]$part, [string]$text) {
    if (-not $live) { return }
    $filled = [Math]::Floor(24 * [Math]::Min(1, $part))
    $text = "  $($full * $filled)$($empty * (24 - $filled))  $(Hide $text)"
    Write-Host ("`r" + (Limit $text (Get-Width)).PadRight((Get-Width))) -ForegroundColor Gray -NoNewline
}

function Clear-Progress { if ($live) { Write-Host ("`r" + ' ' * (Get-Width) + "`r") -NoNewline } }

function Write-Option([string]$key, [string]$text) {
    Write-Host "   [$key]" -ForegroundColor Gray -NoNewline
    Write-Host "  $text" -ForegroundColor White
}

function Read-Option([string[]]$keys) {
    Write-Host ''
    Write-Host '  Option > ' -ForegroundColor DarkGray -NoNewline
    do { $key = "$([Console]::ReadKey($true).KeyChar)".ToUpper() } until ($key -in $keys)
    Write-Host $key -ForegroundColor White
    $key
}

function Write-Field([string]$name, [string]$value) {
    if (-not $value) { return }
    Write-Host "  $($name.PadRight(14))" -ForegroundColor DarkGray -NoNewline
    Write-Host (Limit (Hide $value) ((Get-Width) - 16)) -ForegroundColor White
}

function Write-Count([string]$name, [int]$count, [string]$color) {
    Write-Host "  $($name.PadRight(24))" -ForegroundColor $(if ($count) { 'White' } else { 'DarkGray' }) -NoNewline
    Write-Host ('{0,4}' -f $count) -ForegroundColor $(if ($count) { $color } else { 'DarkGray' })
}

function Write-Coverage($parts) {
    foreach ($part in $parts) {
        Write-Host "  $(if ($part.Checked) { $check } else { '!' }) " -ForegroundColor $(if ($part.Checked) { 'DarkGreen' } else { 'DarkYellow' }) -NoNewline
        Write-Host "$($part.What)".PadRight(26) -ForegroundColor White -NoNewline
        Write-Host (Limit (Hide "$(if (-not $part.Checked) { 'not checked, ' })$($part.Note)") ((Get-Width) - 30)) -ForegroundColor DarkGray
    }
}

function Open-Screen {
    $script:oldBackground = $null
    if (-not $live) { return }
    [Console]::Title = $tool
    [Console]::OutputEncoding = New-Object Text.UTF8Encoding $false
    $script:oldBackground = $Host.UI.RawUI.BackgroundColor
    $Host.UI.RawUI.BackgroundColor = 'Black' # PowerShell's own blue makes half of the colors unreadable
}

function Close-Screen { if ($null -ne $script:oldBackground) { $Host.UI.RawUI.BackgroundColor = $script:oldBackground } }

function Import-Engine([string]$type, [string]$code, [string[]]$libraries) {
    if (-not ($type -as [type])) {
        $options = New-Object CodeDom.Compiler.CompilerParameters
        $options.CompilerOptions = '/unsafe /optimize'
        $options.GenerateInMemory = $true
        $libraries | ForEach-Object { $null = $options.ReferencedAssemblies.Add("$_.dll") }
        try { Add-Type -TypeDefinition $code -CompilerParameters $options }
        catch { throw "PowerShell couldn't compile the checks, so nothing was checked. $($_.Exception.Message)" }
        $global:SSToolEngine = $code
    }
    elseif ($global:SSToolEngine -ne $code) { throw 'Another version is still loaded in this window. Close it and try again in a new one.' }
}

# ---------------------------------------------------------------- What to check

function Resolve-Folder([string]$text) {
    $text = $text.Trim().Trim('"', "'", '&', ' ')
    if (-not $text -or -not (Test-Path -LiteralPath $text)) { return $null }
    $found = (Get-Item -LiteralPath $text -Force).FullName
    # Someone can paste the game folder instead of the mods folder in it.
    $mods = Join-Path $found 'mods'
    if ((Test-Path -LiteralPath $mods) -and -not (Get-ChildItem -LiteralPath $found -Filter *.jar -ErrorAction SilentlyContinue)) { return $mods }
    $found
}

function Read-Folder {
    while ($true) {
        Write-Host ''
        Write-Host '  Mods folder (Enter to go back): ' -ForegroundColor White -NoNewline
        $text = Read-Host
        if (-not $text.Trim()) { return $null }
        $folder = Resolve-Folder $text
        if ($folder) { return $folder }
        Write-Text "That folder isn't there." 'DarkYellow'
    }
}

# When the folder belongs to a running game, its start options and log can be checked too.
function Find-Game([string]$folder) {
    $wanted = $folder.TrimEnd('\')
    [SSTool.Engine.GameFinder]::Find().Games | Where-Object { @($_.ModFolders | ForEach-Object { "$_".TrimEnd('\') }) -contains $wanted } | Select-Object -First 1
}

# Returns a folder. Nothing means close.
function Select-Folder {
    Write-Section 'Select an action'
    Write-Option 1 'Scan a folder'
    Write-Option 2 'Exit'
    while ((Read-Option '1', '2') -eq '1') {
        $folder = Read-Folder
        if ($folder) { return $folder }
    }
}

# ---------------------------------------------------------------- Run and show

function Start-Check($target) {
    $game = $target -as [SSTool.Engine.RunningGame]
    $folder = if ($game) { $null } else { "$target" }
    Write-Section 'Scan'
    if ($game) {
        Write-Field 'Launcher' "$($game.Launcher), PID $($game.Pid), started $($game.Started.ToString('yyyy-MM-dd HH:mm:ss'))"
        foreach ($mods in $game.ModFolders) { Write-Field 'Mods folder' $mods }
        if (-not $game.ModFolders.Count) { Write-Field 'Mods folder' 'not found' }
    }
    else { Write-Field 'Mods folder' $folder }
    Write-Host ''
    $modrinth = if ($Offline) { $null } else { New-Object SSTool.Engine.ModrinthClient }
    $scan = New-Object SSTool.Engine.ModScan ([SSTool.Engine.SignatureSet]::Open($signatures)), $modrinth, $game, $folder
    $task = $scan.Start()
    while (-not $task.IsCompleted) { Write-Progress-Line ($scan.Done / [Math]::Max(1, $scan.Total)) "$($scan.Done)/$($scan.Total)  $($scan.Step)"; Start-Sleep -Milliseconds 80 }
    Clear-Progress
    if ($task.IsFaulted) { throw $task.Exception.GetBaseException() }
    $task.Result
}

function Get-Size($mod) { if ($mod.Size -ge 1MB) { '{0:0.0} MB' -f ($mod.Size / 1MB) } else { "$([Math]::Ceiling($mod.Size / 1KB)) KB" } }

function Get-Source($mod) {
    if ($mod.Published) { "$($mod.Published.Downloads) downloads on Modrinth" }
    elseif ($mod.DownloadedFrom) { "from $($mod.DownloadedFrom)" }
    else { 'unknown source' }
}

# Small things worth a word that don't change the section.
function Get-Notes($mod) { @($mod.Findings | Where-Object { $_.Verdict -eq 'Info' -and $_.Category -eq 'Unknown' -and $_.Title -notin 'Not on Modrinth', 'Little known mod' } | ForEach-Object { $_.Title }) }

function Write-Rows($mods, [string]$sign, [string]$color, [scriptblock]$name, [scriptblock]$about) {
    $names = @($mods | ForEach-Object { Hide (& $name $_) })
    $width = [Math]::Min(46, ($names | Measure-Object Length -Maximum).Maximum)
    for ($i = 0; $i -lt $names.Count; $i++) {
        Write-Host "    $sign " -ForegroundColor $color -NoNewline
        Write-Host (Limit $names[$i] $width).PadRight($width) -ForegroundColor White -NoNewline
        Write-Host "   $(Limit (Hide (& $about $mods[$i])) ((Get-Width) - $width - 9))" -ForegroundColor DarkGray
        $notes = Get-Notes $mods[$i]
        if ($notes.Count) { Write-Text ($notes -join ', ') 'DarkYellow' 8 }
    }
}

# The worst comes last, so it's on screen when the check ends.
function Show-Result($result) {
    Write-Coverage $result.Coverage
    foreach ($note in $result.General | Where-Object { $_.Verdict -eq 'Info' }) {
        Write-Text "$bullet $($note.Title)" 'Gray'
        foreach ($text in $note.Proof | Select-Object -First $proofOnScreen) { Write-Text $text 'DarkGray' 4 }
    }

    Write-Section 'Results'
    $names = 'Verified', 'Unknown', 'NotChecked', 'Obfuscated', 'Disallowed', 'Tampered', 'Risky', 'Cheat'
    $general = @($result.General | Where-Object { $_.Verdict -ne 'Info' })
    foreach ($category in $names) {
        if ($category -eq 'Cheat' -and $general.Count) {
            Write-Heading 'Game and PC' $general.Count 'DarkRed'
            Write-Card 'LOOK' $styles.Risky 'Not about one single mod' '' $general ''
        }
        $style = $styles[$category]
        $mods = @($result.Mods | Where-Object { $_.Category -eq $category } | Sort-Object @{ Expression = 'Worst'; Descending = $true }, FileName)
        if (-not $mods.Count) { continue }
        Write-Heading ([SSTool.Engine.Finding]::Label([SSTool.Engine.Category]$category)) $mods.Count $style.Color
        if ($category -eq 'Verified') { Write-Rows @($mods | Sort-Object DisplayName) $check $style.Color { $args[0].DisplayName } { $args[0].FileName }; continue }
        if ($category -eq 'Unknown') { Write-Rows $mods '?' $style.Color { $args[0].FileName } { "$((Get-Size $args[0]).PadLeft(8))   $(Get-Source $args[0])" }; continue }
        if ($category -eq 'NotChecked') {
            # Without internet this is nearly every mod, and a card for each would bury the rest.
            $only = @($mods | Where-Object { -not ($_.Findings | Where-Object { $_.Verdict -eq 'NotChecked' -and $_.Title -ne 'Not compared with Modrinth' }) })
            if ($only.Count) { Write-Text 'Not compared with Modrinth:' 'DarkGray' 4; Write-Rows $only '-' $style.Color { $args[0].FileName } { (Get-Size $args[0]).PadLeft(8) } }
            $mods = @($mods | Where-Object { $only -notcontains $_ })
        }
        foreach ($mod in $mods) {
            $about = if ($mod.ModId) { "$($mod.Name) $($mod.Version)".Trim() } else { '' }
            $footer = @((Get-Size $mod), (Get-Source $mod), "changed $($mod.Modified.ToString('yyyy-MM-dd HH:mm'))") + (Get-Notes $mod | ForEach-Object { $_.Substring(0, 1).ToLower() + $_.Substring(1) })
            Write-Card $mod.Tag $style $mod.FileName $about $mod.Findings ($footer -join '   ')
        }
    }
    if (-not $result.Mods.Count) { Write-Host ''; Write-Text 'There are no mods here.' 'DarkYellow' }

    Write-Section 'Summary'
    foreach ($category in $names) { Write-Count ([SSTool.Engine.Finding]::Label([SSTool.Engine.Category]$category)) $result.Count([SSTool.Engine.Category]$category) $styles[$category].Color }
    if ($general.Count) { Write-Count 'Game and PC' $general.Count 'DarkRed' }
    if (-not $result.Complete) { Write-Host ''; Write-Text 'Not everything could be checked.' 'DarkYellow' }
}

function Save-Report($result, [string]$file) {
    if (-not $file) { $file = Join-Path ([Environment]::GetFolderPath('Desktop')) "mod-report-$($result.Started.ToString('yyyy-MM-dd-HHmmss')).html" }
    [IO.File]::WriteAllText($file, [SSTool.Engine.HtmlReport]::Build($result))
    $file
}

# ---------------------------------------------------------------- Start

$code = 0
try {
    Open-Screen
    Import-Engine 'SSTool.Engine.ModScan' $engine @('System', 'System.Core', 'System.IO.Compression', 'System.Web.Extensions')

    $target = $null
    if ($Path) { $target = Resolve-Folder $Path; if (-not $target) { throw "This folder isn't there: $Path" } }
    if ($GamePid) {
        $target = [SSTool.Engine.GameFinder]::Find().Games | Where-Object { $_.Pid -eq $GamePid }
        if (-not $target) { throw "No Minecraft game has PID $GamePid." }
    }

    while ($true) {
        Write-Title
        if (-not $target) {
            $target = Select-Folder
            if (-not $target) { break }
            $game = Find-Game $target
            if ($game) { $target = $game }
            Write-Title
        }
        $result = Start-Check $target
        Show-Result $result
        if ($Report) { Write-Host ''; Write-Text "Report saved: $(Save-Report $result $Report)" 'White' }
        if ($NoPause) { break }

        Write-Host ''
        Write-Option 1 'Save report'
        Write-Option 2 'Back to the menu'
        Write-Option 3 'Exit'
        while (($key = Read-Option '1', '2', '3') -eq '1') {
            try { $file = Save-Report $result ''; Write-Text "Report saved: $file" 'White'; Start-Process $file }
            catch { Write-Text "The report couldn't be saved: $($_.Exception.Message)" 'DarkRed' }
        }
        if ($key -eq '3') { break }
        $target = $null
    }
}
catch {
    $code = 1
    Write-Host ''
    Write-Host "  $($_.Exception.Message)" -ForegroundColor Red
    if (-not $NoPause) { Write-Host '  Press any key to close.' -ForegroundColor Gray; $null = [Console]::ReadKey($true) }
}
finally { Close-Screen }
exit $code
