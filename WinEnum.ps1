#Requires -Version 5.1
<#
.SYNOPSIS
    WinEnum.ps1 - Windows/AD PrivEsc Enumerator (no autopwn).
.DESCRIPTION
    Final build. Pure ASCII source (Evil-WinRM safe).
    Raw-shell safe: writes to Console.Out + file backup ($env:TEMP\winenum_output.log).
.EXAMPLE
    . .\WinEnum.ps1
    . .\WinEnum.ps1 -IncludeInfo -NoColor
#>
[CmdletBinding()]
param(
    [switch]$Deep,
    [switch]$IncludeInfo,
    [switch]$NoColor,
    [string]$TraceFile = "$env:TEMP\winenum_trace.log"
)

$ErrorActionPreference = "Continue"

# ============================================================
# RAW SHELL OUTPUT OVERRIDE
# ============================================================
# In raw shells (netcat / winrs / rlwrap) Write-Host goes to the
# Information stream, which may be silently dropped. We instead:
#   1) write directly to [Console]::Out (works in raw shells)
#   2) fallback to the original Write-Host if Console throws
#   3) ALWAYS append the line to $env:TEMP\winenum_output.log
#      so the user can `Get-Content` it if nothing shows.
$script:_OutputLog = Join-Path $env:TEMP "winenum_output.log"
try { Remove-Item $script:_OutputLog -ErrorAction SilentlyContinue } catch { }

function Write-Host {
    [CmdletBinding()]
    param(
        [Parameter(Position=0, ValueFromRemainingArguments=$true)]
        [object[]]$Object
    )
    $lines = if ($null -eq $Object -or $Object.Count -eq 0) {
        @("")
    } else {
        @($Object | ForEach-Object { [string]$_ })
    }
    foreach ($line in $lines) {
        $delivered = $false
        try {
            [Console]::Out.WriteLine($line)
            [Console]::Out.Flush()
            $delivered = $true
        } catch { }
        if (-not $delivered) {
            try { Microsoft.PowerShell.Utility\Write-Host -Object $line } catch { }
        }
        try {
            [System.IO.File]::AppendAllText($script:_OutputLog, "$line`r`n")
        } catch { }
    }
}
# ============================================================

$script:ShowInfo = $IncludeInfo.IsPresent -or ($VerbosePreference -ne 'SilentlyContinue')
$script:TraceFile = $TraceFile

$script:Counts = @{ Critical=0; High=0; Medium=0; Info=0; Error=0 }
$script:Errors = New-Object System.Collections.ArrayList
$script:ErrorKeys = New-Object System.Collections.ArrayList

$script:IsAdmin          = $false
$script:IsDomain         = $false
$script:DomainName       = ""
$script:IsLocalService   = $false
$script:IsNetworkService = $false
$script:CimWorks         = $false
$script:IsDC             = $false
$script:IntegrityLevel   = ""
$script:PrivMap          = @{}
$script:OSBuild          = 0
$script:SMBWritablePaths = @{}

$script:CurTitle        = ""
$script:CurNoClean      = $false
$script:CurFindings     = 0
$script:CurFailFindings = 0
$script:CurState        = "PASS"
$script:CurReason       = ""

# --- Color setup with auto-detection for raw shells ---
$script:UseColor = $true
if ($NoColor) { $script:UseColor = $false }
if ($env:NO_COLOR) { $script:UseColor = $false }
try {
    if ([Console]::IsOutputRedirected -or -not [Environment]::UserInteractive) {
        $script:UseColor = $false
    }
} catch { }

if (-not $script:UseColor) {
    $CC = @{ R=""; B=""; D=""; DarkRed=""; Red=""; Yellow=""; Green=""; Blue=""
             Teal=""; Gray=""; Mauve=""; Pink=""; White=""; Peach="" }
} else {
    $E = [char]27
    $CC = @{
        R       = "$E[0m"; B = "$E[1m"; D = "$E[38;2;69;71;90m"
        Gray    = "$E[38;2;108;112;134m"
        DarkRed = "$E[38;2;139;0;0m"; Red = "$E[38;2;243;139;168m"
        Yellow  = "$E[38;2;249;226;175m"; Peach = "$E[38;2;250;179;135m"
        Green   = "$E[38;2;166;227;161m"; Blue = "$E[38;2;137;180;250m"
        Teal    = "$E[38;2;148;226;213m"; Mauve = "$E[38;2;203;166;247m"
        Pink    = "$E[38;2;245;194;231m"; White = "$E[38;2;205;214;244m"
    }
}

$script:UserSIDs = @('S-1-5-32-545','S-1-1-0','S-1-5-11','S-1-5-4')
$script:StandardPorts = @(53,88,123,135,137,138,139,389,445,464,593,636,3268,3269,3389,5985,5986,9389,47001,62797)

# ---- Trace ----
$script:TraceInitialized = $false
function Trace-Action {
    param([string]$Context, [string]$Status = "OK", [string]$Details = "")
    try {
        if (-not $script:TraceInitialized) {
            Remove-Item $script:TraceFile -ErrorAction SilentlyContinue
            $script:TraceInitialized = $true
        }
        $line = "$(Get-Date -Format 'HH:mm:ss.fff') [$Status] $Context"
        if ($Details) { $line += " | $Details" }
        Add-Content -Path $script:TraceFile -Value $line -ErrorAction SilentlyContinue
    } catch { }
}

function Add-ErrorLog {
    param([string]$Context, $Err)
    $msg = $null
    if ($Err -is [System.Management.Automation.ErrorRecord]) { $msg = $Err.Exception.Message }
    elseif ($Err -is [Exception]) { $msg = $Err.Message }
    elseif ($Err -is [hashtable] -or $Err -is [pscustomobject]) {
        if ($Err.Message) { $msg = $Err.Message } else { $msg = "$Err" }
    }
    elseif ($Err) { $msg = "$Err" }
    else { $msg = "(unknown)" }
    $msg = ($msg -replace "`r?`n", ' ').Trim()
    if ($msg.Length -gt 200) { $msg = $msg.Substring(0,200) + "..." }
    $key = "$Context|$msg"
    if ($script:ErrorKeys -contains $key) { return }
    $null = $script:ErrorKeys.Add($key)
    $null = $script:Errors.Add(@{ Context=$Context; Message=$msg })
    Trace-Action $Context "FAIL" $msg
}

# ---- Path helpers ----
function Test-DirExists {
    param([string]$Path)
    if (-not $Path) { return $false }
    try { return [System.IO.Directory]::Exists($Path) } catch { return $false }
}
function Test-FileExists {
    param([string]$Path)
    if (-not $Path) { return $false }
    try { return [System.IO.File]::Exists($Path) } catch { return $false }
}
function Test-AnyExists {
    param([string]$Path)
    try { return [System.IO.File]::Exists($Path) -or [System.IO.Directory]::Exists($Path) }
    catch { return $false }
}
function Test-Admin {
    try {
        $p = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
        return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}
function Test-Writable {
    param([string]$Path)
    if (-not $Path) { return $false }
    if (-not (Test-AnyExists $Path)) { return $false }
    try {
        $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
        $checkSids = @()
        foreach ($s in $script:UserSIDs) { $checkSids += $s }
        try {
            $id = [Security.Principal.WindowsIdentity]::GetCurrent()
            $checkSids += $id.User.Value
            foreach ($g in $id.Groups) { $checkSids += "$g" }
        } catch { }
        foreach ($ace in $acl.Access) {
            if ($ace.AccessControlType -ne 'Allow') { continue }
            $sid = $null
            try { $sid = $ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { }
            if ($sid -and ($checkSids -contains $sid)) {
                if ($ace.FileSystemRights.ToString() -match 'Write|Modify|FullControl|AppendData|WriteData') { return $true }
            }
        }
    } catch { return $false }
    return $false
}
function Test-StandardPort {
    param([int]$Port)
    if ($Port -in $script:StandardPorts) { return $true }
    if ($Port -ge 49152 -and $Port -le 65535) { return $true }
    return $false
}

# ---- Registry helper ----
function Get-RegValueRaw {
    param([string]$Path, [string]$Name)
    try {
        $obj = Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop
        if ($null -ne $obj) { return $obj.$Name }
    } catch { }
    try {
        $out = & reg query $Path /v $Name 2>$null
        if ($LASTEXITCODE -eq 0 -and $out) {
            foreach ($line in $out) {
                if ($line -match "(?i)^\s*$([regex]::Escape($Name))\s+(REG_\w+)\s+(.+)$") {
                    return $matches[2].Trim()
                }
            }
        }
    } catch { }
    return $null
}

# ---- Service helpers ----
function Get-ServiceExe {
    param([string]$PathName)
    if (-not $PathName) { return $null }
    $p = $PathName
    if ($p -match '%') {
        try { $p = [System.Environment]::ExpandEnvironmentVariables($p) } catch { }
    }
    if ($p -match '^\s*"([^"]+)"') { return $matches[1] }
    if ($p -match '^(.+?\.exe)(\s|$)') { return $matches[1] }
    return $p.Trim()
}

function Get-UnquotedCandidates {
    param([string]$PathName)
    $out = @()
    if (-not $PathName) { return $out }
    if ($PathName -match '^"') { return $out }
    if ($PathName -notmatch '\s') { return $out }
    if ($PathName -notmatch '^(.+?\.exe)(\s|$)') { return $out }
    $exePart = $matches[1]
    $parts = $exePart -split '\s+'
    $build = ""
    for ($i = 0; $i -lt $parts.Length - 1; $i++) {
        if ($i -eq 0) { $build = $parts[$i] } else { $build = "$build $($parts[$i])" }
        $out += "$build.exe"
    }
    return $out
}

function Test-ServiceSDDLWritable {
    param([string]$Sddl)
    if (-not $Sddl) { return @() }
    $dangerous = @()
    $acePattern = '\(A;[^;]*;([^;]*);[^;]*;[^;]*;(AU|IU|WD|BU|SU)\)'
    foreach ($m in [regex]::Matches($Sddl, $acePattern)) {
        $rights = $m.Groups[1].Value.ToUpper()
        $sid = $m.Groups[2].Value.ToUpper()
        $found = @()
        for ($i = 0; $i -lt $rights.Length; $i += 2) {
            if ($i + 1 -ge $rights.Length) { break }
            $chunk = $rights.Substring($i, 2)
            switch ($chunk) {
                'DC' { $found += 'SERVICE_CHANGE_CONFIG' }
                'WD' { $found += 'WRITE_DAC' }
                'WO' { $found += 'WRITE_OWNER' }
            }
        }
        if ($found.Count -gt 0) {
            $sidName = switch ($sid) {
                'AU' { 'Authenticated Users' }
                'IU' { 'Interactive Users' }
                'WD' { 'Everyone' }
                'BU' { 'BUILTIN\Users' }
                'SU' { 'Service Users' }
                default { $sid }
            }
            $dangerous += "$sidName -> $($found -join ',')"
        }
    }
    return $dangerous
}

# ---- P/Invoke (class ) ----
$script:TokenTypeLoaded = $false
function Initialize-TokenType {
    if ($script:TokenTypeLoaded) { return $true }
    if ('WinEnumTokenV15' -as [type]) { $script:TokenTypeLoaded = $true; return $true }
    try {
        $src = @'
using System;
using System.Runtime.InteropServices;
using System.Text;
using System.Collections.Generic;

public class WinEnumTokenV15 {
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool GetTokenInformation(IntPtr TokenHandle, int TokenInformationClass, IntPtr TokenInformation, int TokenInformationLength, out int ReturnLength);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);
    [DllImport("kernel32.dll")]
    static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CloseHandle(IntPtr hObject);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool LookupPrivilegeName(string lpSystemName, ref LUID lpLuid, StringBuilder lpName, ref int cchName);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Ansi)]
    static extern bool ConvertSidToStringSidA(IntPtr Sid, out IntPtr StringSid);
    [DllImport("kernel32.dll")]
    static extern IntPtr LocalFree(IntPtr hMem);

    [StructLayout(LayoutKind.Sequential)]
    struct LUID { public uint LowPart; public int HighPart; }
    [StructLayout(LayoutKind.Sequential)]
    struct LUID_AND_ATTRIBUTES { public LUID Luid; public uint Attributes; }

    public static Dictionary<string, string> GetPrivileges() {
        var result = new Dictionary<string, string>();
        IntPtr hToken;
        if (!OpenProcessToken(GetCurrentProcess(), 0x0008, out hToken)) return result;
        try {
            int len = 0;
            GetTokenInformation(hToken, 3, IntPtr.Zero, 0, out len);
            if (len == 0) return result;
            IntPtr buf = Marshal.AllocHGlobal(len);
            try {
                if (!GetTokenInformation(hToken, 3, buf, len, out len)) return result;
                int count = Marshal.ReadInt32(buf);
                int entrySize = Marshal.SizeOf(typeof(LUID_AND_ATTRIBUTES));
                long baseAddr = buf.ToInt64() + 4;
                for (int i = 0; i < count; i++) {
                    IntPtr entryPtr = new IntPtr(baseAddr + i * entrySize);
                    LUID_AND_ATTRIBUTES laa = (LUID_AND_ATTRIBUTES)Marshal.PtrToStructure(entryPtr, typeof(LUID_AND_ATTRIBUTES));
                    StringBuilder sb = new StringBuilder(256);
                    int size = 256;
                    if (LookupPrivilegeName(null, ref laa.Luid, sb, ref size)) {
                        string state = (laa.Attributes & 2) != 0 ? "Enabled" : "Disabled";
                        result[sb.ToString()] = state;
                    }
                }
            } finally { Marshal.FreeHGlobal(buf); }
        } finally { CloseHandle(hToken); }
        return result;
    }

    public static string GetIntegrityLevel() {
        IntPtr hToken;
        if (!OpenProcessToken(GetCurrentProcess(), 0x0008, out hToken)) return null;
        try {
            int len = 0;
            GetTokenInformation(hToken, 25, IntPtr.Zero, 0, out len);
            if (len == 0) return null;
            IntPtr buf = Marshal.AllocHGlobal(len);
            try {
                if (!GetTokenInformation(hToken, 25, buf, len, out len)) return null;
                IntPtr sidPtr = Marshal.ReadIntPtr(buf);
                IntPtr strSid;
                if (!ConvertSidToStringSidA(sidPtr, out strSid)) return null;
                try {
                    string sidStr = Marshal.PtrToStringAnsi(strSid);
                    if (string.IsNullOrEmpty(sidStr)) return null;
                    if (sidStr.StartsWith("S-1-16-")) {
                        int val;
                        if (int.TryParse(sidStr.Substring(7), out val)) {
                            if (val >= 16384) return "System";
                            if (val >= 12288) return "High (elevated)";
                            if (val > 8192)   return "Medium Plus";
                            if (val >= 8192)  return "Medium";
                            if (val >= 4096)  return "Low";
                            if (val == 0)     return "Untrusted";
                            return "Level-" + val;
                        }
                    }
                    return sidStr;
                } finally { LocalFree(strSid); }
            } finally { Marshal.FreeHGlobal(buf); }
        } finally { CloseHandle(hToken); }
    }
}
'@
        Add-Type -TypeDefinition $src -Language CSharp -ErrorAction Stop
        $script:TokenTypeLoaded = $true
        return $true
    } catch {
        Trace-Action "Initialize-TokenType" "FAIL" $_.Exception.Message
        return $false
    }
}

# ---- OS / Domain / Integrity / DC ----
function Get-OSInfo {
    if ($script:CimWorks) {
        try {
            $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
            $script:OSBuild = [int]$os.BuildNumber
            return @{ Caption=$os.Caption; Version="$($os.Version) build $($os.BuildNumber)"; Build=[int]$os.BuildNumber; Source="CIM" }
        } catch { }
    }
    try {
        $reg = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
        $b = $reg.CurrentBuildNumber; $u = $reg.UBR; $disp = $reg.DisplayVersion
        $name = $reg.ProductName
        if ($disp) { $name = "$name $disp" }
        $script:OSBuild = [int]$b
        return @{ Caption=$name; Version="$($reg.CurrentBuild).$u build $b"; Build=[int]$b; Source="registry" }
    } catch { }
    try {
        $v = [System.Environment]::OSVersion.Version
        $script:OSBuild = [int]$v.Build
        return @{ Caption="Windows"; Version="$($v.Major).$($v.Minor) build $($v.Build)"; Build=[int]$v.Build; Source=".NET" }
    } catch { }
    return @{ Caption="?"; Version="?"; Build=0; Source="none" }
}

function Get-DomainInfo {
    if ($script:CimWorks) {
        try {
            $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
            return @{ IsDomain=[bool]$cs.PartOfDomain; Domain=$cs.Domain; Source="CIM" }
        } catch { }
    }
    if ($env:USERDNSDOMAIN) {
        return @{ IsDomain=$true; Domain=$env:USERDNSDOMAIN; Source="env" }
    }
    try {
        $reg = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' -ErrorAction Stop
        if ($reg.Domain) { return @{ IsDomain=$true; Domain=$reg.Domain; Source="registry" } }
        return @{ IsDomain=$false; Domain=$reg.Workgroup; Source="registry" }
    } catch { }
    return @{ IsDomain=$false; Domain="?"; Source="none" }
}

function Get-IntegrityLevel {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        foreach ($g in $id.Groups) {
            $s = "$g"
            $lvl = switch ($s) {
                'S-1-16-16384' { "System" }
                'S-1-16-12288' { "High (elevated)" }
                'S-1-16-8192'  { "Medium" }
                'S-1-16-4096'  { "Low" }
                'S-1-16-0'     { "Untrusted" }
                default        { $null }
            }
            if ($lvl) { return $lvl }
        }
    } catch { }
    try {
        $raw = (& whoami /groups 2>$null) -join "`n"
        if ($raw -match 'S-1-16-16384') { return "System" }
        if ($raw -match 'S-1-16-12288') { return "High (elevated)" }
        if ($raw -match 'S-1-16-8192')  { return "Medium" }
        if ($raw -match 'S-1-16-4096')  { return "Low" }
    } catch { }
    if (Initialize-TokenType) {
        try {
            $lvl = [WinEnumTokenV15]::GetIntegrityLevel()
            if ($lvl) { return $lvl }
        } catch { }
    }
    return "(unknown)"
}

function Get-DCStatus {
    foreach ($c in @('C:\Windows\NTDS\ntds.dit','C:\Windows\NTDS','HKLM:\SYSTEM\CurrentControlSet\Services\NTDS')) {
        if (Test-AnyExists $c) { return $true }
    }
    return $false
}

# ---- Local Users ----
function Get-LocalUsersAll {
    if ($script:CimWorks) {
        try {
            $users = Get-CimInstance Win32_UserAccount -Filter "LocalAccount=True" -ErrorAction Stop
            $out = @()
            foreach ($u in $users) {
                $out += [pscustomobject]@{ Name=$u.Name; SID=$u.SID; Disabled=$u.Disabled; PasswordRequired=$u.PasswordRequired; Lockout=$u.Lockout; Source="CIM" }
            }
            return @{ Users=$out; Source="CIM" }
        } catch { }
    }
    if (Get-Command Get-LocalUser -ErrorAction SilentlyContinue) {
        try {
            $users = Get-LocalUser -ErrorAction Stop
            $out = @()
            foreach ($u in $users) {
                $out += [pscustomobject]@{ Name=$u.Name; SID=$u.SID.Value; Disabled=(-not $u.Enabled); PasswordRequired=$null; Lockout=$false; Source="Get-LocalUser" }
            }
            return @{ Users=$out; Source="Get-LocalUser" }
        } catch { }
    }
    try {
        $out = @()
        $raw = & net user 2>$null
        if ($raw) {
            $sawFirstSep = $false; $inList = $false
            foreach ($line in $raw) {
                if ($line -match '^-{3,}') {
                    if (-not $sawFirstSep) { $sawFirstSep = $true; $inList = $true; continue }
                    else { break }
                }
                if ($inList -and $line.Trim()) {
                    foreach ($p in ($line.Trim() -split '\s+')) {
                        if ($p) { $out += [pscustomobject]@{ Name=$p; SID=""; Disabled=$null; PasswordRequired=$null; Lockout=$null; Source="net user" } }
                    }
                }
            }
        }
        if ($out.Count -gt 0) { return @{ Users=$out; Source="net user" } }
    } catch { }
    return @{ Users=@(); Source="none" }
}

# ---- Local Groups ----
function Get-LocalGroupMembers {
    param([string]$GroupName, [string]$GroupSID)

    if ($GroupName -eq 'DnsAdmins' -and $script:IsDomain) {
        try {
            $parts = $script:DomainName -split '\.'
            $baseDN = ($parts | ForEach-Object { "DC=$_" }) -join ','
            $grp = [ADSI]"LDAP://CN=DnsAdmins,CN=Users,$baseDN"
            $null = $grp.Name
            $members = @()
            foreach ($m in $grp.Members()) {
                $nm = $null
                if ($m -is [string]) { $nm = ($m -split ',')[0] -replace '^CN=', '' }
                else { try { $nm = $m.Name -replace '^CN=', '' } catch { } }
                if ($nm) { $members += $nm }
            }
            return @{ Members=$members; Source="LDAP domain" }
        } catch { return @{ Members=@(); Source="LDAP domain"; Error="not-found" } }
    }

    if ($script:IsDC -and $script:DomainName -and $GroupSID) {
        $builtinNames = @{
            'S-1-5-32-544' = 'Administrators'; 'S-1-5-32-551' = 'Backup Operators'
            'S-1-5-32-549' = 'Server Operators'; 'S-1-5-32-548' = 'Account Operators'
            'S-1-5-32-550' = 'Print Operators'; 'S-1-5-32-555' = 'Remote Desktop Users'
            'S-1-5-32-580' = 'Remote Management Users'; 'S-1-5-32-573' = 'Event Log Readers'
            'S-1-5-32-569' = 'Cryptographic Operators'; 'S-1-5-32-562' = 'Distributed COM Users'
            'S-1-5-32-556' = 'Network Configuration Operators'; 'S-1-5-32-574' = 'Certificate Service DCOM Access'
            'S-1-5-32-582' = 'Storage Replica Administrators'; 'S-1-5-32-578' = 'Hyper-V Administrators'
        }
        if ($builtinNames.ContainsKey($GroupSID)) {
            $ldapName = $builtinNames[$GroupSID]
            try {
                $parts = $script:DomainName -split '\.'
                $baseDN = ($parts | ForEach-Object { "DC=$_" }) -join ','
                $grp = [ADSI]"LDAP://CN=$ldapName,CN=Builtin,$baseDN"
                $null = $grp.Name
                $members = @()
                foreach ($m in $grp.Members()) {
                    $nm = $null
                    if ($m -is [string]) { $nm = ($m -split ',')[0] -replace '^CN=', '' }
                    else {
                        try { $nm = $m.Name -replace '^CN=', '' } catch { }
                        if (-not $nm) { try { $nm = $m.GetType().InvokeMember('sAMAccountName','GetProperty',$null,$m,$null) } catch { } }
                    }
                    if ($nm) { $nm = $nm -replace '^CN=', ''; $members += $nm }
                }
                return @{ Members=$members; Source="LDAP BUILTIN" }
            } catch { }
        }
    }

    if (-not $script:IsDC -and (Get-Command Get-LocalGroup -ErrorAction SilentlyContinue)) {
        try {
            if ($GroupSID) { $grp = Get-LocalGroup -SID $GroupSID -ErrorAction Stop }
            else           { $grp = Get-LocalGroup -Name $GroupName -ErrorAction Stop }
            $members = @((Get-LocalGroupMember -Group $grp.Name -ErrorAction Stop) | ForEach-Object { $_.Name })
            return @{ Members=$members; Source="Get-LocalGroup" }
        } catch [Microsoft.PowerShell.Commands.GroupNotFoundException] { return @{ Members=@(); Error="not-found" } } catch { }
    }

    try {
        $localName = $GroupName
        if ($GroupSID) {
            try {
                $sid = New-Object System.Security.Principal.SecurityIdentifier($GroupSID)
                $nt = $sid.Translate([System.Security.Principal.NTAccount])
                $localName = $nt.Value -replace '^.*\\', ''
            } catch { }
        }
        $raw = & net localgroup $localName 2>$null
        if ($LASTEXITCODE -eq 0 -and $raw) {
            $members = @(); $sawSep = $false
            foreach ($line in $raw) {
                if ($line -match '^-{3,}') { $sawSep = $true; continue }
                if (-not $sawSep) { continue }
                $trimmed = $line.Trim()
                if ($trimmed -eq '' -or $trimmed.EndsWith('.')) { break }
                $members += $trimmed
            }
            return @{ Members=$members; Source="net localgroup" }
        }
    } catch { }
    return @{ Members=@(); Source="none"; Error="all-failed" }
}

# ---- Services ----
function Get-ServicesAll {
    if ($script:CimWorks) {
        try {
            $svcs = Get-CimInstance Win32_Service -ErrorAction Stop
            $out = @()
            foreach ($s in $svcs) {
                $out += [pscustomobject]@{ Name=$s.Name; DisplayName=$s.DisplayName; ImagePath=$s.PathName; StartName=$s.StartName; StartMode=$s.StartMode; State=$s.State; Source="CIM" }
            }
            return @{ Services=$out; Source="CIM" }
        } catch { }
    }
    try {
        $raw = & sc.exe query type= service state= all 2>$null
        if ($LASTEXITCODE -eq 0 -and $raw) {
            $svcs = @{}; $cur = $null
            foreach ($line in $raw) {
                if ($line -match '^SERVICE_NAME:\s*(.+)$') {
                    $cur = $matches[1].Trim()
                    $svcs[$cur] = [pscustomobject]@{ Name=$cur; DisplayName=""; ImagePath=""; StartName=""; StartMode=""; State=""; Source="sc.exe" }
                } elseif ($cur -and $line -match '^\s*STATE\s*:\s*\d+\s+(\w+)') {
                    $svcs[$cur].State = $matches[1]
                }
            }
            foreach ($k in $svcs.Keys) {
                try {
                    $rp = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$k" -ErrorAction SilentlyContinue
                    if ($rp) {
                        $svcs[$k].ImagePath = $rp.ImagePath
                        $svcs[$k].StartName = $rp.ObjectName
                        $svcs[$k].DisplayName = $rp.DisplayName
                        $sm = switch ($rp.Start) { 0 {"Boot"}; 1 {"System"}; 2 {"Auto"}; 3 {"Manual"}; 4 {"Disabled"}; default {"?"} }
                        $svcs[$k].StartMode = $sm
                    }
                } catch { }
            }
            return @{ Services=@($svcs.Values); Source="sc.exe+registry" }
        }
    } catch { }
    try {
        $out = @()
        foreach ($k in (Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction Stop)) {
            $p = Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue
            if (-not $p) { continue }
            $sm = switch ($p.Start) { 0 {"Boot"}; 1 {"System"}; 2 {"Auto"}; 3 {"Manual"}; 4 {"Disabled"}; default {"?"} }
            $out += [pscustomobject]@{ Name=$k.PSChildName; DisplayName=$p.DisplayName; ImagePath=$p.ImagePath; StartName=$p.ObjectName; StartMode=$sm; State="(registry)"; Source="registry" }
        }
        return @{ Services=$out; Source="registry" }
    } catch { }
    return @{ Services=@(); Source="none" }
}

# ---- Processes ----
function Get-ProcessesAll {
    if ($script:CimWorks) {
        try {
            $procs = Get-CimInstance Win32_Process -ErrorAction Stop
            $out = @()
            foreach ($p in $procs) {
                $out += [pscustomobject]@{ Name=$p.Name; PID=$p.ProcessId; ExecutablePath=$p.ExecutablePath; CommandLine=$p.CommandLine; Source="CIM" }
            }
            return @{ Processes=$out; Source="CIM" }
        } catch { }
    }
    try {
        $procs = Get-Process -ErrorAction Stop
        $out = @()
        foreach ($p in $procs) {
            $path = $null
            try { $path = $p.Path } catch { }
            $out += [pscustomobject]@{ Name=$p.Name; PID=$p.Id; ExecutablePath=$path; CommandLine=""; Source="Get-Process" }
        }
        return @{ Processes=$out; Source="Get-Process" }
    } catch { }
    return @{ Processes=@(); Source="none" }
}

# ---- Drivers ----
function Get-DriversAll {
    if ($script:CimWorks) {
        try {
            $drv = Get-CimInstance Win32_SystemDriver -ErrorAction Stop
            $out = @()
            foreach ($d in $drv) {
                $out += [pscustomobject]@{ Name=$d.Name; PathName=$d.PathName; State=$d.State; Source="CIM" }
            }
            return @{ Drivers=$out; Source="CIM" }
        } catch { }
    }
    try {
        $out = @()
        foreach ($k in (Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction Stop)) {
            $p = Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue
            if (-not $p -or -not $p.Type) { continue }
            $t = [int]$p.Type
            if (($t -band 1) -or ($t -band 2)) {
                $img = $p.ImagePath
                if ($img) {
                    if ($img -match '^\\SystemRoot\\(.+)$') { $img = "$env:SystemRoot\$($matches[1])" }
                    elseif ($img -match '^System32\\(.+)$') { $img = "$env:SystemRoot\System32\$($matches[1])" }
                }
                $out += [pscustomobject]@{ Name=$k.PSChildName; PathName=$img; State="(registry)"; Source="registry" }
            }
        }
        return @{ Drivers=$out; Source="registry" }
    } catch { }
    return @{ Drivers=@(); Source="none" }
}

# ---- Scheduled Tasks ----
function Get-ScheduledTasksAll {
    if ($script:CimWorks) {
        try {
            $tasks = Get-ScheduledTask -ErrorAction Stop
            $out = @()
            foreach ($t in $tasks) {
                foreach ($a in $t.Actions) {
                    $exec = $null; $taskArgs = ""
                    if ($a.PSObject.Properties['Execute'] -and $a.Execute) { $exec = $a.Execute }
                    elseif ($a.PSObject.Properties['Script'] -and $a.Script) { $exec = $a.Script }
                    if ($a.PSObject.Properties['Arguments'] -and $a.Arguments) { $taskArgs = $a.Arguments }
                    if ($exec) {
                        $out += [pscustomobject]@{ TaskName=$t.TaskName; Execute=$exec; Arguments=$taskArgs; Principal=$t.Principal.UserId; Source="CIM" }
                    }
                }
            }
            return @{ Tasks=$out; Source="CIM" }
        } catch { }
    }
    try {
        $csv = & schtasks /query /fo CSV /v 2>$null
        $ec = $LASTEXITCODE
        if ($ec -eq 0 -and $csv) {
            $parsed = $csv | ConvertFrom-Csv -ErrorAction SilentlyContinue
            $out = @()
            foreach ($row in $parsed) {
                $tr = $row.'Task To Run'
                if ($tr -and $row.TaskName) {
                    $exec = $tr
                    if ($tr -match '^"([^"]+)"') { $exec = $matches[1] }
                    elseif ($tr -match '^(\S+\.exe)') { $exec = $matches[1] }
                    $out += [pscustomobject]@{ TaskName=$row.TaskName; Execute=$exec; Arguments=$tr; Principal=$row.'Run As User'; Source="schtasks" }
                }
            }
            if ($out.Count -gt 0) { return @{ Tasks=$out; Source="schtasks" } }
        }
    } catch { }
    try {
        $svc = New-Object -ComObject Schedule.Service
        $svc.Connect()
        $out = New-Object System.Collections.ArrayList
        $walk = {
            param($folder)
            try {
                foreach ($t in $folder.GetTasks(1)) {
                    try {
                        foreach ($a in $t.Definition.Actions) {
                            $exec = $null; $taskArgs = ""
                            try { $exec = $a.Path } catch { }
                            if (-not $exec) { try { $exec = $a.Execute } catch { } }
                            if (-not $exec) { try { $exec = $a.Script } catch { } }
                            try { $taskArgs = $a.Arguments } catch { }
                            if ($exec) {
                                [void]$out.Add([pscustomobject]@{
                                    TaskName=$t.Path; Execute=$exec; Arguments=$taskArgs
                                    Principal=$t.Definition.Principal.UserId; Source="ScheduleService"
                                })
                            }
                        }
                    } catch { }
                }
            } catch { }
            try {
                foreach ($sub in $folder.GetFolders(0)) { & $walk $sub }
            } catch { }
        }
        & $walk ($svc.GetFolder('\'))
        return @{ Tasks=@($out); Source="ScheduleService" }
    } catch { }
    return @{ Tasks=@(); Source="none" }
}

# ---- SMB Shares ----
function Get-SmbSharesAll {
    try {
        $shares = Get-SmbShare -ErrorAction Stop | Where-Object { $_.Name -notmatch '\$$' }
        $out = @()
        foreach ($s in $shares) {
            $rights = @()
            try {
                $acc = Get-SmbShareAccess -Name $s.Name -ErrorAction Stop
                $rights = @($acc | ForEach-Object { @{ Account=$_.AccountName; Right="$($_.AccessRight)" } })
            } catch { }
            $out += [pscustomobject]@{ Name=$s.Name; Path=$s.Path; Rights=$rights; Source="SmbShare" }
        }
        return @{ Shares=$out; Source="SmbShare" }
    } catch { }
    try {
        $raw = & net share 2>$null
        if ($LASTEXITCODE -eq 0 -and $raw) {
            $out = @(); $inList = $false
            foreach ($line in $raw) {
                if ($line -match '^-{3,}') { $inList = $true; continue }
                if ($inList -and $line.Trim()) {
                    $parts = $line -split '\s{2,}'
                    if ($parts.Length -ge 2) {
                        $name = $parts[0].Trim(); $path = $parts[1].Trim()
                        if ($name -notmatch '\$$') {
                            $out += [pscustomobject]@{ Name=$name; Path=$path; Rights=@(); Source="net share" }
                        }
                    }
                }
            }
            return @{ Shares=$out; Source="net share" }
        }
    } catch { }
    return @{ Shares=@(); Source="none" }
}

# ---- HotFixes ----
function Get-HotFixInfo {
    if ($script:CimWorks) {
        try {
            $hf = Get-CimInstance Win32_QuickFixEngineering -ErrorAction Stop | Where-Object { $_.HotFixID }
            $c = ($hf | Measure-Object).Count
            if ($c -gt 0) {
                $last = ($hf | Sort-Object InstalledOn -Descending | Select-Object -First 1)
                return @{ Count=$c; LastID=$last.HotFixID; LastOn=$last.InstalledOn; Source="CIM" }
            }
            return @{ Count=0; Source="CIM" }
        } catch { }
    }
    try {
        $reg = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
        return @{ Count=-1; UBR=[int]$reg.UBR; Build=[int]$reg.CurrentBuildNumber; Source="registry" }
    } catch { }
    return @{ Count=-2; Source="none" }
}

# ---- GPP decode ----
function Decrypt-GPPPassword {
    param([string]$Cpassword)
    try {
        if (-not $Cpassword) { return $null }
        $cp = $Cpassword -replace '\s', ''
        $pad = (4 - ($cp.Length % 4)) % 4
        if ($pad -gt 0) { $cp += ('=' * $pad) }
        $data = [Convert]::FromBase64String($cp)
        $hex = '4e9906e8fc396e158f44d2016e8b7bc6a33d6f9f88d25d4fe35c9fd5018e8a28'
        $key = New-Object byte[] ($hex.Length / 2)
        for ($i = 0; $i -lt $key.Length; $i++) {
            $key[$i] = [Convert]::ToByte($hex.Substring($i * 2, 2), 16)
        }
        $aes = [System.Security.Cryptography.Aes]::Create()
        $aes.Key = $key
        $aes.IV = New-Object byte[] 16
        $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
        $dec = $aes.CreateDecryptor()
        $plain = $dec.TransformFinalBlock($data, 0, $data.Length)
        return [System.Text.Encoding]::Unicode.GetString($plain).TrimEnd([char]0)
    } catch { return $null }
}

function Get-RecycleBinOriginalPath {
    param([string]$IFilePath)
    try {
        $bytes = [System.IO.File]::ReadAllBytes($IFilePath)
        if ($bytes.Length -lt 28) { return $null }
        $pathStr = [System.Text.Encoding]::Unicode.GetString($bytes, 24, $bytes.Length - 24)
        return $pathStr.TrimEnd([char]0)
    } catch { return $null }
}

# ---- DC build via LDAP ----
function Get-DCBuildFromLDAP {
    try {
        $rootDSE = [ADSI]"LDAP://RootDSE"
        $dcHost = $rootDSE.dnsHostName[0]
        if (-not $dcHost) { return 0 }
        $parts = $script:DomainName -split '\.'
        $baseDN = ($parts | ForEach-Object { "DC=$_" }) -join ','
        $s = New-Object System.DirectoryServices.DirectorySearcher
        $s.SearchRoot = [ADSI]"LDAP://$baseDN"
        $s.Filter = "(dNSHostName=$dcHost)"
        [void]$s.PropertiesToLoad.Add('operatingSystemVersion')
        $r = $s.FindOne()
        if ($r -and $r.Properties['operatingsystemversion'][0]) {
            $verStr = "$($r.Properties['operatingsystemversion'][0])"
            if ($verStr -match '\((\d+)\)') { return [int]$matches[1] }
        }
    } catch { }
    return 0
}

# ---- ADSI Enumeration ----
function Invoke-ADSIEnum {
    if (-not $script:IsDomain) { return }
    $parts = $script:DomainName -split '\.'
    $baseDN = ($parts | ForEach-Object { "DC=$_" }) -join ','
    try { $root = [ADSI]"LDAP://$baseDN" } catch { return }

    function New-Searcher {
        param([string]$Filter, [string[]]$Props, $SearchRoot = $null)
        try {
            $s = New-Object System.DirectoryServices.DirectorySearcher
            if ($SearchRoot) { $s.SearchRoot = $SearchRoot } else { $s.SearchRoot = $root }
            $s.Filter = $Filter
            $s.PageSize = 100; $s.SizeLimit = 1000
            foreach ($p in $Props) { [void]$s.PropertiesToLoad.Add($p) }
            return $s
        } catch { return $null }
    }

    $s = New-Searcher "(objectClass=user)" @('samaccountname','description','info')
    if ($s) {
        try {
            foreach ($r in $s.FindAll()) {
                $sam = $r.Properties['samaccountname'][0]
                $blob = "$($r.Properties['description'][0]) $($r.Properties['info'][0])"
                if ($blob -match '(?i)(pass|secret|pwd)') {
                    Add-Finding 'high' "AD: password-like text in description/info for '$sam': $($blob.Trim())"
                }
            }
        } catch { }
    }

    $s = New-Searcher "(|(ms-Mcs-AdmPwd=*)(msLAPS-Password=*)(msLAPS-EncryptedPassword=*))" @('samaccountname','ms-Mcs-AdmPwd')
    if ($s) {
        try {
            foreach ($r in $s.FindAll()) {
                $sam = $r.Properties['samaccountname'][0]
                $laps = $r.Properties['ms-mcs-admpwd']
                if ($laps -and $laps[0]) { Add-Finding 'critical' "LAPS password for '$sam': $($laps[0])" }
                else { Add-Finding 'medium' "LAPS attribute on '$sam' (encrypted/2.0)" }
            }
        } catch { }
    }

    $s = New-Searcher "(&(objectClass=user)(servicePrincipalName=*)(!(objectClass=computer))(!(sAMAccountName=krbtgt)))" @('samaccountname')
    if ($s) {
        try {
            $list = @()
            foreach ($r in $s.FindAll()) {
                $sam = $r.Properties['samaccountname'][0]
                if ($sam -and $sam.ToLower() -ne 'krbtgt') { $list += $sam }
            }
            $self = @($list | Where-Object { $_ -ieq $env:USERNAME })
            $others = @($list | Where-Object { $_ -ine $env:USERNAME })
            if ($others.Count -gt 0) { Add-Finding 'high' "Kerberoastable (other): $($others -join ', ')" }
            if ($self.Count -gt 0) { Add-Finding 'info' "Self kerberoastable: $($self -join ', ') (useless - own TGS)" }
        } catch { }
    }

    $s = New-Searcher "(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=4194304)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))" @('samaccountname')
    if ($s) {
        try {
            $list = @()
            foreach ($r in $s.FindAll()) {
                $sam = $r.Properties['samaccountname'][0]
                if ($sam) { $list += $sam }
            }
            if ($list.Count -gt 0) { Add-Finding 'high' "AS-REP-roastable: $($list -join ', ')" }
        } catch { }
    }

    $s = New-Searcher "(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=32))" @('samaccountname','useraccountcontrol')
    if ($s) {
        try {
            $list = @()
            foreach ($r in $s.FindAll()) {
                $sam = $r.Properties['samaccountname'][0]
                $uacRaw = $r.Properties['useraccountcontrol'][0]
                if ($uacRaw -and (([int]$uacRaw) -band 2) -ne 0) { continue }
                if ($sam) { $list += $sam }
            }
            if ($list.Count -gt 0) { Add-Finding 'high' "PASSWD_NOTREQD enabled: $($list -join ', ')" }
        } catch { }
    }

    $s = New-Searcher "(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=65536)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))" @('samaccountname')
    if ($s) {
        try {
            $list = @()
            foreach ($r in $s.FindAll()) {
                $sam = $r.Properties['samaccountname'][0]
                if ($sam) { $list += $sam }
            }
            if ($list.Count -gt 0) { Add-Finding 'info' "DONT_EXPIRE_PASSWORD: $($list -join ', ')" }
        } catch { }
    }

    $s = New-Searcher "(&(objectClass=user)(adminCount=1))" @('samaccountname')
    if ($s) {
        try {
            $list = @()
            foreach ($r in $s.FindAll()) {
                $sam = $r.Properties['samaccountname'][0]
                if ($sam) { $list += $sam }
            }
            if ($list.Count -gt 0) { Add-Finding 'info' "adminCount=1: $($list.Count) users - $($list -join ', ')" }
        } catch { }
    }

    $s = New-Searcher "(sAMAccountName=krbtgt)" @('pwdlastset')
    if ($s) {
        try {
            $r = $s.FindOne()
            if ($r -and $r.Properties['pwdlastset'][0]) {
                $dt = [DateTime]::FromFileTime([int64]$r.Properties['pwdlastset'][0])
                $days = ((Get-Date) - $dt).Days
                if ($days -gt 180) { Add-Finding 'high' "krbtgt password NOT rotated for $days days (last: $dt)" }
                else { Add-Finding 'info' "krbtgt last set: $dt ($days days ago)" }
            }
        } catch { }
    }

    $s = New-Searcher "(objectClass=trustedDomain)" @('trustpartner','trustdirection')
    if ($s) {
        try {
            foreach ($r in $s.FindAll()) {
                $partner = $r.Properties['trustpartner'][0]
                $dir = $r.Properties['trustdirection'][0]
                $dirName = switch ($dir) { 0 {"Inbound"}; 1 {"Outbound"}; 2 {"Bidirectional"}; 3 {"Inbound+Outbound"}; default {"?"} }
                if ($partner) { Add-Finding 'info' "Trust: $partner ($dirName)" }
            }
        } catch { }
    }

    $s = New-Searcher "(msDS-AllowedToActOnBehalfOfOtherIdentity=*)" @('samaccountname')
    if ($s) {
        try {
            $list = @()
            foreach ($r in $s.FindAll()) {
                $sam = $r.Properties['samaccountname'][0]
                if ($sam) { $list += $sam }
            }
            if ($list.Count -gt 0) { Add-Finding 'high' "RBCD configured: $($list -join ', ')" }
        } catch { }
    }

    $s = New-Searcher "(msDS-KeyCredentialLink=*)" @('samaccountname')
    if ($s) {
        try {
            $list = @()
            foreach ($r in $s.FindAll()) {
                $sam = $r.Properties['samaccountname'][0]
                if ($sam) { $list += $sam }
            }
            if ($list.Count -gt 0) { Add-Finding 'high' "Shadow Credentials: $($list -join ', ')" }
        } catch { }
    }

    $s = New-Searcher "(msDS-AllowedToDelegateTo=*)" @('samaccountname','msDS-AllowedToDelegateTo')
    if ($s) {
        try {
            $list = @()
            foreach ($r in $s.FindAll()) {
                $sam = $r.Properties['samaccountname'][0]
                $targets = $r.Properties['msds-allowedtodelegateto']
                if ($sam -and $targets) {
                    $tlist = @(); foreach ($t in $targets) { $tlist += "$t" }
                    $list += "$sam -> $($tlist -join ', ')"
                }
            }
            if ($list.Count -gt 0) { Add-Finding 'high' "Constrained delegation: $($list -join '; ')" }
        } catch { }
    }

    $s = New-Searcher "(&(|(objectClass=user)(objectClass=computer))(userAccountControl:1.2.840.113556.1.4.803:=524288)(!(userAccountControl:1.2.840.113556.1.4.803:=8192)))" @('samaccountname')
    if ($s) {
        try {
            $list = @()
            foreach ($r in $s.FindAll()) {
                $sam = $r.Properties['samaccountname'][0]
                if ($sam -and $sam.ToLower() -ne 'krbtgt') { $list += $sam }
            }
            if ($list.Count -gt 0) { Add-Finding 'high' "Unconstrained delegation: $($list -join ', ')" }
        } catch { }
    }

    $s = New-Searcher "(msDS-ManagedAccountPrecededByLink=*)" @('samaccountname','msDS-ManagedAccountPrecededByLink')
    if ($s) {
        try {
            $list = @()
            foreach ($r in $s.FindAll()) {
                $sam = $r.Properties['samaccountname'][0]
                $link = $r.Properties['msds-managedaccountprecededbylink'][0]
                if ($sam) { $list += "$sam (link: $link)" }
            }
            if ($list.Count -gt 0) { Add-Finding 'high' "dMSA/BadSuccessor: $($list -join '; ')" }
        } catch { }
    }
    $s = New-Searcher "(objectClass=msDS-DelegatedManagedServiceAccount)" @('samaccountname')
    if ($s) {
        try {
            foreach ($r in $s.FindAll()) {
                $sam = $r.Properties['samaccountname'][0]
                if ($sam) { Add-Finding 'medium' "dMSA account: $sam" }
            }
        } catch { }
    }

    $s = New-Searcher "(sIDHistory=*)" @('samaccountname')
    if ($s) {
        try {
            $list = @()
            foreach ($r in $s.FindAll()) {
                $sam = $r.Properties['samaccountname'][0]
                if ($sam) { $list += $sam }
            }
            if ($list.Count -gt 0) { Add-Finding 'medium' "SIDHistory populated: $($list -join ', ')" }
        } catch { }
    }

    try {
        $s = New-Object System.DirectoryServices.DirectorySearcher
        $s.SearchRoot = $root
        $s.Filter = "(isDeleted=TRUE)"
        $s.Tombstone = $true
        $s.PageSize = 100; $s.SizeLimit = 200
        [void]$s.PropertiesToLoad.Add('name')
        $list = @()
        foreach ($r in $s.FindAll()) {
            $nm = $r.Properties['name'][0]
            if ($nm) { $list += $nm }
            if ($list.Count -ge 50) { break }
        }
        if ($list.Count -gt 0) {
            Add-Finding 'high' "Deleted objects (AD Recycle Bin): $($list.Count) - $($list -join ', ')"
        }
    } catch {
        Trace-Action "ADSI-DeletedObjects" "SKIP" "deleted objects: $($_.Exception.Message -replace "`n",' ')"
    }

    $s = New-Searcher "(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=16777216))" @('samaccountname')
    if ($s) {
        try {
            $list = @()
            foreach ($r in $s.FindAll()) {
                $sam = $r.Properties['samaccountname'][0]
                if ($sam) { $list += $sam }
            }
            if ($list.Count -gt 0) { Add-Finding 'high' "Protocol Transition delegation: $($list -join ', ')" }
        } catch { }
    }
}

# ---- Presentation ----
function Write-Banner {
    param([string]$HostName, [string]$UserName, [string]$Kern, [string]$Role)
    Write-Host ""
    Write-Host "  $($CC.Teal)WinEnum $($CC.R) $($CC.D)-$($CC.R) $($CC.Green)$HostName$($CC.R) $($CC.D)|$($CC.R) $($CC.Yellow)$UserName$($CC.R) $($CC.D)|$($CC.R) $($CC.Peach)$Kern$($CC.R) $($CC.D)|$($CC.R) $($CC.Blue)$Role$($CC.R)"
}

function Close-Section {
    if ($script:CurTitle -eq "") { return }
    $c = $CC
    if (-not $script:CurNoClean) {
        if ($script:CurState -eq "PASS" -and $script:CurFailFindings -eq 0) {
            Write-Host "  $($c.Green)[OK]$($c.R) $($c.D)clean$($c.R)"
        } elseif ($script:CurState -eq "SKIPPED") {
            Write-Host "  $($c.Gray)[-]$($c.R) $($c.Gray)skipped$($c.R): $($script:CurReason)"
        } elseif ($script:CurState -eq "ERROR") {
            Write-Host "  $($c.DarkRed)[E]$($c.R) $($c.DarkRed)error$($c.R): $($script:CurReason)"
        } elseif ($script:CurState -eq "UNKNOWN") {
            Write-Host "  $($c.Yellow)[?]$($c.R) $($c.Yellow)unknown$($c.R): $($script:CurReason)"
        }
    }
    $script:CurTitle=""; $script:CurNoClean=$false; $script:CurState="PASS"; $script:CurReason=""
    $script:CurFindings=0; $script:CurFailFindings=0
}

function Write-Section {
    param([string]$Title, [switch]$NoClean)
    Close-Section
    $script:CurTitle=$Title; $script:CurNoClean=$NoClean.IsPresent; $script:CurState="PASS"; $script:CurReason=""
    $script:CurFindings=0; $script:CurFailFindings=0
    Write-Host ""
    Write-Host "  $($CC.D)---$($CC.R) $($CC.B)$($CC.Teal)$Title$($CC.R) $($CC.D)---$($CC.R)"
}

function Write-Finding {
    param([string]$Severity, [string]$Message)
    switch ($Severity) {
        'critical' { $col=$CC.DarkRed; $mk="[X]"; $lbl="CRIT" }
        'high'     { $col=$CC.Red;     $mk="[!]"; $lbl="HIGH" }
        'medium'   { $col=$CC.Yellow;  $mk="[-]"; $lbl="MED"  }
        'info'     { $col=$CC.Gray;    $mk="[.]"; $lbl="INFO" }
        'error'    { $col=$CC.DarkRed; $mk="[E]"; $lbl="ERR"  }
        default    { $col=$CC.Gray;    $mk="[.]"; $lbl="INFO" }
    }
    $lines = $Message -split "`n", 2
    $first = $lines[0]
    $lblPad = $lbl.PadRight(4)
    Write-Host "  $($CC.B)$col$mk$($CC.R) $col$lblPad$($CC.R) $col$first$($CC.R)"
    if ($lines.Length -gt 1) {
        foreach ($s in ($lines[1] -split "`n")) {
            if ($s.Trim() -ne "") { Write-Host "        $($CC.D)$s$($CC.R)" }
        }
    }
}

function Add-Finding {
    param([string]$Severity, [string]$Message)
    switch ($Severity) {
        'critical' { $script:Counts.Critical++; $script:CurFailFindings++; $script:CurFindings++ }
        'high'     { $script:Counts.High++;     $script:CurFailFindings++; $script:CurFindings++ }
        'medium'   { $script:Counts.Medium++;   $script:CurFailFindings++; $script:CurFindings++ }
        'info'     { $script:Counts.Info++ }
        'error'    { $script:Counts.Error++;    $script:CurFailFindings++; $script:CurFindings++ }
    }
    if ($Severity -ne 'info' -and $script:CurState -eq "PASS") { $script:CurState = "FAIL" }
    if ($Severity -ne 'info' -or $script:ShowInfo) {
        Write-Finding -Severity $Severity -Message $Message
    }
}

function Set-SectionState {
    param([string]$State, [string]$Reason)
    if ($script:CurState -eq "PASS") { $script:CurState = $State; $script:CurReason = $Reason }
}

function Write-Summary {
    Close-Section
    Write-Section "SUMMARY"
    Write-Host "  $($CC.B)$($CC.DarkRed)[X]$($CC.R) CRIT   $($script:Counts.Critical)"
    Write-Host "  $($CC.B)$($CC.Red)[!]$($CC.R) HIGH   $($script:Counts.High)"
    Write-Host "  $($CC.B)$($CC.Yellow)[-]$($CC.R) MED    $($script:Counts.Medium)"
    if ($script:ShowInfo) {
        Write-Host "  $($CC.B)$($CC.Gray)[.]$($CC.R) INFO   $($script:Counts.Info)"
    }
    Write-Host "  $($CC.B)$($CC.DarkRed)[E]$($CC.R) ERR    $($script:Counts.Error)"

    if ($script:Counts.Critical -eq 0 -and $script:Counts.High -eq 0 -and $script:Counts.Medium -eq 0 -and $script:Counts.Error -eq 0) {
        Write-Host ""
        Write-Host "  $($CC.B)$($CC.Green)[OK]$($CC.R) no critical/high/medium findings"
    }
    if ($script:Errors.Count -gt 0 -and $script:ShowInfo) {
        Write-Host ""
        Write-Host "  $($CC.Yellow)captured errors ($($script:Errors.Count)):$($CC.R)"
        $i = 0
        foreach ($e in $script:Errors) {
            $i++; if ($i -gt 40) { Write-Host "    $($CC.Gray)... and $($script:Errors.Count - 40) more$($CC.R)"; break }
            Write-Host "    $($CC.Gray)[$($e.Context)] $($e.Message)$($CC.R)"
        }
    }
    Write-Host ""
    Write-Host "  $($CC.Gray)trace:   $($script:TraceFile)$($CC.R)"
    Write-Host "  $($CC.Gray)output:  $($script:_OutputLog)$($CC.R)"
    Write-Host ""
}

# ---- Check functions ----
function Check-Identity {
    Write-Section "IDENTITY" -NoClean
    $who = "$env:USERDOMAIN\$env:USERNAME"
    $os = Get-OSInfo; $dom = Get-DomainInfo
    $arch = $env:PROCESSOR_ARCHITECTURE
    $admin = if ($script:IsAdmin) { "yes" } else { "no" }
    $role = if ($script:IsDomain) {
        if ($script:IsDC) { "Domain Controller" } else { "Domain Member" }
    } else {
        if ($script:IsDC) { "DC" } else { "Workstation" }
    }

    Write-Host "  $($CC.White)User:$($CC.R)      $who"
    Write-Host "  $($CC.White)Host:$($CC.R)      $env:COMPUTERNAME"
    Write-Host "  $($CC.White)OS:$($CC.R)        $($os.Caption) - $($os.Version) ($arch)"
    Write-Host "  $($CC.White)Role:$($CC.R)      $role"
    if ($dom.IsDomain) { Write-Host "  $($CC.White)Domain:$($CC.R)    $($dom.Domain)" }
    else { Write-Host "  $($CC.White)Workgroup:$($CC.R) $($dom.Domain)" }
    Write-Host "  $($CC.White)Elevated:$($CC.R)  $admin  $($CC.D)|$($CC.R)  $($CC.White)Integrity:$($CC.R) $($script:IntegrityLevel)"

    if ($who.ToLower() -match 'local service') {
        $script:IsLocalService = $true
        Add-Finding 'medium' "LOCAL SERVICE account - use FullPowers.exe to restore SeImpersonate"
    }
    if ($who.ToLower() -match 'network service') {
        $script:IsNetworkService = $true
        Add-Finding 'medium' "NETWORK SERVICE account - use FullPowers.exe"
    }
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        foreach ($g in $id.Groups) {
            if ("$g" -eq 'S-1-5-32-544' -and -not $script:IsAdmin) {
                Add-Finding 'info' "User in BUILTIN\Administrators but not elevated (UAC active)"
                break
            }
        }
    } catch { }
    try {
        $envHits = @()
        foreach ($e in (Get-ChildItem env: -ErrorAction SilentlyContinue)) {
            if ($e.Name -match '(?i)(pass|pwd|secret|token|key|cred|api)' -and $e.Value) {
                $envHits += "$($e.Name)=$($e.Value)"
            }
        }
        if ($envHits.Count -gt 0) {
            Add-Finding 'high' "Secrets in environment: $($envHits -join ' | ')"
        }
    } catch { }
}

function Check-Privileges {
    Write-Section "TOKEN PRIVILEGES"
    $script:PrivMap = @{}

    try {
        $privs = & whoami /priv 2>$null
        if ($privs -and ($privs -match 'Se[A-Za-z]+Privilege')) {
            foreach ($line in $privs) {
                if ($line -match '^\s*(Se[A-Za-z]+Privilege)\s+') {
                    $pname = $matches[1]
                    $state = "unknown"
                    if ($line -match '(?i)Enabled') { $state = "Enabled" }
                    elseif ($line -match '(?i)Disabled') { $state = "Disabled" }
                    $script:PrivMap[$pname] = $state
                }
            }
        }
    } catch { }

    if ($script:PrivMap.Count -eq 0 -and (Initialize-TokenType)) {
        try {
            $dict = [WinEnumTokenV15]::GetPrivileges()
            if ($dict -and $dict.Count -gt 0) {
                foreach ($k in $dict.Keys) { $script:PrivMap[$k] = $dict[$k] }
            }
        } catch { }
    }

    if ($script:PrivMap.Count -eq 0) {
        Set-SectionState ERROR "no privilege data"
        return
    }

    $interesting = @{
        'SeImpersonatePrivilege'        = @('critical', 'Potato: PrintSpoofer64 / SigmaPotato / GodPotato')
        'SeAssignPrimaryTokenPrivilege' = @('critical', 'Potato family')
        'SeBackupPrivilege'             = @('critical', 'reg save HKLM\SAM/SYSTEM; diskshadow')
        'SeRestorePrivilege'            = @('critical', 'SeRestoreAbuse.exe <payload>')
        'SeTakeOwnershipPrivilege'      = @('critical', 'takeown /f <file>; icacls <file> /grant <user>:F')
        'SeDebugPrivilege'              = @('critical', 'procdump -ma lsass.exe lsass.dmp')
        'SeLoadDriverPrivilege'         = @('high',     'Capcom.sys + ExploitCapcom.exe')
        'SeManageVolumePrivilege'       = @('high',     'SeManageVolumeExploit.exe')
        'SeTcbPrivilege'                = @('critical', 'tcb.exe')
        'SeCreateTokenPrivilege'        = @('critical', 'Create arbitrary tokens')
        'SeSecurityPrivilege'           = @('high',     'Manage audit log')
    }

    $matched = 0
    foreach ($p in $interesting.Keys) {
        if (-not $script:PrivMap.ContainsKey($p)) { continue }
        $matched++
        $state = $script:PrivMap[$p]
        $sev = $interesting[$p][0]; $desc = $interesting[$p][1]
        if ($state -eq "Enabled") { Add-Finding $sev "${p} - ENABLED -> $desc" }
        elseif ($state -eq "Disabled") { Add-Finding 'medium' "${p} - DISABLED -> EnableAllTokenPrivs.ps1" }
        else { Add-Finding 'medium' "${p} - present -> $desc" }
    }

    if (($script:IsLocalService -or $script:IsNetworkService) -and -not $script:PrivMap.ContainsKey('SeImpersonatePrivilege')) {
        Add-Finding 'critical' "Running as $env:USERNAME without SeImpersonate - use FullPowers.exe"
    }

    if ($script:PrivMap.Count -gt 0) {
        $allNames = @($script:PrivMap.Keys | Sort-Object)
        if ($matched -eq 0) {
            Write-Host "  $($CC.D)[i]$($CC.R) $($CC.Gray)privileges: $($allNames.Count) total, none high-value (use -IncludeInfo for list)$($CC.R)"
        }
        foreach ($n in $allNames) {
            Add-Finding 'info' "$n ($($script:PrivMap[$n]))"
        }
    }
}

function Check-LocalUsers {
    Write-Section "LOCAL USERS"
    if ($script:IsDC) {
        Set-SectionState SKIPPED "DC - no local SAM users"
        return
    }
    $r = Get-LocalUsersAll
    if (-not $r.Users -or $r.Users.Count -eq 0) { Set-SectionState UNKNOWN "user enumeration failed"; return }
    foreach ($u in $r.Users) {
        $flags = @()
        if ($u.Disabled -eq $true)          { $flags += "disabled" }
        if ($u.PasswordRequired -eq $false) { $flags += "no-pass-required" }
        if ($u.Lockout -eq $true)           { $flags += "locked" }
        if ($u.SID -match '-500$')          { $flags += "BUILTIN-ADMIN" }
        if ($u.SID -match '-501$')          { $flags += "guest" }
        if ($flags -contains 'no-pass-required') {
            Add-Finding 'high' "User '$($u.Name)' - no password required ($($flags -join ', '))"
        } elseif ($script:ShowInfo) {
            Add-Finding 'info' "User '$($u.Name)' - $($flags -join ', ')"
        }
    }
}

function Check-LocalGroups {
    Write-Section "PRIVILEGED GROUPS"
    $privGroups = @(
        @{Name='Administrators';                SID='S-1-5-32-544'; Sev='high'}
        @{Name='Backup Operators';              SID='S-1-5-32-551'; Sev='high'}
        @{Name='Server Operators';              SID='S-1-5-32-549'; Sev='high'}
        @{Name='Account Operators';             SID='S-1-5-32-548'; Sev='high'}
        @{Name='Print Operators';               SID='S-1-5-32-550'; Sev='high'}
        @{Name='Hyper-V Administrators';        SID='S-1-5-32-578'; Sev='high'}
        @{Name='Remote Desktop Users';          SID='S-1-5-32-555'; Sev='medium'}
        @{Name='Remote Management Users';       SID='S-1-5-32-580'; Sev='medium'}
        @{Name='Event Log Readers';             SID='S-1-5-32-573'; Sev='high'}
        @{Name='Certificate Service DCOM Access'; SID='S-1-5-32-574'; Sev='medium'}
        @{Name='Network Configuration Operators'; SID='S-1-5-32-556'; Sev='medium'}
        @{Name='Cryptographic Operators';       SID='S-1-5-32-569'; Sev='medium'}
        @{Name='Distributed COM Users';         SID='S-1-5-32-562'; Sev='medium'}
        @{Name='Storage Replica Administrators'; SID='S-1-5-32-582'; Sev='high'}
        @{Name='DnsAdmins';                     SID='';             Sev='critical'}
    )
    $errors=0; $emptyGroups=0; $found=0
    foreach ($g in $privGroups) {
        $r = Get-LocalGroupMembers -GroupName $g.Name -GroupSID $g.SID
        if ($r.Error -eq "not-found") { continue }
        if ($r.Error) { $errors++; continue }
        if (-not $r.Members -or $r.Members.Count -eq 0) { $emptyGroups++; continue }
        $found++
        $me = $r.Members -match [regex]::Escape($env:USERNAME)

        if ($script:IsDC -and $g.Name -eq 'Administrators') {
            $stdMembers = @('Domain Admins','Enterprise Admins','Administrator')
            $unusual = @($r.Members | Where-Object { $_ -notin $stdMembers -and $_ -notmatch '^(BUILTIN|NT AUTHORITY)' })
            if ($unusual.Count -gt 0) {
                Add-Finding 'high' "Non-standard member(s) of Administrators on DC: $($unusual -join ', ')"
            } else {
                Add-Finding 'info' "Administrators on DC: $($r.Members -join ', ') [standard DC]"
            }
            continue
        }

        $sev = $g.Sev
        if ($me -and $g.Name -eq 'Administrators') { $sev = 'info' }
        Add-Finding $sev "$($g.Name) ($($r.Source)): $($r.Members -join ', ')"
    }
    if ($found -eq 0 -and ($errors -gt 0 -or $emptyGroups -gt 0)) {
        Set-SectionState UNKNOWN "$($errors + $emptyGroups) group(s) not readable or empty"
    }
}

function Check-Registry {
    Write-Section "REGISTRY"
    try {
        $hklm = Get-RegValueRaw "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer" "AlwaysInstallElevated"
        $hkcu = Get-RegValueRaw "HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer" "AlwaysInstallElevated"
        if ("$hklm" -eq '1' -and "$hkcu" -eq '1') { Add-Finding 'critical' "AlwaysInstallElevated=1" }
    } catch { }
    try {
        $sys = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -ErrorAction Stop
        if ($sys.EnableLUA -eq 0) { Add-Finding 'high' "EnableLUA=0 (UAC disabled)" }
        if ($sys.ConsentPromptBehaviorAdmin -eq 0 -and $sys.PromptOnSecureDesktop -eq 0) { Add-Finding 'high' "UAC prompt disabled for admins" }
    } catch { }
    try {
        $wd = Get-RegValueRaw "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" "UseLogonCredential"
        if ("$wd" -eq '1') { Add-Finding 'high' "WDigest UseLogonCredential=1" }
    } catch { }
    foreach ($k in @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
    )) {
        if (-not (Test-Path $k)) { continue }
        try {
            $acl = Get-Acl $k -ErrorAction Stop
            foreach ($ace in $acl.Access) {
                $sid = $null
                try { $sid = $ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { }
                if ($sid -and ($script:UserSIDs -contains $sid)) {
                    if ($ace.RegistryRights.ToString() -match 'SetValue|WriteKey|FullControl') { Add-Finding 'high' "Writable autorun key: $k" }
                }
            }
        } catch { }
    }
    try {
        $wl = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" -ErrorAction Stop
        if ($wl.Shell    -and $wl.Shell    -ne 'explorer.exe') { Add-Finding 'high' "Non-default Winlogon Shell: $($wl.Shell)" }
        if ($wl.Userinit -and $wl.Userinit -ne 'C:\Windows\system32\userinit.exe,') { Add-Finding 'high' "Non-default Winlogon Userinit: $($wl.Userinit)" }
        if ($wl.AutoAdminLogon -eq '1' -or ($wl.DefaultUserName -and $wl.DefaultPassword)) { Add-Finding 'critical' "Autologon creds: $($wl.DefaultUserName):$($wl.DefaultPassword)" }
    } catch { }
    try {
        $ai = Get-RegValueRaw "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows" "AppInit_DLLs"
        if ($ai) { Add-Finding 'high' "AppInit_DLLs populated: $ai" }
    } catch { }
    try {
        $ifeo = Get-ChildItem "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options" -ErrorAction Stop
        foreach ($k in $ifeo) {
            $dbg = (Get-ItemProperty $k.PSPath -Name Debugger -ErrorAction SilentlyContinue).Debugger
            if ($dbg) { Add-Finding 'high' "IFEO Debugger: $($k.PSChildName) -> $dbg" }
        }
    } catch { }
    try {
        $base = "HKCU:\Software\Classes\CLSID"
        if (Test-Path $base) {
            foreach ($k in (Get-ChildItem $base -ErrorAction SilentlyContinue)) {
                $ip = Join-Path $k.PSPath "InprocServer32"
                if (Test-Path $ip) {
                    $val = (Get-ItemProperty $ip -Name "(default)" -ErrorAction SilentlyContinue).'(default)'
                    if ($val -and -not (Test-FileExists $val)) { Add-Finding 'high' "COM hijack: $($k.PSChildName) -> $val" }
                }
            }
        }
    } catch { }
    try {
        $ep = Get-RegValueRaw "HKLM:\SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell" "ExecutionPolicy"
        if ($ep -in 'Unrestricted','Bypass') { Add-Finding 'medium' "PowerShell ExecutionPolicy = $ep" }
    } catch { }
    try {
        $s = Get-RegValueRaw "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" "RequireSecuritySignature"
        if ($null -eq $s -or "$s" -eq '0') { Add-Finding 'medium' "SMB signing NOT required (server)" }
    } catch { }
    try {
        $lsa = Get-RegValueRaw "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" "RestrictAnonymous"
        if ("$lsa" -eq '0') { Add-Finding 'medium' "Lsa RestrictAnonymous=0" }
    } catch { }
    try {
        $dns = Get-RegValueRaw "HKLM:\SYSTEM\CurrentControlSet\Services\Dns\Parameters" "ServerLevelPluginDll"
        if ($dns) { Add-Finding 'critical' "DNS ServerLevelPluginDll set: $dns" }
    } catch { }
    try {
        $latfp = Get-RegValueRaw "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "LocalAccountTokenFilterPolicy"
        if ("$latfp" -eq '1') { Add-Finding 'high' "LocalAccountTokenFilterPolicy=1" }
    } catch { }
    try {
        $lbpu = Get-RegValueRaw "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" "LimitBlankPasswordUse"
        if ("$lbpu" -eq '0') { Add-Finding 'high' "LimitBlankPasswordUse=0" }
    } catch { }
    try {
        $wu = Get-RegValueRaw "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate" "WUServer"
        $useWU = Get-RegValueRaw "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" "UseWUServer"
        if ($wu) { Add-Finding 'medium' "WSUS configured: WUServer=$wu (UseWUServer=$useWU)" }
    } catch { }
    $pendingReboot = $false
    foreach ($k in @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
    )) {
        if (Test-Path $k) { $pendingReboot = $true; break }
    }
    if (-not $pendingReboot) {
        $pfro = Get-RegValueRaw "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager" "PendingFileRenameOperations"
        if ($pfro) { $pendingReboot = $true }
    }
    if ($pendingReboot) { Add-Finding 'info' "Pending reboot detected" }
}

function Check-Services {
    Write-Section "SERVICES"
    $r = Get-ServicesAll
    if (-not $r.Services -or $r.Services.Count -eq 0) { Set-SectionState UNKNOWN "all enumeration methods failed"; return }

    $sdshowWorks = $false
    try {
        $test = & sc.exe sdshow wuauserv 2>$null
        if ($LASTEXITCODE -eq 0 -and $test) { $sdshowWorks = $true }
    } catch { }
    if (-not $sdshowWorks) {
        Add-Finding 'info' "sc.exe sdshow blocked (AppLocker?) - skipping service ACL checks"
    }

    $unquotedCount = 0; $writableCount = 0; $aclCount = 0; $regCount = 0
    foreach ($svc in $r.Services) {
        $path = $svc.ImagePath
        if (-not $path) { continue }
        $cands = Get-UnquotedCandidates $path
        if ($cands.Count -gt 0) {
            $vulnerable = $true
            foreach ($c in $cands) { if (Test-FileExists $c) { $vulnerable = $false; break } }
            if ($vulnerable) {
                $writableDir = $false
                foreach ($c in $cands) {
                    $dir = Split-Path -Parent $c
                    if ($dir -and (Test-Writable $dir)) { $writableDir = $true; break }
                }
                $unquotedCount++
                if ($writableDir) { Add-Finding 'critical' "Unquoted service path exploitable: $($svc.Name) -> $path" }
                else { Add-Finding 'high' "Unquoted service path: $($svc.Name) -> $path" }
            }
        }
        $exe = Get-ServiceExe $path
        if ($exe -and (Test-FileExists $exe)) {
            if (Test-Writable $exe) { $writableCount++; Add-Finding 'high' "Writable service binary: $($svc.Name) -> $exe" }
        }
        if ($sdshowWorks) {
            try {
                $sd = (& sc.exe sdshow $svc.Name 2>$null) -join ''
                if ($LASTEXITCODE -eq 0 -and $sd -and -not ($sd -match 'FAILED|DENIED')) {
                    $dangerous = Test-ServiceSDDLWritable -Sddl $sd
                    if ($dangerous.Count -gt 0) {
                        $aclCount++
                        Add-Finding 'critical' "Writable service ACL: $($svc.Name) -> $($dangerous -join ' | ')"
                    }
                }
            } catch { }
        }
        $svcKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$($svc.Name)"
        if (Test-Path $svcKey) {
            try {
                $acl = Get-Acl $svcKey -ErrorAction Stop
                foreach ($ace in $acl.Access) {
                    $sid = $null
                    try { $sid = $ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { }
                    if ($sid -and ($script:UserSIDs -contains $sid)) {
                        if ($ace.RegistryRights.ToString() -match 'SetValue|WriteKey|FullControl') {
                            $regCount++
                            Add-Finding 'high' "Writable service reg key: $svcKey"
                            break
                        }
                    }
                }
            } catch { }
        }
    }
    Trace-Action "Check-Services" "OK" "scanned=$($r.Services.Count) unquoted=$unquotedCount writable=$writableCount weakACL=$aclCount weakReg=$regCount"
}

function Check-ScheduledTasks {
    Write-Section "SCHEDULED TASKS"
    $r = Get-ScheduledTasksAll
    if (-not $r.Tasks -or $r.Tasks.Count -eq 0) {
        Set-SectionState UNKNOWN "scheduled tasks not readable via any method"
        return
    }
    $writableFound = 0
    foreach ($t in $r.Tasks) {
        $exe = $t.Execute
        if (-not $exe) { continue }
        $clean = $exe -replace '^"|"$', ''
        if (Test-FileExists $clean) {
            if (Test-Writable $clean) { $writableFound++; Add-Finding 'high' "Writable task action: $($t.TaskName) -> $clean" }
        }
        if ($t.Arguments) {
            $argsClean = $t.Arguments -replace '^"|"$', ''
            $argFile = ($argsClean -split '\s+')[0]
            if ($argFile -match '\.(ps1|bat|cmd|vbs|js)$' -and (Test-FileExists $argFile)) {
                if (Test-Writable $argFile) { $writableFound++; Add-Finding 'high' "Writable task script: $($t.TaskName) -> $argFile" }
            }
        }
    }
    Trace-Action "Check-ScheduledTasks" "OK" "checked=$($r.Tasks.Count) writable=$writableFound"
}

function Check-Drivers {
    Write-Section "DRIVERS"
    $r = Get-DriversAll
    if (-not $r.Drivers -or $r.Drivers.Count -eq 0) { Set-SectionState UNKNOWN "driver enumeration failed"; return }
    $writableFound = 0
    foreach ($d in $r.Drivers) {
        $path = $d.PathName
        if (-not $path) { continue }
        if (Test-FileExists $path) {
            if (Test-Writable $path) { $writableFound++; Add-Finding 'critical' "Writable driver binary: $($d.Name) -> $path" }
        }
    }
    Trace-Action "Check-Drivers" "OK" "checked=$($r.Drivers.Count) writable=$writableFound"
}

function Check-Processes {
    Write-Section "PROCESSES"
    $r = Get-ProcessesAll
    if (-not $r.Processes -or $r.Processes.Count -eq 0) { Set-SectionState UNKNOWN "process enumeration failed"; return }
    $writableFound = 0; $withPath = 0
    foreach ($p in $r.Processes) {
        $exe = $p.ExecutablePath
        if (-not $exe) { continue }
        $withPath++
        if (-not (Test-FileExists $exe)) { continue }
        if (-not (Test-Writable $exe)) { continue }
        $writableFound++
        Add-Finding 'high' "Writable process binary: $($p.Name) pid=$($p.PID) -> $exe"
    }
    if ($script:ShowInfo) {
        foreach ($p in $r.Processes) {
            if ($p.CommandLine -and $p.CommandLine -match 'pass|token|secret|key') {
                Add-Finding 'info' "Cmdline: $($p.Name) ($($p.PID)): $($p.CommandLine)"
            }
        }
    }
    Trace-Action "Check-Processes" "OK" "checked=$($r.Processes.Count) withPath=$withPath writable=$writableFound"
}

# ---- Network ----
function Get-NetConnectionsAll {
    $result = New-Object System.Collections.ArrayList
    $source = "none"
    try {
        $ns = & netstat -ano 2>$null
        if ($ns) {
            foreach ($line in $ns) {
                if ($line -match '^\s*(TCP|UDP)\s+(\S+)\s+(\S+)(?:\s+(\S+))?\s+(\d+)\s*$') {
                    [void]$result.Add([pscustomobject]@{
                        Proto=$matches[1]; Local=$matches[2]; Remote=$matches[3]
                        State=$matches[4]; PID=[int]$matches[5]
                    })
                }
            }
            if ($result.Count -gt 0) { $source = "netstat" }
        }
    } catch { }
    if ($result.Count -eq 0 -and (Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue)) {
        try {
            foreach ($c in (Get-NetTCPConnection -ErrorAction Stop)) {
                $la = "$($c.LocalAddress):$($c.LocalPort)"
                $ra = "$($c.RemoteAddress):$($c.RemotePort)"
                $st = "$($c.State)".ToUpper()
                if ($st -eq 'LISTEN') { $st = 'LISTENING' }
                [void]$result.Add([pscustomobject]@{
                    Proto="TCP"; Local=$la; Remote=$ra; State=$st; PID=[int]$c.OwningProcess
                })
            }
            if ($result.Count -gt 0) { $source = "Get-NetTCPConnection" }
        } catch { }
    }
    return @{ Connections=@($result); Source=$source }
}

function Get-PortLabel {
    param([int]$Port)
    $portMap = @{
        21='FTP'; 22='SSH'; 23='Telnet'; 25='SMTP'; 53='DNS'; 80='HTTP'; 88='Kerberos';
        110='POP3'; 111='rpcbind'; 135='RPC'; 137='NetBIOS-NS'; 138='NetBIOS-DGM';
        139='NetBIOS-SSN'; 143='IMAP'; 389='LDAP'; 443='HTTPS'; 445='SMB'; 464='kpasswd';
        465='SMTPS'; 587='SMTP-sub'; 636='LDAPS'; 993='IMAPS'; 995='POP3S'; 1433='MSSQL';
        1521='Oracle'; 3268='LDAP-GC'; 3269='LDAPS-GC'; 3306='MySQL'; 3389='RDP';
        5432='PostgreSQL'; 5985='WinRM-HTTP'; 5986='WinRM-HTTPS'; 6379='Redis';
        8080='HTTP-alt'; 8443='HTTPS-alt'; 9389='ADWebSvc'; 27017='MongoDB';
        47001='WinRM'; 62797='DFS-Repl'
    }
    if ($portMap.ContainsKey($Port)) { return $portMap[$Port] }
    return ""
}

function Check-Network {
    Write-Section "NETWORK"
    $conn = Get-NetConnectionsAll
    if (-not $conn.Connections -or $conn.Connections.Count -eq 0) {
        Set-SectionState ERROR "no network data"
        return
    }

    $ownIPs = @('127.0.0.1','::1','0.0.0.0','::','*')
    try {
        $hostIPs = [System.Net.Dns]::GetHostAddresses([System.Net.Dns]::GetHostName())
        foreach ($h in $hostIPs) { $ownIPs += $h.IPAddressToString }
    } catch { }

    $listenLocal=@(); $listenExt=@(); $established=@()
    foreach ($c in $conn.Connections) {
        $proto=$c.Proto; $local=$c.Local; $remote=$c.Remote; $state=$c.State; $pid_=$c.PID
        $laddr=$null; $lport=$null
        if ($local -match '^\[([^\]]+)\]:(\d+)$') { $laddr=$matches[1]; $lport=$matches[2] }
        elseif ($local -match '^([^:]+):(\d+)$') { $laddr=$matches[1]; $lport=$matches[2] }
        else { continue }
        if ($proto -eq 'TCP' -and $state -eq 'ESTABLISHED') {
            $raddr=$null; $rport=$null
            if ($remote -match '^\[([^\]]+)\]:(\d+)$') { $raddr=$matches[1]; $rport=$matches[2] }
            elseif ($remote -match '^([^:]+):(\d+)$') { $raddr=$matches[1]; $rport=$matches[2] }
            if ($raddr -and ($ownIPs -notcontains $raddr) -and ($raddr -notmatch '^fe80:')) {
                $established += @{ LAddr=$laddr; LPort=$lport; RAddr=$raddr; RPort=$rport; PID=$pid_ }
            }
            continue
        }
        if ($proto -eq 'TCP' -and $state -ne 'LISTENING') { continue }
        if ($proto -eq 'UDP' -and [int]$lport -gt 1024) { continue }
        $obj = @{ Addr=$laddr; Port=[int]$lport; PID=$pid_; Proto=$proto }
        if ($laddr -match '^(127\.|::1$|\[::1\])') { $listenLocal += $obj } else { $listenExt += $obj }
    }

    $procCache = @{}
    function Get-ProcName {
        param([int]$ProcessId)
        if ($procCache.ContainsKey($ProcessId)) { return $procCache[$ProcessId] }
        try {
            $p = Get-Process -Id $ProcessId -ErrorAction SilentlyContinue
            $nm = if ($p) { $p.ProcessName } else { "(unknown)" }
        } catch { $nm = "(unknown)" }
        $procCache[$ProcessId] = $nm
        return $nm
    }

    if ($listenExt.Count -gt 0 -or $listenLocal.Count -gt 0) {
        Write-Host "  $($CC.D)[i]$($CC.R) $($CC.Gray)listeners: external=$($listenExt.Count), localhost=$($listenLocal.Count)$($CC.R)"
    }

    if ($listenLocal.Count -gt 0) {
        Write-Host "  $($CC.D)[i]$($CC.R) $($CC.Gray)localhost-only listeners ($($listenLocal.Count)):$($CC.R)"
        Write-Host "      $($CC.D)PORT   PROTO  ADDRESS                          PID    PROCESS$($CC.R)"
        foreach ($l in ($listenLocal | Sort-Object Port, Proto)) {
            $pname = Get-ProcName -ProcessId $l.PID
            $label = Get-PortLabel -Port $l.Port
            $lblStr = if ($label) { " ($label)" } else { "" }
            Write-Host "      $($CC.Gray)$($l.Port.ToString().PadRight(5))  $($l.Proto.PadRight(5))  $($l.Addr.PadRight(31))  $($l.PID.ToString().PadRight(5))  $pname$lblStr$($CC.R)"
        }
    }

    if ($listenExt.Count -gt 0) {
        $nonStd = @($listenExt | Where-Object { -not (Test-StandardPort -Port $_.Port) })
        if ($nonStd.Count -gt 0) {
            Add-Finding 'high' "Non-standard external ports: $($nonStd.Count)"
            Write-Host "      $($CC.Red)PORT   PROTO  ADDRESS                          PID    PROCESS$($CC.R)"
            $seenKeys = @{}
            $uniqNonStd = @()
            foreach ($l in $nonStd) {
                $k = "$($l.Port)|$($l.Proto)"
                if ($seenKeys.ContainsKey($k)) { continue }
                $seenKeys[$k] = $true
                $uniqNonStd += $l
            }
            foreach ($l in ($uniqNonStd | Sort-Object Port, Proto)) {
                $pname = Get-ProcName -ProcessId $l.PID
                $label = Get-PortLabel -Port $l.Port
                $lblStr = if ($label) { " ($label)" } else { "" }
                Write-Host "      $($CC.Red)$($l.Port.ToString().PadRight(5))  $($l.Proto.PadRight(5))  $($l.Addr.PadRight(31))  $($l.PID.ToString().PadRight(5))  $pname$lblStr$($CC.R)"
            }
        }
        if ($script:ShowInfo) {
            Write-Host "      $($CC.Gray)All external listeners ($($listenExt.Count)):$($CC.R)"
            Write-Host "      $($CC.D)PORT   PROTO  ADDRESS                          PID    PROCESS$($CC.R)"
            foreach ($l in ($listenExt | Sort-Object Port, Proto)) {
                $pname = Get-ProcName -ProcessId $l.PID
                $label = Get-PortLabel -Port $l.Port
                $lblStr = if ($label) { " ($label)" } else { "" }
                Write-Host "      $($CC.Gray)$($l.Port.ToString().PadRight(5))  $($l.Proto.PadRight(5))  $($l.Addr.PadRight(31))  $($l.PID.ToString().PadRight(5))  $pname$lblStr$($CC.R)"
            }
        }
    }

    if ($established.Count -gt 0) {
        Add-Finding 'medium' "External established connections: $($established.Count)"
        Write-Host ""
        Write-Host "    $($CC.B)$($CC.White)  LOCAL                            REMOTE                               PID    PROCESS$($CC.R)"
        Write-Host "    $($CC.D)  -------------------------------  ---------------------------------  -----  -----------$($CC.R)"
        $grpEst = $established | Group-Object { "$($_.LAddr):$($_.LPort)|$($_.RAddr):$($_.RPort)" } | Sort-Object Count -Descending
        $shown = 0
        foreach ($g in $grpEst) {
            $shown++; if ($shown -gt 20) { break }
            $first = $g.Group[0]
            $pname = Get-ProcName -ProcessId $first.PID
            Write-Host "    $($CC.Yellow)  $("$($first.LAddr):$($first.LPort)".PadRight(31))  $("$($first.RAddr):$($first.RPort)".PadRight(33))  $($first.PID.ToString().PadRight(5))  $pname$($CC.R)"
        }
        Write-Host ""
    }

    $sr = Get-SmbSharesAll
    if ($sr.Shares -and $sr.Shares.Count -gt 0) {
        foreach ($s in $sr.Shares) {
            $rightsStr = ""
            if ($s.Rights -and $s.Rights.Count -gt 0) { $rightsStr = ($s.Rights | ForEach-Object { "$($_.Account):$($_.Right)" }) -join ', ' }
            $smbWritable = $false
            if ($s.Rights) {
                foreach ($a in $s.Rights) {
                    if (($a.Account -match '(?i)Everyone|Users|Authenticated Users|INTERACTIVE') -and ($a.Right -match '(?i)Full|Change')) { $smbWritable = $true; break }
                }
            }
            $sharePath = $s.Path
            if (-not $sharePath) {
                try {
                    $cimShare = Get-CimInstance Win32_Share -Filter "Name='$($s.Name)'" -ErrorAction SilentlyContinue
                    if ($cimShare -and $cimShare.Path) { $sharePath = $cimShare.Path }
                } catch { }
                if (-not $sharePath) {
                    $guess = "C:\$($s.Name)"
                    if (Test-DirExists $guess) { $sharePath = $guess }
                }
            }
            $fsWritable = ($sharePath -and (Test-Writable $sharePath))
            if ($smbWritable -and $fsWritable) {
                Add-Finding 'critical' "SMB share WRITABLE (SMB+FS): $($s.Name) -> $sharePath [$rightsStr]"
                if ($sharePath) { $script:SMBWritablePaths[$sharePath.ToLower()] = $true }
            } elseif ($smbWritable) {
                Add-Finding 'medium' "SMB share SMB-level writable (NTFS may block): $($s.Name) -> $sharePath [$rightsStr]"
                if ($sharePath) { $script:SMBWritablePaths[$sharePath.ToLower()] = $true }
            } elseif ($fsWritable) {
                Add-Finding 'high' "SMB share FS-level writable (SMB may block): $($s.Name) -> $sharePath"
                if ($sharePath) { $script:SMBWritablePaths[$sharePath.ToLower()] = $true }
            } else {
                Add-Finding 'info' "SMB share: $($s.Name) -> $sharePath [$rightsStr]"
            }
        }
    }
}

function Check-ProgramFiles {
    Write-Section "PROGRAM FILES"
    $defaults = @(
        'Common Files','Internet Explorer','ModifiableWindowsApps','MSBuild',
        'Reference Assemblies','Uninstall Information','Windows Application Compatibility',
        'Windows Defender','Windows Defender Advanced Threat Protection','Windows Mail',
        'Windows Media Player','Windows NT','Windows Photo Viewer','Windows Portable Devices',
        'Windows Security','Windows Sidebar','WindowsApps','WindowsPowerShell','dotnet',
        'Microsoft','Microsoft.NET','Windows Kits','PowerShell','Windows Back','Windows Update'
    )
    $roots = @()
    if ($env:ProgramFiles)        { $roots += $env:ProgramFiles }
    if (${env:ProgramFiles(x86)}) { $roots += ${env:ProgramFiles(x86)} }
    $roots = $roots | Where-Object { $_ -and (Test-DirExists $_) }
    foreach ($root in $roots) {
        $nonWritable = @(); $writable = 0; $totalDirs = 0
        try {
            foreach ($d in (Get-ChildItem -LiteralPath $root -Directory -ErrorAction Stop)) {
                if ($defaults -contains $d.Name) { continue }
                $totalDirs++
                if (Test-Writable $d.FullName) {
                    $writable++
                    Add-Finding 'high' "Writable custom dir: $($d.FullName)"
                } else { $nonWritable += $d.Name }
                try {
                    $files = Get-ChildItem -LiteralPath $d.FullName -File -ErrorAction Stop | Select-Object -First 100
                    foreach ($f in $files) { if (Test-Writable $f.FullName) { Add-Finding 'high' "Writable file in ${root}: $($f.FullName)" } }
                } catch { }
            }
        } catch { }
        if ($nonWritable.Count -gt 0) { Add-Finding 'info' "Custom dirs in ${root}: $($nonWritable -join ', ')" }
        Trace-Action "Check-ProgramFiles" "OK" "$root scanned=$totalDirs writable=$writable"
    }
}

function Check-RootFS {
    Write-Section "ROOT FILESYSTEM (C:\)"
    $knownDirs = @(
        '$Recycle.Bin','Boot','Documents and Settings','PerfLogs','Program Files',
        'Program Files (x86)','ProgramData','Recovery','System Volume Information',
        'Users','Windows','Intel','AMD','NVIDIA','OneDriveTemp','MSOCache','$WinREAgent',
        'MSBuild','Config.Msi','__pycache__','EFI','$Windows.~BT','$Windows.~WS','inetpub'
    )
    try {
        foreach ($d in (Get-ChildItem C:\ -Directory -ErrorAction Stop)) {
            if ($d.Name -in $knownDirs) { continue }
            $dPathLower = $d.FullName.ToLower()
            if ($script:SMBWritablePaths.ContainsKey($dPathLower)) {
                Add-Finding 'info' "Writable custom dir (already covered via SMB): $($d.FullName)"
                continue
            }
            if (Test-Writable $d.FullName) {
                Add-Finding 'high' "WRITABLE custom dir in C:\: $($d.Name) -> $($d.FullName)"
            } else {
                Add-Finding 'info' "Custom dir in C:\: $($d.Name)"
            }
        }
    } catch { }

    foreach ($p in @('C:\temp','C:\Temp','C:\TEMP','C:\tmp','C:\scripts','C:\Scripts','C:\Data','C:\data','C:\Backup','C:\backup','C:\logs','C:\Logs','C:\Tools','C:\tools','C:\Apps','C:\apps','C:\Share','C:\share','C:\sqlserver','C:\xampp','C:\bd')) {
        if (Test-DirExists $p) {
            $w = if (Test-Writable $p) { ' [WRITABLE]' } else { '' }
            if ($script:SMBWritablePaths.ContainsKey($p.ToLower())) {
                Add-Finding 'info' "Common custom path (already covered via SMB): $p$w"
            } elseif (Test-Writable $p) {
                Add-Finding 'high' "Common custom path: $p$w"
            } else {
                Add-Finding 'info' "Common custom path: $p$w"
            }
        }
    }

    if (Test-DirExists 'C:\Users\Public') {
        if (Test-Writable 'C:\Users\Public') {
            Add-Finding 'high' "C:\Users\Public writable"
        }
    }
}

function Check-UserDirs {
    Write-Section "USER DIRECTORIES"
    $userDirs = @()
    $profileKey = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"
    if (Test-Path $profileKey) {
        try {
            foreach ($k in (Get-ChildItem $profileKey -ErrorAction Stop)) {
                $profilePath = (Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue).ProfileImagePath
                if ($profilePath -and $profilePath -like 'C:\Users\*' -and (Test-DirExists $profilePath)) {
                    $userDirs += $profilePath
                }
            }
        } catch { }
    }
    if ($userDirs.Count -eq 0) {
        try {
            foreach ($d in (Get-ChildItem 'C:\Users' -Directory -ErrorAction Stop)) {
                if (Test-DirExists $d.FullName) { $userDirs += $d.FullName }
            }
        } catch { }
    }
    if ($userDirs.Count -eq 0) { Set-SectionState UNKNOWN "no user dirs found"; return }

    $selfPatterns = '^(winenum|enum|winpeas|linpeas|sharpup|powerup|privesccheck|juicypotato|printspoofer|sigmapotato|godpotato|procdump|rubeus|sharphound|invoke-|certutil|nc64?\.exe|mimikatz|pvs\.exe|beacon|loader|chisel|agent|ligolo)'
    $interestingExt = @('.txt','.pdf','.docx','.xlsx','.pptx','.md','.log','.xml','.config','.ini','.json',
        '.rdp','.rdg','.kdbx','.kdb','.psafe3','.pfx','.p12','.ovpn','.key','.pem','.crt','.ppk',
        '.lnk','.url','.ps1','.bat','.cmd','.vbs','.hta')
    $credNamePat = 'pass|cred|secret|token|key|login|auth|id_rsa|\.pem$|\.pfx$|\.kdbx?$|\.psafe3$|\.ovpn$'

    $perUserReport = @()
    foreach ($userDir in $userDirs) {
        $userName = Split-Path $userDir -Leaf
        $userAccessible = $false
        $userFilesFound = 0
        $userFilesTotal = 0

        foreach ($sub in @('Desktop','Downloads','Documents','OneDrive\Desktop','OneDrive\Documents')) {
            $path = Join-Path $userDir $sub
            if (-not (Test-DirExists $path)) { continue }
            try {
                $files = Get-ChildItem -Path $path -File -ErrorAction Stop | Where-Object { $_.Length -lt 20MB }
                $userAccessible = $true
            } catch { continue }
            foreach ($f in $files) {
                $userFilesTotal++
                $nameLC = $f.Name.ToLower()
                if ($nameLC -match $selfPatterns) { continue }
                if ($nameLC -match '\.(bom|winenum|enum)\.ps1$') { continue }
                $ext = $f.Extension.ToLower()
                $matched = $false; $sev = 'info'; $reasons = @()
                if ($interestingExt -contains $ext) {
                    $matched = $true
                    if ($nameLC -match $credNamePat) { $sev = 'high'; $reasons += "name" }
                    if ($ext -in '.txt','.md','.log','.config','.ini','.json','.xml','.ps1','.bat','.cmd','.vbs') {
                        try {
                            $hit = Select-String -Path $f.FullName -Pattern '(?i)(password|passwd|pwd)\s*[=:]\s*\S+|(api[_-]?key|token|secret)\s*[=:]\s*\S+|BEGIN.*PRIVATE KEY|putty.*-pw\s+\S+' -ErrorAction SilentlyContinue | Select-Object -First 1
                            if ($hit) { $sev = 'high'; $reasons += "content" }
                        } catch { }
                    }
                    if ($ext -eq '.lnk') {
                        try {
                            $bytes = [System.IO.File]::ReadAllBytes($f.FullName)
                            $text = [System.Text.Encoding]::ASCII.GetString($bytes)
                            if ($text -match '(?i)-pw\s+([^\s]+)' -or $text -match '(?i)putty.*password') {
                                $sev = 'high'; $reasons += "lnk-pw"
                            }
                        } catch { }
                    }
                    if ($ext -eq '.url') {
                        $matched = $false
                        try {
                            $hit = Select-String -Path $f.FullName -Pattern '(?i)(password|passwd|pwd|token|secret|cred)' -ErrorAction SilentlyContinue | Select-Object -First 1
                            if ($hit) { $matched = $true; $sev = 'high'; $reasons += "url-content" }
                        } catch { }
                    }
                }
                if ($matched) {
                    $userFilesFound++
                    $size = [math]::Round($f.Length / 1KB, 1)
                    $r = if ($reasons.Count -gt 0) { " ($($reasons -join ', '))" } else { "" }
                    Add-Finding $sev "[$userName] $($f.FullName) ${size}KB${r}"
                }
            }
        }
        $startupPaths = @(
            (Join-Path $userDir 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'),
            'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup'
        )
        foreach ($sp in $startupPaths) {
            if (Test-DirExists $sp) {
                try {
                    $files = Get-ChildItem $sp -File -ErrorAction Stop
                    foreach ($f in $files) {
                        if ($f.Length -lt 100KB) {
                            Add-Finding 'high' "Startup entry: $($f.FullName) ($([math]::Round($f.Length/1KB,1))KB)"
                            if (Test-Writable $f.FullName) {
                                Add-Finding 'critical' "Writable startup file: $($f.FullName)"
                            }
                        }
                    }
                } catch { }
            }
        }
        $perUserReport += [pscustomobject]@{
            User = $userName; Accessible = $userAccessible
            FilesTotal = $userFilesTotal; FilesMatched = $userFilesFound
        }
    }

    Write-Host ""
    foreach ($r in $perUserReport) {
        $icon = if ($r.Accessible) { $CC.Green + "[OK]" + $CC.R } else { $CC.Gray + "[--]" + $CC.R }
        $note = if ($r.Accessible) { "$($r.FilesTotal) files, $($r.FilesMatched) matched" } else { "access denied" }
        Write-Host "    $icon $($r.User) - $note"
    }

    foreach ($rootScan in @('C:\ProgramData','C:\Temp','C:\temp')) {
        if (-not (Test-DirExists $rootScan)) { continue }
        try {
            $interesting = @()
            $allFiles = Get-ChildItem -Path $rootScan -Recurse -Depth 3 -File -ErrorAction SilentlyContinue | Where-Object { $_.Length -lt 5MB }
            foreach ($f in $allFiles) {
                $n = $f.Name.ToLower()
                if ($n -match '(?i)(pass|cred|secret|config|\.xml$|\.ini$|\.json$|\.log$|\.txt$)') {
                    $interesting += $f.FullName
                }
            }
            if ($interesting.Count -gt 0) {
                Add-Finding 'info' "$rootScan interesting files: $($interesting.Count) (showing up to 10)"
                foreach ($f in ($interesting | Select-Object -First 10)) { Add-Finding 'info' "  $f" }
            }
            if ($rootScan -eq 'C:\ProgramData') {
                $chc = 'C:\ProgramData\CustomHealthCheck\config.xml'
                if (Test-FileExists $chc) {
                    Add-Finding 'high' "CustomHealthCheck config: $chc"
                    try {
                        $c = Get-Content $chc -Raw -ErrorAction Stop
                        if ($c -match '(?i)(pass|secret|key|token)') { Add-Finding 'high' "  contains credentials!" }
                    } catch { }
                }
            }
        } catch { }
    }

    if (Test-DirExists 'C:\Windows\System32\Tasks') {
        try {
            $taskXmls = Get-ChildItem 'C:\Windows\System32\Tasks' -Recurse -File -ErrorAction SilentlyContinue | Select-Object -First 200
            $writableTasks = @()
            foreach ($t in $taskXmls) {
                if (Test-Writable $t.FullName) { $writableTasks += $t.FullName }
            }
            if ($writableTasks.Count -gt 0) {
                Add-Finding 'critical' "Writable task XML files: $($writableTasks.Count)"
                foreach ($t in ($writableTasks | Select-Object -First 10)) { Add-Finding 'info' "  $t" }
            }
        } catch { }
    }
}

function Check-RecycleBin {
    Write-Section "RECYCLE BIN"
    $base = 'C:\$Recycle.Bin'
    if (-not (Test-DirExists $base)) {
        Set-SectionState SKIPPED "no recycle bin"
        return
    }

    $interestingExt = @('.txt','.pdf','.docx','.xlsx','.pptx','.md','.log','.xml','.config','.ini','.json',
        '.rdp','.rdg','.kdbx','.kdb','.psafe3','.pfx','.p12','.ovpn','.key','.pem','.crt','.ppk',
        '.ps1','.bat','.cmd','.vbs','.lnk','.url','.zip','.7z','.rar')
    $credNamePat = 'pass|cred|secret|token|key|login|auth|id_rsa'

    $found = @()
    $totalFiles = 0
    $skipped = 0
    $users = @()

    try {
        foreach ($sidDir in (Get-ChildItem $base -Directory -Force -ErrorAction Stop)) {
            $sid = $sidDir.Name
            $userName = $sid
            try {
                $sidObj = New-Object System.Security.Principal.SecurityIdentifier($sid)
                $nt = $sidObj.Translate([System.Security.Principal.NTAccount])
                $userName = $nt.Value
            } catch { }
            $users += $userName

            try {
                $files = Get-ChildItem $sidDir.FullName -File -Force -ErrorAction Stop
                $totalFiles += $files.Count
                foreach ($f in $files) {
                    if ($f.Name -notmatch '^\$R') { continue }
                    $baseName = $f.Name.Substring(2)
                    $ext = [System.IO.Path]::GetExtension($baseName).ToLower()

                    $iName = '$I' + $f.Name.Substring(2)
                    $iPath = Join-Path $sidDir.FullName $iName
                    $origPath = $null
                    if (Test-FileExists $iPath) {
                        $origPath = Get-RecycleBinOriginalPath -IFilePath $iPath
                    }

                    $isInteresting = $false
                    if ($interestingExt -contains $ext) { $isInteresting = $true }
                    if ($baseName -match $credNamePat) { $isInteresting = $true }
                    if ($origPath -and $origPath -match $credNamePat) { $isInteresting = $true }

                    if ($isInteresting) {
                        $found += @{
                            User = $userName
                            RealName = $baseName
                            OrigPath = $origPath
                            Size = $f.Length
                        }
                    }
                }
            } catch { $skipped++ }
        }
    } catch { }

    if ($found.Count -gt 0) {
        Add-Finding 'high' "Recycle Bin: $($found.Count) interesting file(s) across $($users.Count) user(s)"
        $shown = 0
        foreach ($f in ($found | Sort-Object User, RealName)) {
            $shown++; if ($shown -gt 30) {
                Add-Finding 'info' "  ... +$($found.Count - 30) more"
                break
            }
            $sizeKB = [math]::Round($f.Size / 1KB, 1)
            $orig = if ($f.OrigPath) { " (was: $($f.OrigPath))" } else { "" }
            Add-Finding 'info' "  [$($f.User)] $($f.RealName) ${sizeKB}KB$orig"
        }
    } else {
        Add-Finding 'info' "Recycle Bin: $totalFiles file(s) in $($users.Count) user(s), none interesting"
    }
    if ($skipped -gt 0) {
        Add-Finding 'info' "Recycle Bin: $skipped user folder(s) skipped (access denied)"
    }
}

function Check-KnownApps {
    Write-Section "KNOWN APPS"
    $xampp = 'C:\xampp\xampp-control.ini'
    if (Test-FileExists $xampp) {
        Add-Finding 'high' "XAMPP present: $xampp"
        if (Test-Writable $xampp) { Add-Finding 'critical' "XAMPP INI writable -> CVE-2020-11107" }
    }
    $nsclient = 'C:\Program Files\NSClient++\nsclient.ini'
    if (Test-FileExists $nsclient) {
        Add-Finding 'high' "NSClient++: $nsclient"
        try { $c = Get-Content $nsclient -Raw -ErrorAction Stop; if ($c -match 'password\s*=\s*(\S+)') { Add-Finding 'critical' "NSClient++ password: $($matches[1])" } } catch { }
        if (Test-Writable $nsclient) { Add-Finding 'critical' "NSClient++ INI writable" }
    }
    if (Test-FileExists 'C:\bd\bd.exe') {
        Add-Finding 'high' "BarracudaDrive: C:\bd\bd.exe"
        if (Test-Writable 'C:\bd\bd.exe') { Add-Finding 'critical' "BarracudaDrive binary writable" }
    }
    $argus = 'C:\ProgramData\PY_Software\Argus Surveillance DVR\DVRParams.ini'
    if (Test-FileExists $argus) {
        Add-Finding 'high' "Argus DVR: $argus"
        try { $c = Get-Content $argus -Raw -ErrorAction Stop; if ($c -match 'Password0=([A-F0-9]+)') { Add-Finding 'critical' "Argus DVR weak password: $($matches[1])" } } catch { }
    }
    foreach ($p in @('C:\Program Files\Veyon\veyon-service.exe','C:\Program Files (x86)\Veyon\veyon-service.exe')) {
        if (Test-FileExists $p) {
            Add-Finding 'high' "Veyon found: $p"
            if (Test-Writable $p) { Add-Finding 'critical' "Veyon binary writable" }
        }
    }
    try {
        $vcfg = Get-ChildItem -Path 'C:\Program Files','C:\Program Files (x86)' -Recurse -Depth 3 -Include 'Veyon*.ini','veyon*.json','*.vgcfg' -ErrorAction SilentlyContinue -File | Select-Object -First 5
        foreach ($f in $vcfg) { Add-Finding 'high' "Veyon config: $($f.FullName)" }
    } catch { }
    try {
        $h2 = Get-ChildItem -Path 'C:\' -Recurse -Depth 4 -Include 'h2*.jar','h2*.mv.db' -ErrorAction SilentlyContinue -File | Select-Object -First 5
        foreach ($f in $h2) {
            Add-Finding 'high' "H2 database: $($f.FullName)"
            if (Test-Writable $f.FullName) { Add-Finding 'critical' "H2 DB writable" }
        }
    } catch { }
    foreach ($svcName in @('VeeamHax','VeeamBackupSvc','VeeamDeploymentSvc')) {
        $svcKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$svcName"
        if (Test-Path $svcKey) {
            $img = (Get-ItemProperty $svcKey -ErrorAction SilentlyContinue).ImagePath
            Add-Finding 'high' "Veeam service: $svcName -> $img"
        }
    }
    if (Test-FileExists 'C:\sqlserver\Logs\ERRORLOG.bak') {
        Add-Finding 'high' "SQL Server ERRORLOG backup: C:\sqlserver\Logs\ERRORLOG.bak"
    }
    foreach ($p in @('C:\Windows\System32\inetsrv\config\applicationHost.config','C:\inetpub\wwwroot\web.config')) {
        if (Test-FileExists $p) {
            Add-Finding 'medium' "IIS config present: $p"
            if (Test-Writable $p) { Add-Finding 'high' "IIS config writable: $p" }
        }
    }
    if (Test-FileExists 'C:\Windows\System32\inetsrv\config\applicationHost.config') {
        try {
            $c = Get-Content 'C:\Windows\System32\inetsrv\config\applicationHost.config' -Raw -ErrorAction Stop
            $pools = [regex]::Matches($c, 'name="([^"]+)"[^>]*identityType="([^"]*)"')
            if ($pools.Count -gt 0) {
                $pinfo = @()
                foreach ($m in $pools) { $pinfo += "$($m.Groups[1].Value)($($m.Groups[2].Value))" }
                Add-Finding 'info' "IIS app pools: $($pinfo -join ', ')"
            }
        } catch { }
    }
    try {
        $exch = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Exchange Server\v15\Setup' -ErrorAction SilentlyContinue
        if ($exch -and $exch.MsiProductVersion) {
            Add-Finding 'medium' "Exchange Server $($exch.MsiProductVersion) - check ProxyLogon/ProxyShell CVEs"
        }
    } catch { }
}

# ---- Check-KnownCVEs (build-aware, ASCII-only) ----
function Check-KnownCVEs {
    Write-Section "KNOWN CVEs"
    $hits = 0
    $osBuild = $script:OSBuild
    $hf = Get-HotFixInfo
    $ubr = if ($hf.Source -eq 'registry') { $hf.UBR } else { 0 }

    # CVE-2021-36934 (HiveNightmare)
    $vulnerableHives = @()
    $shadowsAvailable = $false
    try {
        if ($script:CimWorks) {
            $shadows = Get-CimInstance Win32_ShadowCopy -ErrorAction SilentlyContinue
            if ($shadows -and $shadows.Count -gt 0) { $shadowsAvailable = $true }
        }
    } catch { }
    foreach ($h in @('SAM','SYSTEM','SECURITY')) {
        $f = "C:\Windows\System32\config\$h"
        if (-not (Test-FileExists $f)) { continue }
        try {
            $acl = Get-Acl -LiteralPath $f -ErrorAction Stop
            foreach ($ace in $acl.Access) {
                if ($ace.AccessControlType -ne 'Allow') { continue }
                $sid = $null
                try { $sid = $ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { }
                if ($sid -in @('S-1-5-32-545','S-1-1-0','S-1-5-11')) {
                    if ($ace.FileSystemRights.ToString() -match 'Read') {
                        $vulnerableHives += $h
                        break
                    }
                }
            }
        } catch { }
    }
    if ($vulnerableHives.Count -gt 0) {
        if ($shadowsAvailable) {
            $hits++
            Add-Finding 'critical' "CVE-2021-36934 (HiveNightmare): $($vulnerableHives -join ', ') readable + VSS shadows present (exploitable)"
        } else {
            $hits++
            Add-Finding 'high' "CVE-2021-36934 (HiveNightmare): $($vulnerableHives -join ', ') readable by BUILTIN\Users (verify VSS or direct read)"
        }
    }

    # CVE-2021-34527 (PrintNightmare)
    try {
        $spooler = Get-Service Spooler -ErrorAction SilentlyContinue
        if ($spooler -and $spooler.Status -eq 'Running') {
            $ppPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint'
            $restrict = Get-RegValueRaw $ppPath 'RestrictDriverInstallationToAdministrators'
            $noWarn   = Get-RegValueRaw $ppPath 'NoWarningNoElevationOnInstall'
            $update   = Get-RegValueRaw $ppPath 'UpdatePromptSettings'

            if ("$noWarn" -eq '1' -or "$update" -eq '0') {
                $hits++
                Add-Finding 'high' "CVE-2021-34527 (PrintNightmare): Spooler + weak PointAndPrint (NoWarn=$noWarn, UpdatePrompt=$update)"
            } elseif ("$restrict" -eq '1') {
                Add-Finding 'info' "PrintNightmare: Spooler + RestrictDriverInstallationToAdministrators=1 (mitigated)"
            } elseif ($osBuild -ge 26100) {
                Add-Finding 'info' "PrintNightmare: Spooler on Server 2025 (build $osBuild) - patched by default"
            } elseif ($osBuild -ge 20348) {
                Add-Finding 'info' "PrintNightmare: Spooler on build $osBuild (2022+) - patched by default"
            } elseif ($osBuild -lt 20348) {
                $hits++
                Add-Finding 'high' "CVE-2021-34527 (PrintNightmare): Spooler on build $osBuild (pre-2022) + no Restrict policy (verify KB5004945)"
            }
        }
    } catch { }

    # CVE-2020-1472 (Zerologon)
    if ($script:IsDC) {
        try {
            $fscp = Get-RegValueRaw 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'FullSecureChannelProtection'
            $vcAllow = Get-RegValueRaw 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'VulnerableChannelAllowList'

            if ("$fscp" -eq '0') {
                $hits++
                if ($vcAllow) {
                    Add-Finding 'critical' "CVE-2020-1472 (Zerologon): FullSecureChannelProtection=0 + VulnerableChannelAllowList (explicitly vulnerable)"
                } else {
                    Add-Finding 'high' "CVE-2020-1472 (Zerologon): FullSecureChannelProtection=0 (enforcement disabled)"
                }
            } elseif ("$fscp" -eq '1') {
                Add-Finding 'info' "Zerologon: FullSecureChannelProtection=1 (enforced)"
            } elseif ($osBuild -ge 26100) {
                Add-Finding 'info' "Zerologon: Server 2025 (build $osBuild) - enforcement built in"
            } elseif ($osBuild -ge 20348) {
                Add-Finding 'info' "Zerologon: Server 2022+ (build $osBuild) - enforcement built in"
            } elseif ($osBuild -ge 17763 -and $ubr -ge 1000) {
                Add-Finding 'info' "Zerologon: DC build $osBuild UBR=$ubr - enforcement phase likely active; verify with PoC if needed"
            } else {
                $hits++
                Add-Finding 'high' "CVE-2020-1472 (Zerologon): DC build $osBuild UBR=$ubr - verify Feb 2021 patch (KB5006674)"
            }
        } catch { }
    }

    # CVE-2021-42278 (noPac)
    if ($script:IsDomain) {
        $dcBuild = 0
        if ($script:IsDC) { $dcBuild = $osBuild } else { $dcBuild = Get-DCBuildFromLDAP }
        try {
            $parts = $script:DomainName -split '\.'
            $baseDN = ($parts | ForEach-Object { "DC=$_" }) -join ','
            $root = [ADSI]"LDAP://$baseDN"
            $s = New-Object System.DirectoryServices.DirectorySearcher
            $s.SearchRoot = $root
            $s.Filter = "(objectClass=domainDNS)"
            [void]$s.PropertiesToLoad.Add('ms-DS-MachineAccountQuota')
            $r = $s.FindOne()
            if ($r -and $r.Properties['ms-ds-machineaccountquota'][0]) {
                $quota = [int]$r.Properties['ms-ds-machineaccountquota'][0]
                if ($quota -gt 0) {
                    if ($dcBuild -ge 20348) {
                        Add-Finding 'info' "noPac: MAQ=$quota, DC build $dcBuild (2022+) - patched by default"
                    } elseif ($dcBuild -ge 17763) {
                        Add-Finding 'info' "noPac: MAQ=$quota, DC build $dcBuild - verify KDC patch (KB5008380+) with PoC"
                    } elseif ($dcBuild -gt 0) {
                        $hits++
                        Add-Finding 'high' "CVE-2021-42278 (noPac): MAQ=$quota, DC build $dcBuild - likely vulnerable (verify KB5008380)"
                    } else {
                        Add-Finding 'info' "noPac: MAQ=$quota (DC build unknown - verify KDC patch separately)"
                    }
                } else {
                    Add-Finding 'info' "noPac: MAQ=0 (blocked)"
                }
            }
        } catch { }
    }

    # CVE-2019-0708 (BlueKeep)
    if ($osBuild -le 7601) {
        try {
            $rdpDeny = Get-RegValueRaw 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
            if ("$rdpDeny" -eq '0') {
                $nla = Get-RegValueRaw 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication'
                if ("$nla" -ne '1') {
                    $hits++
                    Add-Finding 'high' "CVE-2019-0708 (BlueKeep): RDP + no NLA required on build $osBuild"
                } else {
                    Add-Finding 'info' "BlueKeep: RDP + NLA on build $osBuild (mitigated)"
                }
            }
        } catch { }
    }

    # MS17-010 (EternalBlue)
    if ($osBuild -gt 0 -and $osBuild -lt 17763) {
        try {
            $smb1Reg = Get-RegValueRaw 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'SMB1'
            $srvSvc = Get-Service srv -ErrorAction SilentlyContinue
            $srvRunning = ($srvSvc -and $srvSvc.Status -eq 'Running')

            $smb1Enabled = $false
            if ("$smb1Reg" -eq '1') { $smb1Enabled = $true }
            elseif ("$smb1Reg" -eq '0') { $smb1Enabled = $false }
            elseif ($srvRunning) { $smb1Enabled = $true }

            if ($smb1Enabled -and $srvRunning) {
                Add-Finding 'info' "MS17-010: SMBv1 + srv on build $osBuild - verify patch with exploit tool (MS17-010.nse)"
            }
        } catch { }
    }

    # CVE-2020-0787 (BITS)
    try {
        $bits = Get-Service BITS -ErrorAction SilentlyContinue
        if ($bits -and $bits.Status -eq 'Running') {
            $bitsPath = 'C:\Windows\System32\config\systemprofile\AppData\Local\Microsoft\Windows\BITS'
            if (Test-DirExists $bitsPath) {
                if (Test-Writable $bitsPath) {
                    $hits++
                    Add-Finding 'high' "CVE-2020-0787 (BITS): staging path writable - $bitsPath"
                } else {
                    Add-Finding 'info' "BITS running (staging path not writable)"
                }
            }
        }
    } catch { }

    if ($hits -eq 0) {
        Add-Finding 'info' "No exploitable CVE indicators for this OS build ($osBuild)"
    }
    if ($script:ShowInfo) {
        Add-Finding 'info' "For patch-based kernel CVEs (Win32k/CLFS), use wesng or windows-exploit-suggester"
    }
}

function Check-Credentials {
    Write-Section "CREDENTIALS"
    try {
        $ck = & cmdkey /list 2>$null
        if ($ck -match 'Target:') {
            $targets = ($ck | Select-String 'Target:' | ForEach-Object { $_.Line.Trim() })
            Add-Finding 'critical' "cmdkey stored creds: $($targets -join ' | ')"
        }
    } catch { }
    foreach ($f in @('C:\unattend.xml','C:\Windows\Panther\unattend.xml','C:\Windows\Panther\unattended.xml','C:\Windows\System32\Sysprep\unattend.xml','C:\Windows\System32\Sysprep\sysprep.xml','C:\Windows\System32\Sysprep\sysprep.inf','C:\Windows\Panther\Unattend\Unattend.xml','C:\Windows\Panther\Unattend\Unattended.xml')) {
        if (Test-FileExists $f) {
            try { $c = Get-Content -LiteralPath $f -Raw -ErrorAction Stop
                if ($c -match '<Password>|<Value>|<AdministratorPassword>') {
                    $decoded = @()
                    if ($c -match '<Password>\s*<Value>([^<]+)</Value>') {
                        try {
                            $b64 = $matches[1].Trim()
                            $plain = [System.Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($b64))
                            if ($plain.Length -gt 0) { $decoded += $plain }
                        } catch { }
                    }
                    if ($c -match '<AdministratorPassword>\s*<Value>([^<]+)</Value>') {
                        try {
                            $b64 = $matches[1].Trim()
                            $plain = [System.Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($b64))
                            if ($plain.Length -gt 0) { $decoded += $plain }
                        } catch { }
                    }
                    $dstr = if ($decoded.Count -gt 0) { " (decoded: $($decoded -join ', '))" } else { "" }
                    Add-Finding 'critical' "Unattend: $f (contains password tags)$dstr"
                } else { Add-Finding 'medium' "Unattend file: $f" }
            } catch { }
        }
    }
    $puttyKey = "HKCU:\SOFTWARE\SimonTatham\PuTTY\Sessions"
    if (Test-Path $puttyKey) {
        foreach ($k in (Get-ChildItem $puttyKey -ErrorAction SilentlyContinue)) {
            $s = Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue
            if ($s.HostName) { Add-Finding 'medium' "PuTTY session: $($s.HostName) (user=$($s.UserName))" }
        }
    }
    try {
        $kp = Get-ChildItem -Path 'C:\Users','C:\ProgramData' -Recurse -Depth 4 -Include '*.kdbx','*.kdb','*.psafe3' -File -ErrorAction SilentlyContinue | Select-Object -First 20
        foreach ($f in $kp) { Add-Finding 'high' "KeePass DB: $($f.FullName)" }
    } catch { }
    try {
        $pfx = Get-ChildItem -Path 'C:\Users','C:\ProgramData' -Recurse -Depth 4 -Include '*.pfx','*.p12' -File -ErrorAction SilentlyContinue | Select-Object -First 10
        foreach ($f in $pfx) { Add-Finding 'high' "PFX: $($f.FullName)" }
    } catch { }
    try {
        $rdp = Get-ChildItem -Path 'C:\Users' -Recurse -Depth 4 -Include '*.rdp' -File -ErrorAction SilentlyContinue | Select-Object -First 10
        foreach ($f in $rdp) {
            try { $c = Get-Content $f.FullName -Raw -ErrorAction Stop
                if ($c -match 'password 51:b:') { Add-Finding 'high' "RDP file with DPAPI password: $($f.FullName)" }
            } catch { }
        }
    } catch { }
    try {
        $chrome = Get-ChildItem -Path 'C:\Users\*\AppData\Local\Google\Chrome\User Data\*\Login Data' -ErrorAction SilentlyContinue | Select-Object -First 5
        foreach ($f in $chrome) { Add-Finding 'high' "Chrome Login Data: $($f.FullName)" }
        $ff = Get-ChildItem -Path 'C:\Users\*\AppData\Roaming\Mozilla\Firefox\Profiles\*\logins.json' -ErrorAction SilentlyContinue | Select-Object -First 5
        foreach ($f in $ff) { Add-Finding 'high' "Firefox logins.json: $($f.FullName)" }
    } catch { }
    try {
        $wlans = & netsh wlan show profile 2>$null
        if ($wlans -match 'Profile') {
            $profs = ($wlans | Select-String '^\s+Profile' | ForEach-Object { ($_.Line -split ':\s*', 2)[1].Trim() })
            foreach ($p in $profs) {
                $det = & netsh wlan show profile name="$p" key=clear 2>$null
                if ($det -match 'Key Content\s*:\s*(\S+)') { Add-Finding 'high' "Wifi '$p' password: $($matches[1])" }
            }
        }
    } catch { }
    try {
        $wsl = Get-ChildItem -Path 'C:\Users' -Recurse -Depth 6 -Filter 'ext4.vhdx' -ErrorAction SilentlyContinue -File | Select-Object -First 3
        foreach ($f in $wsl) { Add-Finding 'medium' "WSL fs: $($f.FullName)" }
    } catch { }
    try {
        $dpapi = Get-ChildItem -Path 'C:\Users\*\AppData\Roaming\Microsoft\Credentials' -File -ErrorAction SilentlyContinue | Select-Object -First 10
        foreach ($f in $dpapi) { Add-Finding 'medium' "DPAPI Credentials file: $($f.FullName)" }
        $dpapi2 = Get-ChildItem -Path 'C:\Users\*\AppData\Roaming\Microsoft\Protect' -File -ErrorAction SilentlyContinue | Select-Object -First 10
        foreach ($f in $dpapi2) { Add-Finding 'medium' "DPAPI Protect file: $($f.FullName)" }
    } catch { }
    try {
        $ssh = Get-ChildItem -Path 'C:\Users\*\.ssh\authorized_keys' -ErrorAction SilentlyContinue -File
        foreach ($f in $ssh) {
            Add-Finding 'high' "SSH authorized_keys: $($f.FullName)"
            if (Test-Writable $f.FullName) { Add-Finding 'critical' "SSH authorized_keys writable" }
        }
    } catch { }
}

function Check-EventLogReaders {
    Write-Section "EVENT LOG (cred leak)"
    try { $null = Get-WinEvent -LogName Security -MaxEvents 1 -ErrorAction Stop }
    catch {
        $m = $_.Exception.Message
        if ($m -match 'Access is denied|Unauthorized|requires admin|Attempted to perform') { Set-SectionState SKIPPED "not in Event Log Readers / not admin"; return }
        Set-SectionState ERROR "cannot read Security log"
        return
    }
    try {
        $hits = Get-WinEvent -LogName Security -MaxEvents 500 -ErrorAction Stop | Where-Object { $_.ID -eq 4688 -or $_.ID -eq 4648 }
        $found = 0
        foreach ($e in $hits) {
            $msg = $e.Message
            if ($msg -match '/user:\S+|password[=:]\S+|/p:\S+') {
                $line = ($msg -split "`n" | Select-String 'user:|password' | Select-Object -First 1).Line
                if ($line) { $found++; Add-Finding 'high' "EventID $($e.Id): $($line.Trim())" }
            }
        }
    } catch { }
}

function Check-PSHistory {
    Write-Section "POWERSHELL HISTORY"
    $currentHistoryPath = Join-Path $env:APPDATA 'Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt'

    $files = @()
    if (Test-FileExists $currentHistoryPath) {
        $files += @{ Path=$currentHistoryPath; User=$env:USERNAME; IsSelf=$true }
    }
    try {
        foreach ($f in (Get-ChildItem 'C:\Users\*\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt' -ErrorAction SilentlyContinue)) {
            if ($f.FullName -eq $currentHistoryPath) { continue }
            $u = (Split-Path (Split-Path (Split-Path $f.FullName -Parent) -Parent) -Parent)
            if ($u) { $u = Split-Path $u -Leaf }
            $files += @{ Path=$f.FullName; User=$u; IsSelf=$false }
        }
    } catch { }

    if ($files.Count -eq 0) {
        Set-SectionState SKIPPED "no PSReadLine history files found"
        return
    }

    $pattern = '(?i)(password|passwd|pwd|secret|token|net user \S+ "|/p:\s*\S|runas /user:)'
    $totalHits = 0

    foreach ($h in $files) {
        try {
            $allLines = Get-Content $h.Path -ErrorAction Stop
            if (-not $allLines) { continue }

            $matches_ = @()
            foreach ($line in $allLines) {
                if ($line -match $pattern) { $matches_ += $line.Trim() }
            }

            if ($h.IsSelf) {
                if ($matches_.Count -gt 0) {
                    $joined = ($matches_ | ForEach-Object { $_.Trim() }) -join ' | '
                    Add-Finding 'critical' "Own PSReadLine cred ($($matches_.Count)): $joined"
                    $totalHits += $matches_.Count
                }
            } else {
                if ($matches_.Count -gt 0) {
                    $joined = ($matches_ | ForEach-Object { $_.Trim() }) -join ' | '
                    Add-Finding 'high' "Other user '$($h.User)' PSReadLine cred ($($matches_.Count)): $joined"
                    $totalHits += $matches_.Count
                }
            }
        } catch {
            Trace-Action "Check-PSHistory" "SKIP" "$($h.Path): $($_.Exception.Message -replace "`n",' ')"
        }
    }

    if ($totalHits -eq 0) {
        Add-Finding 'info' "No credential-like lines in $($files.Count) PSReadLine file(s)"
    }
}

function Check-AD {
    if (-not $script:IsDomain) { return }
    Write-Section "AD"
    try { $groups = & whoami /groups 2>$null }
    catch { Set-SectionState ERROR "whoami /groups failed"; return }
    $gStr = $groups -join "`n"

    $wellKnownSIDs = @(
        @{SID='S-1-5-32-544'; Name='BUILTIN\Administrators'; Sev='high'}
        @{SID='S-1-5-32-551'; Name='BUILTIN\Backup Operators'; Sev='high'}
        @{SID='S-1-5-32-549'; Name='BUILTIN\Server Operators'; Sev='high'}
        @{SID='S-1-5-32-548'; Name='BUILTIN\Account Operators'; Sev='high'}
        @{SID='S-1-5-32-550'; Name='BUILTIN\Print Operators'; Sev='high'}
        @{SID='S-1-5-32-555'; Name='BUILTIN\Remote Desktop Users'; Sev='medium'}
        @{SID='S-1-5-32-580'; Name='BUILTIN\Remote Management Users'; Sev='medium'}
        @{SID='S-1-5-32-573'; Name='BUILTIN\Event Log Readers'; Sev='high'}
        @{SID='S-1-5-32-569'; Name='BUILTIN\Cryptographic Operators'; Sev='medium'}
        @{SID='S-1-5-32-562'; Name='BUILTIN\Distributed COM Users'; Sev='medium'}
        @{SID='S-1-5-32-574'; Name='BUILTIN\Certificate Service DCOM Access'; Sev='medium'}
        @{SID='S-1-5-32-578'; Name='BUILTIN\Hyper-V Administrators'; Sev='high'}
    )
    foreach ($g in $wellKnownSIDs) {
        if ($gStr -match [regex]::Escape($g.SID)) { Add-Finding $g.Sev "Member of: $($g.Name)" }
    }
    $domainRIDs = @(
        @{RID='-512$'; Name='Domain Admins'; Sev='high'}
        @{RID='-519$'; Name='Enterprise Admins'; Sev='high'}
        @{RID='-518$'; Name='Schema Admins'; Sev='high'}
        @{RID='-520$'; Name='Group Policy Creator Owners'; Sev='high'}
        @{RID='-526$'; Name='Key Admins'; Sev='high'}
        @{RID='-527$'; Name='Enterprise Key Admins'; Sev='high'}
    )
    foreach ($g in $domainRIDs) {
        if ($gStr -match "S-1-5-21-\d+-\d+-\d+$($g.RID)") { Add-Finding $g.Sev "Member of: $($g.Name)" }
    }
    if ($gStr -match 'DnsAdmins') { Add-Finding 'critical' "Member of: DnsAdmins" }
    Add-Finding 'info' "Machine account: $env:COMPUTERNAME`$"

    $sysvol = "\\$($script:DomainName)\SYSVOL\$($script:DomainName)\Policies"
    $netlogon = "\\$($script:DomainName)\NETLOGON"
    $dcReachable = $false
    try {
        if (Test-DirExists $sysvol) { $dcReachable = $true }
        elseif (Test-DirExists $netlogon) { $dcReachable = $true }
    } catch { }
    if (-not $dcReachable) { Set-SectionState UNKNOWN "SYSVOL/NETLOGON unreachable" }
    elseif (Test-DirExists $sysvol) {
        try {
            $gppFiles = Get-ChildItem $sysvol -Recurse -Include 'Groups.xml','Services.xml','ScheduledTasks.xml','Drives.xml','DataSources.xml','Printers.xml' -ErrorAction SilentlyContinue
            $gppFound = 0
            foreach ($gf in $gppFiles) {
                try {
                    $content = Get-Content $gf.FullName -Raw -ErrorAction Stop
                    $cps = [regex]::Matches($content, 'cpassword="([^"]+)"')
                    if ($cps.Count -gt 0) {
                        foreach ($m in $cps) {
                            $cp = $m.Groups[1].Value
                            $plain = Decrypt-GPPPassword -Cpassword $cp
                            if ($plain) {
                                Add-Finding 'critical' "GPP cpassword decoded in $($gf.Name): '$plain'"
                            } else {
                                Add-Finding 'high' "GPP cpassword in $($gf.Name) (decode failed): $cp"
                            }
                            $gppFound++
                        }
                    }
                } catch { }
            }
            if ($gppFound -gt 0) { Add-Finding 'critical' "Total GPP cpassword entries: $gppFound" }
        } catch { }
    }
    Invoke-ADSIEnum
}

function Check-Software {
    Write-Section "SOFTWARE"
    try {
        $paths = @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
        $apps = Get-ItemProperty $paths -ErrorAction Stop | Where-Object { $_.DisplayName } | Select-Object DisplayName, DisplayVersion -Unique | Sort-Object DisplayName
        foreach ($a in $apps) {
            if ($script:ShowInfo -or $a.DisplayName -match 'Apache|Tomcat|MySQL|PostgreSQL|Redis|Jenkins|TeamCity|Bitbucket|GitLab|Confluence|Jira|Wireshark|FileZilla|XAMPP|WAMP|PHP|Python|OpenSSH|NSClient|Veyon|Argus|Barracuda|Veeam|H2|Exchange') {
                Add-Finding 'info' "$($a.DisplayName) $($a.DisplayVersion)"
            }
        }
    } catch { }
    $hf = Get-HotFixInfo
    if ($hf.Source -eq "CIM") {
        if ($hf.Count -gt 0) { Add-Finding 'info' "$($hf.Count) hotfix(es), last: $($hf.LastID) ($($hf.LastOn))" }
        else {
            $os = Get-OSInfo
            if ($os.Build -lt 14393) { Add-Finding 'high' "No QFE hotfixes on old build $($os.Build)" }
            else { Add-Finding 'info' "No QFE hotfixes (normal on modern Windows)" }
        }
    } elseif ($hf.Source -eq "registry") {
        if ($hf.UBR -gt 0) { Add-Finding 'info' "QFE unavailable, UBR=$($hf.UBR) build $($hf.Build) - has updates" }
        else { Add-Finding 'high' "QFE unavailable, UBR=0 - build $($hf.Build) possibly unpatched" }
    }
}

function Check-Hardening {
    Write-Section "HARDENING"
    $defChecked = $false
    if ($script:CimWorks -and (Get-Command Get-MpPreference -ErrorAction SilentlyContinue)) {
        try {
            $mp = Get-MpPreference -ErrorAction Stop; $defChecked = $true
            if ($mp.DisableRealtimeMonitoring) { Add-Finding 'critical' "Defender real-time DISABLED" }
            if ($mp.ExclusionPath)             { Add-Finding 'high' "Defender exclusions: $($mp.ExclusionPath -join ', ')" }
        } catch { }
    }
    if (-not $defChecked) {
        try { $reg = Get-RegValueRaw 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection' 'DisableRealtimeMonitoring'; if ("$reg" -eq '1') { Add-Finding 'high' "Defender real-time DISABLED (registry)" } } catch { }
        try { $reg2 = Get-RegValueRaw 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender' 'DisableAntiSpyware'; if ("$reg2" -eq '1') { Add-Finding 'high' "Defender DisableAntiSpyware=1" } } catch { }
    }

    $fwChecked = $false
    if ($script:CimWorks) {
        try {
            $profs = Get-CimInstance -Namespace 'root/StandardCimv2' -ClassName MSFT_NetFirewallProfile -ErrorAction Stop
            $fwChecked = $true
            foreach ($p in $profs) {
                if ($p.Enabled -eq 0) { Add-Finding 'high' "Firewall profile '$($p.Name)' DISABLED" }
            }
        } catch { }
    }
    if (-not $fwChecked) {
        try {
            $fwOut = & netsh advfirewall show allprofiles state 2>$null
            if ($fwOut) {
                foreach ($line in ($fwOut -split "`n")) {
                    if ($line -match '(?i)^\s*(Domain|Private|Public)\s+Profile\s+OFF' -or $line -match '(?i)^\s*State\s+OFF') {
                        Add-Finding 'high' "Firewall: $($line.Trim())"
                    }
                }
            }
        } catch { }
    }

    try {
        $winrm = & winrm get winrm/config/service 2>$null
        if ($winrm -match 'AllowUnencrypted\s*=\s*true') { Add-Finding 'high' "WinRM AllowUnencrypted=true" }
        if ($winrm -match 'Basic\s*=\s*true') { Add-Finding 'medium' "WinRM Basic auth enabled" }
    } catch { }

    try {
        $llmnr = Get-RegValueRaw 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast'
        if ("$llmnr" -ne '0') { Add-Finding 'medium' "LLMNR possibly enabled" }
    } catch { }

    try {
        $rdp = Get-RegValueRaw 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'MinEncryptionLevel'
        if ("$rdp" -in '1','2') { Add-Finding 'medium' "RDP MinEncryptionLevel=$rdp (weak)" }
    } catch { }
}

# ============================================================================
# MAIN
# ============================================================================
try {
    $script:CimWorks = $false
    try {
        $null = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        $script:CimWorks = $true
    } catch {
        Trace-Action "Init" "INFO" "CIM not available: $($_.Exception.Message)"
    }

    $script:IsAdmin = Test-Admin
    $script:IsDC = Get-DCStatus
    $script:IntegrityLevel = Get-IntegrityLevel
    $script:IsDomain = $false
    try {
        $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
        if ($cs -and $cs.PartOfDomain) { $script:IsDomain = $true; $script:DomainName = $cs.Domain }
    } catch { }
    if (-not $script:IsDomain -and $env:USERDNSDOMAIN) { $script:IsDomain = $true; $script:DomainName = $env:USERDNSDOMAIN }

    $role = if ($script:IsDomain) {
        if ($script:IsDC) { "Domain Controller" } else { "Domain Member" }
    } else {
        if ($script:IsDC) { "DC" } else { "Workstation" }
    }
    $osInfo = Get-OSInfo
    Write-Banner -HostName $env:COMPUTERNAME -UserName "$env:USERDOMAIN\$env:USERNAME" -Kern $osInfo.Version -Role $role

    Check-Identity
    Check-Privileges
    Check-LocalUsers
    Check-LocalGroups
    Check-Registry
    Check-Services
    Check-ScheduledTasks
    Check-Drivers
    Check-Processes
    Check-Network
    Check-ProgramFiles
    Check-RootFS
    Check-UserDirs
    Check-RecycleBin
    Check-KnownApps
    Check-KnownCVEs
    Check-Credentials
    Check-EventLogReaders
    Check-PSHistory
    Check-AD
    Check-Software
    Check-Hardening

    Write-Summary
} catch {
    Write-Host ""
    Write-Host "  $($CC.DarkRed)[E] FATAL: $($_.Exception.Message)$($CC.R)"
    Write-Host "  $($CC.Gray)$($_.ScriptStackTrace)$($CC.R)"
    exit 1
}
