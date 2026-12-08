[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [ValidateSet('Apply','Restore')]
    [string]$Action
)

$ErrorActionPreference = 'Stop'
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$Target = $null
$TargetSource = '尚未定位'
$BackupDir = Join-Path $ScriptDir 'backup'
$RegistryFile = Join-Path $BackupDir 'last-patch.json'
$PrimaryPatchPattern = '81 7C 24 68 1B 02 00 00 48 8B 75 80 75 ?? 41 B8 1B 02 00 00 48 8D 15 ?? ?? ?? ?? 48 8B CE E8 ?? ?? ?? ?? ?? ?? 41 0F 44 ??'
$KeyLengthPattern = '41 B8 1B 02 00 00'
$TestCmovePattern = '?? ?? 41 0F 44'

function Get-Sha256([string]$Path) {
    (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToUpperInvariant()
}

function Get-FileState([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force
    $acl = Get-Acl -LiteralPath $Path
    [pscustomobject]@{
        Owner               = $acl.Owner
        Sddl                = $acl.Sddl
        CreationFileTimeUtc = "$($item.CreationTimeUtc.ToFileTimeUtc())"
        WriteFileTimeUtc    = "$($item.LastWriteTimeUtc.ToFileTimeUtc())"
    }
}

function Restore-FileState([string]$Path, $State) {
    if (-not $State) { return }
    try {
        $item = Get-Item -LiteralPath $Path -Force
        $item.CreationTimeUtc = [datetime]::FromFileTimeUtc([int64]$State.CreationFileTimeUtc)
        $item.LastWriteTimeUtc = [datetime]::FromFileTimeUtc([int64]$State.WriteFileTimeUtc)
    }
    catch {
        Write-Host "时间戳还原失败：$($_.Exception.Message)" -ForegroundColor Yellow
    }
    if ($State.Sddl -match '^O:(S-[0-9-]+)') {
        & icacls.exe $Path /setowner "*$($Matches[1])" | Out-Null
    }
    try {
        $acl = Get-Acl -LiteralPath $Path
        $acl.SetSecurityDescriptorSddlForm($State.Sddl)
        Set-Acl -LiteralPath $Path -AclObject $acl
    }
    catch {
        Write-Host "权限还原失败：$($_.Exception.Message)，已重置为继承权限。" -ForegroundColor Yellow
        Write-Host '请重新安装 AMD 驱动以恢复官方文件状态。' -ForegroundColor Yellow
        & icacls.exe $Path /reset | Out-Null
    }
}

function Write-ChangedBytes([string]$Path, [byte[]]$Bytes, [string]$ExpectedHash, [string]$DesiredHash = (Get-BytesSha256 $Bytes)) {
    if ((Get-Sha256 $Path) -eq $DesiredHash) { return }
    $stream = [IO.File]::Open($Path, 'Open', 'ReadWrite', 'Read')
    try {
        if ($stream.Length -ne $Bytes.Length) { throw "写入前文件长度已变化：$Path" }
        $current = [IO.BinaryReader]::new($stream).ReadBytes($Bytes.Length)
        $ranges = [FSR4PatchByteScan]::DiffRanges($current, $Bytes, 0)
        if ($ranges.Count -eq 0) { return } # 另一个路径可能是已写入文件的硬链接
        if ((Get-BytesSha256 $current) -ne $ExpectedHash) { throw "写入前文件内容已变化：$Path" }
        for ($i = 0; $i -lt $ranges.Count; $i += 2) {
            $stream.Position = [int64]$ranges[$i]
            $stream.Write($Bytes, [int]$ranges[$i], [int]$ranges[$i + 1])
        }
        $stream.Flush($true)
    }
    finally {
        $stream.Dispose()
    }
}

function Add-CrashFix([byte[]]$Patched, $Site) {
    [Array]::Copy([byte[]](0x00, 0xB2, 0x06, 0x00), 0, $patched, [int]$Site.WrapperSizeRaw, 4)
    [Array]::Copy([FSR4PatchByteScan]::BuildCrashFixStub($Site.ReturnTargetRva, $Site.CaveRva), 0, $patched, [int]$Site.CaveRaw, 23)
    [Array]::Copy([FSR4PatchByteScan]::BuildJump($Site.HookSiteRva, $Site.CaveRva), 0, $patched, [int]$Site.HookRaw, 5)
    if ($Site.TextNewVirtualSize -gt $Site.TextVirtualSize) {
        [Array]::Copy([BitConverter]::GetBytes([uint32]$Site.TextNewVirtualSize), 0, $patched, [int]$Site.SectionHeaderOffset + 8, 4)
    }
    $checkSum = [FSR4PatchByteScan]::PeCheckSum($patched)
    if ($checkSum) {
        [Array]::Copy([BitConverter]::GetBytes([int]$checkSum[1]), 0, $patched, [int]$checkSum[0], 4)
    }
}

function Get-TestState([byte[]]$Data, [int]$Offset) {
    if ($Offset -lt 0 -or $Offset + 1 -ge $Data.Length) { return $null }
    $b0 = $Data[$Offset]
    $b1 = $Data[$Offset + 1]
    if ($b0 -eq 0x85 -and $b1 -eq 0xC0) { return 'Original' }
    if ($b0 -eq 0x39 -and $b1 -eq 0xC0) { return 'Patched' }
    if ($b0 -eq 0x31 -and $b1 -eq 0xC0) { return 'Legacy' }
    return $null
}

function Get-BytesSha256([byte[]]$Bytes) {
    ([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($Bytes)) -replace '-', '')
}

if (-not ('FSR4PatchByteScan' -as [type])) {
    Add-Type -TypeDefinition @"
using System;
using System.Collections.Generic;

public sealed class Fsr4PeSection
{
    public string Name;
    public int HeaderOffset;
    public uint VirtualAddress;
    public uint VirtualSize;
    public int RawOffset;
    public int RawSize;
}

public sealed class Fsr4CrashFixSite
{
    public bool Available;
    public bool AlreadyPatched;
    public int WrapperSizeRaw;
    public int HookRaw;
    public int CaveRaw;
    public int SectionHeaderOffset;
    public uint HookSiteRva;
    public uint CaveRva;
    public uint ReturnTargetRva;
    public uint TextVirtualSize;
    public uint TextNewVirtualSize;
}

public static class FSR4PatchByteScan
{
    public static int[] FindAll(byte[] data, byte[] pattern, byte[] mask)
    {
        if (data == null || pattern == null || mask == null ||
            pattern.Length == 0 || pattern.Length != mask.Length)
        {
            return new int[0];
        }
        var results = new List<int>();
        int last = data.Length - pattern.Length;
        for (int i = 0; i <= last; i++)
        {
            if (mask[0] != 0 && data[i] != pattern[0]) continue;
            bool ok = true;
            for (int j = 1; j < pattern.Length; j++)
            {
                if (mask[j] != 0 && data[i + j] != pattern[j])
                {
                    ok = false;
                    break;
                }
            }
            if (ok) results.Add(i);
        }
        return results.ToArray();
    }

    public static int[] FindInRange(byte[] data, int start, int length, byte[] pattern, byte[] mask)
    {
        if (data == null || pattern == null || mask == null || pattern.Length == 0 ||
            pattern.Length != mask.Length || start < 0 || length < pattern.Length)
        {
            return new int[0];
        }
        var results = new List<int>();
        int last = Math.Min(start + length, data.Length) - pattern.Length;
        for (int i = start; i <= last; i++)
        {
            if (mask[0] != 0 && data[i] != pattern[0]) continue;
            bool ok = true;
            for (int j = 1; j < pattern.Length; j++)
            {
                if (mask[j] != 0 && data[i + j] != pattern[j])
                {
                    ok = false;
                    break;
                }
            }
            if (ok) results.Add(i);
        }
        return results.ToArray();
    }

    public static bool IsPatchState(byte[] data, byte[] original, byte[] patched)
    {
        if (patched == null || data.Length != original.Length || data.Length != patched.Length) return false;
        for (int i = 0; i < data.Length; i++)
            if (data[i] != original[i] && data[i] != patched[i]) return false;
        return true;
    }

    public static int[] DiffRanges(byte[] left, byte[] right, int maxBlocks)
    {
        if (left == null || right == null || left.Length != right.Length)
        {
            throw new ArgumentException("length mismatch");
        }
        var ranges = new List<int>();
        int i = 0;
        while (i < left.Length)
        {
            if (left[i] == right[i]) { i++; continue; }
            int start = i;
            while (i < left.Length && left[i] != right[i]) i++;
            ranges.Add(start);
            ranges.Add(i - start);
            if (maxBlocks > 0 && ranges.Count / 2 > maxBlocks) return null;
        }
        return ranges.ToArray();
    }

    public static Fsr4PeSection[] ExecutableSections(byte[] data)
    {
        var sections = new List<Fsr4PeSection>();
        if (data == null || data.Length < 0x100) return sections.ToArray();
        if (data[0] != (byte)'M' || data[1] != (byte)'Z') return sections.ToArray();
        int peOff = BitConverter.ToInt32(data, 0x3C);
        if (peOff <= 0 || peOff + 24 >= data.Length) return sections.ToArray();
        if (data[peOff] != (byte)'P' || data[peOff + 1] != (byte)'E' || data[peOff + 2] != 0 || data[peOff + 3] != 0)
        {
            return sections.ToArray();
        }
        int count = BitConverter.ToUInt16(data, peOff + 6);
        int optSize = BitConverter.ToUInt16(data, peOff + 20);
        int tableOff = peOff + 24 + optSize;
        for (int i = 0; i < count; i++)
        {
            int off = tableOff + i * 40;
            if (off + 40 > data.Length) break;
            uint virtSize = BitConverter.ToUInt32(data, off + 8);
            uint virtAddr = BitConverter.ToUInt32(data, off + 12);
            uint rawSize = BitConverter.ToUInt32(data, off + 16);
            uint rawPtr = BitConverter.ToUInt32(data, off + 20);
            uint chars = BitConverter.ToUInt32(data, off + 36);
            if ((chars & 0x20000000U) == 0 || rawSize == 0 || rawPtr >= (uint)data.Length) continue;
            sections.Add(new Fsr4PeSection
            {
                Name = System.Text.Encoding.ASCII.GetString(data, off, 8).TrimEnd('\0'),
                HeaderOffset = off,
                VirtualAddress = virtAddr,
                VirtualSize = virtSize,
                RawOffset = (int)rawPtr,
                RawSize = (int)Math.Min(rawSize, (uint)data.Length - rawPtr)
            });
        }
        return sections.ToArray();
    }

    public static Fsr4CrashFixSite FindCrashFix(byte[] data)
    {
        foreach (var sec in ExecutableSections(data))
        {
            var site = FindCrashFixInSection(data, sec);
            if (site.Available) return site;
        }
        return new Fsr4CrashFixSite();
    }

    private static Fsr4CrashFixSite FindCrashFixInSection(byte[] data, Fsr4PeSection sec)
    {
        var result = new Fsr4CrashFixSite();

        var alloc = MaskedPattern.Parse("BA ?? ?? ?? 00 48 85 C9 74 13 4C 8B 41 08 48 8B 09 41 FF D0 48 C7 00 00 00 00 00");
        var store = MaskedPattern.Parse("FF 50 18 8B F8 85 C0 75 05 48 89 1E EB ??");
        var storePatched = MaskedPattern.Parse("FF 50 18 8B F8 85 C0 75 05 E9 ?? ?? ?? ??");
        byte[] originalSize = new byte[] { 0x18, 0x00, 0x00, 0x00 };
        byte[] patchedSize = new byte[] { 0x00, 0xB2, 0x06, 0x00 };
        byte[] stubHead = new byte[]
        {
            0x48, 0xC7, 0x43, 0x40, 0x00, 0x00, 0x00, 0x00,
            0xC6, 0x83, 0xF4, 0xB1, 0x06, 0x00, 0x01,
            0x48, 0x89, 0x1E, 0xE9
        };

        foreach (int allocRaw in FindInRange(data, sec.RawOffset, sec.RawSize, alloc.Bytes, alloc.Mask))
        {
            bool isOriginal = BytesMatchAt(data, allocRaw + 1, originalSize);
            if (!isOriginal && !BytesMatchAt(data, allocRaw + 1, patchedSize)) continue;
            int windowLength = Math.Min(0x160, sec.RawOffset + sec.RawSize - allocRaw);
            var pattern = isOriginal ? store : storePatched;
            foreach (int hit in FindInRange(data, allocRaw, windowLength, pattern.Bytes, pattern.Mask))
            {
                if (isOriginal)
                {
                    int hookRaw = hit + 9;
                    uint hookRva = sec.VirtualAddress + (uint)(hookRaw - sec.RawOffset);
                    sbyte shortJump = unchecked((sbyte)data[hookRaw + 4]);

                    int caveRaw = (sec.RawOffset + (int)sec.VirtualSize + 15) & ~15;
                    if (caveRaw < sec.RawOffset || caveRaw + 32 > sec.RawOffset + sec.RawSize) continue;
                    bool zero = true;
                    for (int k = 0; k < 32; k++)
                    {
                        if (data[caveRaw + k] != 0) { zero = false; break; }
                    }
                    if (!zero) continue;
                    if (result.Available) return new Fsr4CrashFixSite();

                    result.Available = true;
                    result.AlreadyPatched = false;
                    result.WrapperSizeRaw = allocRaw + 1;
                    result.HookRaw = hookRaw;
                    result.CaveRaw = caveRaw;
                    result.SectionHeaderOffset = sec.HeaderOffset;
                    result.HookSiteRva = hookRva;
                    result.CaveRva = sec.VirtualAddress + (uint)(caveRaw - sec.RawOffset);
                    result.ReturnTargetRva = (uint)((long)(hookRva + 5) + shortJump);
                    result.TextVirtualSize = sec.VirtualSize;
                    result.TextNewVirtualSize = Math.Max(sec.VirtualSize, (uint)(caveRaw - sec.RawOffset + 32));
                    continue;
                }

                int hookPatchedRaw = hit + 9;
                uint hookPatchedRva = sec.VirtualAddress + (uint)(hookPatchedRaw - sec.RawOffset);
                uint caveRva = (uint)((long)(hookPatchedRva + 5) + BitConverter.ToInt32(data, hookPatchedRaw + 1));
                if (caveRva < sec.VirtualAddress) continue;
                long caveRawLong = (long)sec.RawOffset + (long)(caveRva - sec.VirtualAddress);
                if (caveRawLong < sec.RawOffset || caveRawLong + 23 > sec.RawOffset + sec.RawSize) continue;
                int cavePatchedRaw = (int)caveRawLong;
                if (!BytesMatchAt(data, cavePatchedRaw, stubHead)) continue;
                if (result.Available) return new Fsr4CrashFixSite();

                result.Available = true;
                result.AlreadyPatched = true;
                result.WrapperSizeRaw = allocRaw + 1;
                result.HookRaw = hookPatchedRaw;
                result.CaveRaw = cavePatchedRaw;
                result.SectionHeaderOffset = sec.HeaderOffset;
                result.HookSiteRva = hookPatchedRva;
                result.CaveRva = caveRva;
                result.ReturnTargetRva = (uint)((long)(caveRva + 23) + BitConverter.ToInt32(data, cavePatchedRaw + 19));
                result.TextVirtualSize = sec.VirtualSize;
                result.TextNewVirtualSize = sec.VirtualSize;
            }
        }

        return result;
    }

    public static byte[] BuildCrashFixStub(uint returnTargetRva, uint caveRva)
    {
        byte[] stub = new byte[23];
        byte[] prefix = new byte[]
        {
            0x48, 0xC7, 0x43, 0x40, 0x00, 0x00, 0x00, 0x00,
            0xC6, 0x83, 0xF4, 0xB1, 0x06, 0x00, 0x01,
            0x48, 0x89, 0x1E,
            0xE9
        };
        Buffer.BlockCopy(prefix, 0, stub, 0, prefix.Length);
        Buffer.BlockCopy(BitConverter.GetBytes((int)((long)returnTargetRva - (long)(caveRva + 23))), 0, stub, 19, 4);
        return stub;
    }

    public static byte[] BuildJump(uint fromRva, uint toRva)
    {
        byte[] jump = new byte[5];
        jump[0] = 0xE9;
        Buffer.BlockCopy(BitConverter.GetBytes((int)((long)toRva - (long)(fromRva + 5))), 0, jump, 1, 4);
        return jump;
    }

    public static int PeCheckSumOffset(byte[] data)
    {
        if (data == null || data.Length < 0x100) return -1;
        if (data[0] != (byte)'M' || data[1] != (byte)'Z') return -1;
        int peOff = BitConverter.ToInt32(data, 0x3C);
        if (peOff <= 0 || peOff > data.Length - 24 - 68) return -1;
        if (data[peOff] != (byte)'P' || data[peOff + 1] != (byte)'E' || data[peOff + 2] != 0 || data[peOff + 3] != 0)
        {
            return -1;
        }
        return peOff + 24 + 64;
    }

    public static int[] PeCheckSum(byte[] data)
    {
        int fieldOffset = PeCheckSumOffset(data);
        if (fieldOffset < 0) return null;
        ulong sum = 0;
        int even = data.Length & ~1;
        for (int i = 0; i < even; i += 2)
        {
            int lo = (i >= fieldOffset && i < fieldOffset + 4) ? 0 : data[i];
            int hi = (i + 1 >= fieldOffset && i + 1 < fieldOffset + 4) ? 0 : data[i + 1];
            sum += (uint)(lo | (hi << 8));
        }
        if ((data.Length & 1) != 0)
        {
            int last = data.Length - 1;
            sum += (last >= fieldOffset && last < fieldOffset + 4) ? 0U : (uint)data[last];
        }
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        uint checkSum = (uint)((sum & 0xFFFF) + (ulong)data.Length);
        return new int[] { fieldOffset, unchecked((int)checkSum) };
    }

    private static bool BytesMatchAt(byte[] data, int offset, byte[] target)
    {
        if (offset < 0 || offset + target.Length > data.Length) return false;
        for (int i = 0; i < target.Length; i++)
        {
            if (data[offset + i] != target[i]) return false;
        }
        return true;
    }

    private sealed class MaskedPattern
    {
        public byte[] Bytes;
        public byte[] Mask;

        public static MaskedPattern Parse(string text)
        {
            string[] parts = text.Split(new char[] { ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            var pattern = new MaskedPattern();
            pattern.Bytes = new byte[parts.Length];
            pattern.Mask = new byte[parts.Length];
            for (int i = 0; i < parts.Length; i++)
            {
                if (parts[i] == "??" || parts[i] == "?") continue;
                pattern.Bytes[i] = Convert.ToByte(parts[i], 16);
                pattern.Mask[i] = 1;
            }
            return pattern;
        }
    }
}
"@
}

function Convert-MaskPattern([string]$PatternText) {
    $parts = @($PatternText.Trim() -split '\s+')
    $pattern = New-Object byte[] $parts.Count
    $mask = New-Object byte[] $parts.Count
    for ($i = 0; $i -lt $parts.Count; $i++) {
        if ($parts[$i] -eq '??') {
            $pattern[$i] = 0
            $mask[$i] = 0
        }
        else {
            $pattern[$i] = [Convert]::ToByte($parts[$i], 16)
            $mask[$i] = 1
        }
    }
    return [pscustomobject]@{ Pattern = $pattern; Mask = $mask }
}

function Find-MaskMatches([byte[]]$Data, [string]$PatternText) {
    $parsed = Convert-MaskPattern $PatternText
    return @([FSR4PatchByteScan]::FindAll($Data, $parsed.Pattern, $parsed.Mask))
}

function Find-DynamicPatchSite([byte[]]$Data) {
    $primary = @(Find-MaskMatches -Data $Data -PatternText $PrimaryPatchPattern)
    $primaryCandidates = @{}
    foreach ($match in $primary) {
        $testOffset = $match + 35
        $state = Get-TestState -Data $Data -Offset $testOffset
        if ($state) { $primaryCandidates[[int]$testOffset] = $state }
    }
    if ($primaryCandidates.Count -eq 1) {
        $testOffset = [int]@($primaryCandidates.Keys)[0]
        return [pscustomobject]@{
            TestOffset = $testOffset
            State = $primaryCandidates[$testOffset]
            Method = '主代码特征（AMD 公钥比较）'
        }
    }
    if ($primaryCandidates.Count -gt 1) {
        throw '发现多个主代码特征，无法唯一确定补丁位置，已停止。'
    }

    $anchors = @(Find-MaskMatches -Data $Data -PatternText $KeyLengthPattern)
    $testCandidates = @{}
    foreach ($anchor in $anchors) {
        $windowLength = [Math]::Min(160, $Data.Length - $anchor)
        if ($windowLength -le 0) { continue }
        $window = New-Object byte[] $windowLength
        [Array]::Copy($Data, $anchor, $window, 0, $windowLength)
        $local = @(Find-MaskMatches -Data $window -PatternText $TestCmovePattern)
        foreach ($localOffset in $local) {
            $testOffset = $anchor + $localOffset
            $state = Get-TestState -Data $Data -Offset $testOffset
            if ($state) { $testCandidates[[int]$testOffset] = $state }
        }
    }
    if ($testCandidates.Count -eq 1) {
        $testOffset = [int]@($testCandidates.Keys)[0]
        return [pscustomobject]@{
            TestOffset = $testOffset
            State = $testCandidates[$testOffset]
            Method = '备用代码特征（公钥长度/条件移动）'
        }
    }
    throw '未能在当前驱动中找到唯一的 AMD 公钥比较位置，文件未修改。'
}

function Read-PatchMetadata {
    if (Test-Path -LiteralPath $RegistryFile) {
        try {
            $meta = Get-Content -Raw -LiteralPath $RegistryFile | ConvertFrom-Json
            if (-not $meta.OriginalHash -or -not $meta.PatchedHash) { throw '缺少文件哈希' }
            return $meta
        }
        catch {
            throw "无法读取恢复记录，已停止操作，请保留备份：$RegistryFile（$($_.Exception.Message)）"
        }
    }
    return $null
}

function Get-ByteChanges([byte[]]$Original, [byte[]]$Patched) {
    $diffs = [FSR4PatchByteScan]::DiffRanges($Original, $Patched, 0)
    for ($i = 0; $i -lt $diffs.Count; $i += 2) {
        @{ Offset = $diffs[$i]; Bytes = [Convert]::ToBase64String($Patched, $diffs[$i], $diffs[$i + 1]) }
    }
}

function Write-PatchMetadata($Metadata) {
    if (-not (Test-Path -LiteralPath $BackupDir)) {
        New-Item -ItemType Directory -Force -Path $BackupDir | Out-Null
    }
    $temp = Join-Path $BackupDir ([IO.Path]::GetRandomFileName())
    try {
        [IO.File]::WriteAllText($temp, ($Metadata | ConvertTo-Json -Depth 6), [Text.Encoding]::UTF8)
        if ([IO.File]::Exists($RegistryFile)) {
            [IO.File]::Replace($temp, $RegistryFile, [NullString]::Value)
        }
        else {
            [IO.File]::Move($temp, $RegistryFile)
        }
    }
    finally {
        [IO.File]::Delete($temp)
    }
}

function Resolve-CurrentTarget {
    try {
        $gpus = Get-CimInstance Win32_VideoController -ErrorAction Stop |
            Where-Object { $_.PNPDeviceID -like 'PCI\VEN_1002*' }
        foreach ($gpu in $gpus) {
            foreach ($entry in @($gpu.InstalledDisplayDrivers)) {
                foreach ($driverPath in ($entry -split ',')) {
                    $driverPath = $driverPath.Trim()
                    if ([string]::IsNullOrWhiteSpace($driverPath)) { continue }
                    $candidate = Join-Path (Split-Path -Parent $driverPath) 'amdxcffx64.dll'
                    if (Test-Path -LiteralPath $candidate) {
                        $script:TargetSource = 'Win32_VideoController 当前显示驱动路径'
                        return [IO.Path]::GetFullPath($candidate)
                    }
                }
            }
        }
    }
    catch { }
    $script:TargetSource = '未找到'
    return $null
}

function Assert-Admin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw '需要管理员权限。请双击对应的 .cmd 文件，并在 UAC 提示中选择是。'
    }
}

function Invoke-WithAclWriteAccess {
    param(
        [scriptblock]$WriteAction,
        [hashtable]$Context = @{},
        [object[]]$Copies = @()
    )
    Assert-Admin
    foreach ($copy in $Copies) {
        & takeown.exe /f $copy.Path /a | Out-Null
        & icacls.exe $copy.Path /grant '*S-1-5-32-544:(F)' | Out-Null
    }
    try {
        & $WriteAction $Context
    }
    finally {
        foreach ($copy in $Copies) {
            if ($copy.FileState) {
                Restore-FileState -Path $copy.Path -State $copy.FileState
            }
            else {
                & icacls.exe $copy.Path /setowner '*S-1-5-18' | Out-Null
                & icacls.exe $copy.Path /reset | Out-Null
            }
        }
    }
}

function Get-DriverCopies {
    $paths = @($Target)
    foreach ($sub in 'System32', 'SysWOW64') {
        $path = [IO.Path]::GetFullPath((Join-Path $env:SystemRoot "$sub\amdxcffx64.dll"))
        if ($path -ine $Target -and (Test-Path -LiteralPath $path)) {
            $paths += $path
        }
    }
    return $paths
}

function Get-PatchSite([byte[]]$Data) {
    $site = Find-DynamicPatchSite -Data $Data
    return [pscustomobject]@{
        TestOffset = [int]$site.TestOffset
        State      = $site.State
        Method     = $site.Method
        CrashFix   = [FSR4PatchByteScan]::FindCrashFix($Data)
    }
}

function Get-PatchRanges([byte[]]$Data, $Site) {
    $ranges = @([pscustomobject]@{ Start = $Site.TestOffset; Length = 2 })
    $crash = $Site.CrashFix
    if ($crash.Available) {
        $ranges += [pscustomobject]@{ Start = [int]$crash.WrapperSizeRaw; Length = 4 }
        $ranges += [pscustomobject]@{ Start = [int]$crash.HookRaw; Length = 5 }
        $ranges += [pscustomobject]@{ Start = [int]$crash.CaveRaw; Length = 23 }
        $ranges += [pscustomobject]@{ Start = [int]$crash.SectionHeaderOffset + 8; Length = 4 }
    }
    $offset = [FSR4PatchByteScan]::PeCheckSumOffset($Data)
    if ($offset -ge 0) {
        $ranges += [pscustomobject]@{ Start = $offset; Length = 4 }
    }
    return $ranges
}

function Test-SameDriverFile([byte[]]$Left, [byte[]]$Right, $Ranges) {
    if ($Left.Length -ne $Right.Length) { return $false }
    $diffs = [FSR4PatchByteScan]::DiffRanges($Left, $Right, 64)
    if ($null -eq $diffs) { return $false }
    for ($i = 0; $i -lt $diffs.Count; $i += 2) {
        $start = [int]$diffs[$i]
        $end = $start + [int]$diffs[$i + 1]
        $inside = $false
        foreach ($range in $Ranges) {
            if ($start -ge $range.Start -and $end -le ($range.Start + $range.Length)) {
                $inside = $true
                break
            }
        }
        if (-not $inside) { return $false }
    }
    return $true
}

function Get-PatchCopies {
    $copies = @()
    foreach ($path in @(Get-DriverCopies)) {
        try {
            $bytes = [IO.File]::ReadAllBytes($path)
            $site = Get-PatchSite $bytes
        }
        catch {
            if ($path -ieq $Target) { throw }
            Write-Host "跳过（无法识别补丁位置）：$path" -ForegroundColor Yellow
            continue
        }
        $copies += [pscustomobject]@{ Path = $path; Bytes = $bytes; Site = $site }
    }
    return $copies
}

function Show-Status {
    Write-Host ''
    Write-Host '=== amdxcffx64 驱动组件状态 ===' -ForegroundColor Cyan
    if ([string]::IsNullOrWhiteSpace($Target) -or -not (Test-Path -LiteralPath $Target)) {
        Write-Host '未定位到当前正在使用的 amdxcffx64.dll。' -ForegroundColor Yellow
        return
    }
    $labels = @{
        Original = @('原版', 'Yellow')
        Patched  = @('已打补丁（cmp eax,eax）', 'Green')
        Legacy   = @('旧版补丁（xor eax,eax），需卸载后重新安装', 'Yellow')
        Unknown  = @('未知（未识别到唯一代码特征）', 'Red')
    }
    $item = Get-Item -LiteralPath $Target
    $meta = Read-PatchMetadata
    Write-Host "定位方式：$TargetSource"
    Write-Host "主文件路径：$Target"
    Write-Host "文件版本：$($item.VersionInfo.FileVersion)"
    Write-Host "SHA256：$(Get-Sha256 $Target)"
    if ($meta -and $meta.BackupPath) {
        Write-Host "原始备份：$($meta.BackupPath)"
    }
    $seen = @()
    foreach ($copy in @(Get-DriverCopies)) {
        $site = $null
        try {
            $site = Get-PatchSite ([IO.File]::ReadAllBytes($copy))
        }
        catch { }
        $state = 'Unknown'
        $crashText = ''
        if ($site) {
            $state = $site.State
            if ($site.CrashFix.Available) {
                $crashText = if ($site.CrashFix.AlreadyPatched) { ' + 防闪退已启用' } else { ' + 防闪退可启用' }
            }
        }
        $label = $labels[$state]
        Write-Host "$copy → $($label[0])$crashText" -ForegroundColor $label[1]
        $seen += "$state$crashText"
    }
    if (@($seen | Select-Object -Unique).Count -gt 1) {
        Write-Host '警告：同名副本的补丁状态不一致，系统或游戏可能加载到其中任意一份。' -ForegroundColor Yellow
    }
}

function Apply-Patch {
    Show-Status
    if ([string]::IsNullOrWhiteSpace($Target) -or -not (Test-Path -LiteralPath $Target)) {
        throw '无法定位当前正在使用的 amdxcffx64.dll。'
    }
    $previous = Read-PatchMetadata
    if ($previous.Pending) { throw '上次操作未完成，请先运行“卸载补丁.cmd”恢复原始文件。' }
    $copies = @(Get-PatchCopies)
    $base = $copies[0]
    $baseSite = $base.Site
    if (@($copies | Where-Object { $_.Site.State -eq 'Legacy' }).Count -gt 0) {
        throw '当前驱动上是旧版本补丁（xor eax,eax）。请先运行“卸载补丁.cmd”，再重新安装。'
    }
    $ranges = @(Get-PatchRanges -Data $base.Bytes -Site $baseSite)
    $applyCopies = @($base)
    foreach ($copy in $copies) {
        if ($copy.Path -ieq $base.Path) { continue }
        if (-not (Test-SameDriverFile -Left $base.Bytes -Right $copy.Bytes -Ranges $ranges)) {
            Write-Host "跳过（与主驱动文件内容不一致，可能版本不同）：$($copy.Path)" -ForegroundColor Yellow
            continue
        }
        $applyCopies += $copy
    }

    $originalCopies = @($applyCopies | Where-Object { $_.Site.State -eq 'Original' -and -not $_.Site.CrashFix.AlreadyPatched })
    if ($originalCopies.Count -eq 0) {
        if ($applyCopies.Site.State -contains 'Original') { throw '仅找到已含防闪退修改的副本，不能用作原始备份。' }
        $missing = @($applyCopies | Where-Object { $_.Site.CrashFix.Available -and -not $_.Site.CrashFix.AlreadyPatched })
        if ($missing.Count -gt 0) {
            throw '当前驱动已打 FSR 4 补丁，但缺少防闪退补丁。请先运行“卸载补丁.cmd”，再重新安装。'
        }
        Write-Host '补丁已应用，无需重复修改。' -ForegroundColor Green
        return
    }

    $origin = $originalCopies[0]
    $crashSite = $origin.Site.CrashFix
    $crashPending = $crashSite.Available
    $patchOffset = $origin.Site.TestOffset
    $original = $origin.Bytes
    $patched = [byte[]]$original.Clone()
    $patched[$patchOffset] = 0x39
    $patched[$patchOffset + 1] = 0xC0
    if ($crashPending) {
        Add-CrashFix -Patched $patched -Site $crashSite
    }
    $sha = Get-BytesSha256 $original
    $newSha = Get-BytesSha256 $patched

    $version = (Get-Item -LiteralPath $Target).VersionInfo.FileVersion
    $safeVersion = ($version -replace '[^0-9A-Za-z._-]', '_')
    if ([string]::IsNullOrWhiteSpace($safeVersion)) { $safeVersion = 'unknown' }
    if (-not (Test-Path -LiteralPath $BackupDir)) {
        New-Item -ItemType Directory -Force -Path $BackupDir | Out-Null
    }
    $backup = Join-Path $BackupDir "amdxcffx64.$safeVersion.$($sha.Substring(0, 16)).original.dll"
    if (-not (Test-Path -LiteralPath $backup)) {
        [IO.File]::WriteAllBytes($backup, $original)
    }
    if ((Get-Sha256 $backup) -ne $sha) {
        throw "现有备份的哈希与当前文件不一致：$backup"
    }

    $targets = @()
    foreach ($copy in $applyCopies) {
        $hash = Get-BytesSha256 $copy.Bytes
        if (($copy.Site.State -eq 'Original' -and $hash -ne $sha) -or
            -not [FSR4PatchByteScan]::IsPatchState($copy.Bytes, $original, $patched)) {
            if ($copy.Path -ieq $Target) { throw '主驱动文件与原始备份不匹配，未写入。' }
            Write-Host "跳过（不能用同一份备份恢复）：$($copy.Path)" -ForegroundColor Yellow
            continue
        }
        $targets += [pscustomobject]@{ Path = $copy.Path; Hash = $hash; FileState = (Get-FileState $copy.Path) }
    }
    $meta = [pscustomobject]@{
        Pending      = $true
        Changes      = @(Get-ByteChanges $original $patched)
        TargetPath   = $Target
        FileVersion  = $version
        OriginalHash = $sha
        PatchedHash  = $newSha
        PatchOffset  = $patchOffset
        Method       = $baseSite.Method
        CrashFix     = [bool]$crashPending
        BackupPath   = $backup
        Copies       = $targets
    }
    Write-PatchMetadata $meta
    $writes = @($targets | Where-Object { $_.Hash -ne $newSha })
    Write-Host "需写入的副本：$($writes.Count) 个"
    Invoke-WithAclWriteAccess -WriteAction {
        param($ctx)
        foreach ($copy in $ctx.Copies) {
            Write-ChangedBytes $copy.Path $ctx.Bytes $copy.Hash $ctx.DesiredHash
        }
    } -Context @{ Copies = $writes; Bytes = $patched; DesiredHash = $newSha } -Copies $writes
    foreach ($copy in $targets) {
        if ((Get-Sha256 $copy.Path) -ne $newSha) { throw "补丁校验失败：$($copy.Path)" }
    }
    $meta.Pending = $false
    Write-PatchMetadata $meta
    Write-Host 'P2 补丁应用成功。' -ForegroundColor Green
    if ($crashPending) {
        Write-Host 'P3 防闪退补丁应用成功（封装体扩展至 0x6B200）。' -ForegroundColor Green
    }
    else {
        Write-Host '当前驱动未适配防闪退补丁，只应用了 FSR 4 补丁。' -ForegroundColor Yellow
    }
    Write-Host '请重启电脑后再启动游戏：重启前驱动文件缓存状态不确定。' -ForegroundColor Yellow
    Show-Status
}

function Resolve-RestoreBackup($Meta) {
    $candidates = @()
    if ($Meta.BackupPath) {
        $recorded = [string]$Meta.BackupPath
        $candidates += $recorded
        if (-not [IO.Path]::IsPathRooted($recorded)) {
            $candidates += (Join-Path $BackupDir $recorded)
        }
        $candidates += (Join-Path $BackupDir (Split-Path -Leaf $recorded))
    }
    foreach ($candidate in $candidates) {
        if (-not $candidate -or -not (Test-Path -LiteralPath $candidate -PathType Leaf)) { continue }
        if ((Get-Sha256 $candidate) -eq $Meta.OriginalHash) { return (Get-Item -LiteralPath $candidate).FullName }
    }
    if (Test-Path -LiteralPath $BackupDir) {
        foreach ($file in @(Get-ChildItem -LiteralPath $BackupDir -Filter *.dll -File -ErrorAction SilentlyContinue)) {
            if ((Get-Sha256 $file.FullName) -eq $Meta.OriginalHash) { return $file.FullName }
        }
    }
    return $null
}

function Get-RecordedPatchedBytes([byte[]]$Original, $Meta) {
    if (-not $Meta.Changes) { return $null } # 旧记录只能按完整哈希恢复
    $patched = [byte[]]$Original.Clone()
    foreach ($change in $Meta.Changes) {
        $bytes = [Convert]::FromBase64String($change.Bytes)
        [Array]::Copy($bytes, 0, $patched, [int]$change.Offset, $bytes.Length)
    }
    if ((Get-BytesSha256 $patched) -ne $Meta.PatchedHash) { throw '恢复记录中的字节与补丁哈希不符，未写入。' }
    return ,$patched
}

function Restore-Original {
    Assert-Admin
    $meta = Read-PatchMetadata
    if (-not $meta -or -not $meta.OriginalHash) {
        throw '未找到补丁记录 backup\last-patch.json，无法自动卸载。请从安装时的目录运行“卸载补丁.cmd”。'
    }
    $backup = Resolve-RestoreBackup $meta
    if (-not $backup) {
        throw '未找到与记录匹配的原始备份（可能被移动或删除）。请重新安装 AMD 驱动恢复官方文件。'
    }
    $original = [IO.File]::ReadAllBytes($backup)
    $originalSha = Get-BytesSha256 $original
    if ($originalSha -ne $meta.OriginalHash) {
        throw "备份文件的 SHA256 与记录不一致，已停止写入：$backup"
    }

    $patched = Get-RecordedPatchedBytes $original $meta
    Show-Status
    $recorded = @($meta.Copies | ForEach-Object { if ($_.Path) { [string]$_.Path } })
    if ($meta.TargetPath -is [string]) { $recorded += $meta.TargetPath }
    $paths = @(($recorded + @($Target)) | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique)
    if ($paths.Count -eq 0) {
        Write-Host '补丁记录中的驱动文件已不存在（可能已被驱动更新清理），无需卸载。' -ForegroundColor Yellow
    }

    $targets = @()
    $skipped = 0
    $legacyPatched = $null
    foreach ($path in $paths) {
        $current = [IO.File]::ReadAllBytes($path)
        $hash = Get-BytesSha256 $current
        $entry = $meta.Copies | Where-Object { $_.Path -ieq $path } | Select-Object -First 1
        $state = $entry.FileState
        if ($hash -eq $originalSha) {
            if (-not $meta.Pending -or -not $state) { continue }
            $now = Get-FileState $path
            if ($now.Sddl -eq $state.Sddl -and $now.WriteFileTimeUtc -eq $state.WriteFileTimeUtc -and
                $now.CreationFileTimeUtc -eq $state.CreationFileTimeUtc) { continue }
        }
        elseif ($hash -eq $meta.PatchedHash) {
            if (-not $patched) { $legacyPatched = $current }
        }
        elseif ($path -notin $recorded -or -not [FSR4PatchByteScan]::IsPatchState($current, $original, $patched)) {
            Write-Host "跳过（与补丁记录不符，可能已被驱动更新覆盖）：$path" -ForegroundColor Yellow
            $skipped++
            continue
        }
        if (-not $state) { $state = Get-FileState $path }
        $targets += [pscustomobject]@{ Path = $path; Hash = $hash; FileState = $state }
    }

    if ($targets.Count) {
        if ($legacyPatched) {
            $meta | Add-Member Changes @(Get-ByteChanges $original $legacyPatched) -Force
        }
        if ($legacyPatched -or -not $meta.Pending) {
            $meta | Add-Member Pending $true -Force
            Write-PatchMetadata $meta
        }
        Invoke-WithAclWriteAccess -WriteAction {
            param($ctx)
            foreach ($copy in $ctx.Copies) {
                Write-ChangedBytes $copy.Path $ctx.Bytes $copy.Hash $ctx.DesiredHash
            }
        } -Context @{ Copies = $targets; Bytes = $original; DesiredHash = $originalSha } -Copies $targets
        foreach ($copy in $targets) {
            if ((Get-Sha256 $copy.Path) -ne $originalSha) { throw "卸载后文件校验失败：$($copy.Path)" }
        }
        Write-Host "已校验并恢复 $($targets.Count) 个副本。请重启电脑后再启动游戏。" -ForegroundColor Green
    }
    elseif ($paths.Count -and -not $skipped) { Write-Host '现有副本均与原始备份一致，无需写入。' }
    if ($skipped) { Write-Host "有 $skipped 个文件未恢复，未修改这些文件。" -ForegroundColor Yellow }
    if ($meta.Pending) {
        $meta.Pending = $false
        Write-PatchMetadata $meta
    }
    Show-Status
}

$Target = Resolve-CurrentTarget
if ([string]::IsNullOrWhiteSpace($Target)) {
    $stored = Read-PatchMetadata
    if ($stored -and $stored.TargetPath -is [string] -and (Test-Path -LiteralPath $stored.TargetPath)) {
        $Target = [IO.Path]::GetFullPath([string]$stored.TargetPath)
        $TargetSource = '补丁记录中的驱动路径'
    }
}

switch ($Action) {
    'Apply'   { Apply-Patch }
    'Restore' { Restore-Original }
}
