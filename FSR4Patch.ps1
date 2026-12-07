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

function Write-ChangedBytes([string]$Path, [byte[]]$Bytes) {
    $current = [IO.File]::ReadAllBytes($Path)
    if ($current.Length -ne $Bytes.Length) {
        throw "文件长度与预期不一致（当前 $($current.Length) 字节，预期 $($Bytes.Length) 字节），已停止写入。"
    }
    $range = [FSR4PatchByteScan]::DiffRange($current, $Bytes)
    if (-not $range) { return }
    $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Write, [IO.FileShare]::Read)
    try {
        $stream.Position = [int64]$range[0]
        $stream.Write($Bytes, [int]$range[0], [int]$range[1])
        $stream.Flush($true)
    }
    finally {
        $stream.Dispose()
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

if (-not ('FSR4PatchByteScan' -as [type])) {
    Add-Type -TypeDefinition @"
using System;
using System.Collections.Generic;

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

    public static int[] DiffRange(byte[] current, byte[] target)
    {
        if (current == null || target == null || current.Length != target.Length)
        {
            throw new ArgumentException("length mismatch");
        }
        int start = -1;
        int end = -1;
        for (int i = 0; i < target.Length; i++)
        {
            if (current[i] == target[i]) continue;
            if (start < 0) start = i;
            end = i;
        }
        if (start < 0) return null;
        return new int[] { start, end - start + 1 };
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
            return (Get-Content -Raw -LiteralPath $RegistryFile | ConvertFrom-Json)
        }
        catch {
            return $null
        }
    }
    return $null
}

function Write-PatchMetadata($Metadata) {
    if (-not (Test-Path -LiteralPath $BackupDir)) {
        New-Item -ItemType Directory -Force -Path $BackupDir | Out-Null
    }
    $Metadata | ConvertTo-Json -Depth 6 |
        Set-Content -LiteralPath $RegistryFile -Encoding UTF8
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

function Show-Status {
    Write-Host ''
    Write-Host '=== amdxcffx64 驱动组件状态 ===' -ForegroundColor Cyan
    if ([string]::IsNullOrWhiteSpace($Target) -or -not (Test-Path -LiteralPath $Target)) {
        Write-Host '未找到目标：无法自动定位当前正在使用的 amdxcffx64.dll。' -ForegroundColor Red
        return
    }
    $labels = @{
        Original = @('原版', 'Yellow')
        Patched  = @('已打补丁（cmp eax,eax）', 'Green')
        Legacy   = @('旧版补丁（xor eax,eax），需卸载后重新安装', 'Yellow')
    }
    $unknown = @('未知（未识别到唯一代码特征）', 'Red')
    $item = Get-Item -LiteralPath $Target
    $meta = Read-PatchMetadata
    Write-Host "定位方式：$TargetSource"
    Write-Host "主文件路径：$Target"
    Write-Host "文件版本：$($item.VersionInfo.FileVersion)"
    Write-Host "SHA256：$(Get-Sha256 $Target)"
    if ($meta -and $meta.TargetPath -and $meta.TargetPath -ieq $Target -and $meta.BackupPath) {
        Write-Host "原始备份：$($meta.BackupPath)"
    }
    $seen = @()
    foreach ($copy in @(Get-DriverCopies)) {
        $state = $null
        try {
            $state = (Find-DynamicPatchSite -Data ([IO.File]::ReadAllBytes($copy))).State
        }
        catch { }
        if (-not $state) { $state = 'Unknown' }
        $seen += $state
        $label = $labels[$state]
        if (-not $label) { $label = $unknown }
        Write-Host "$copy → $($label[0])" -ForegroundColor $label[1]
    }
    if (@($seen | Select-Object -Unique).Count -gt 1) {
        Write-Host '警告：同名副本的补丁状态不一致，系统或游戏可能加载到其中任意一份。' -ForegroundColor Yellow
    }
}

function Get-PatchCopies {
    $copies = @()
    foreach ($path in @(Get-DriverCopies)) {
        try {
            $bytes = [IO.File]::ReadAllBytes($path)
            $site = Find-DynamicPatchSite -Data $bytes
        }
        catch {
            if ($path -ieq $Target) { throw }
            Write-Host "跳过（无法识别补丁位置）：$path" -ForegroundColor Yellow
            continue
        }
        $copies += [pscustomobject]@{
            Path = $path
            Bytes = $bytes
            Offset = [int]$site.TestOffset
            State = $site.State
            Method = $site.Method
        }
    }
    return $copies
}

function Apply-Patch {
    Show-Status
    if ([string]::IsNullOrWhiteSpace($Target) -or -not (Test-Path -LiteralPath $Target)) {
        throw '无法定位当前正在使用的 amdxcffx64.dll。'
    }
    $copies = @(Get-PatchCopies)
    $base = $copies[0]
    $applyCopies = @($base)
    foreach ($copy in $copies) {
        if ($copy.Path -ieq $base.Path) { continue }
        $diff = [FSR4PatchByteScan]::DiffRange($base.Bytes, $copy.Bytes)
        if ($diff -and ($diff[0] -ne $base.Offset -or $diff[1] -ne 2)) {
            Write-Host "跳过（与主驱动文件内容不一致，可能版本不同）：$($copy.Path)" -ForegroundColor Yellow
            continue
        }
        $applyCopies += $copy
    }
    if (@($applyCopies | Where-Object { $_.State -eq 'Legacy' }).Count -gt 0) {
        throw '当前驱动上是旧版本补丁（xor eax,eax）。请先运行“卸载补丁.cmd”，再重新安装。'
    }
    $originalCopies = @($applyCopies | Where-Object { $_.State -eq 'Original' })
    if ($originalCopies.Count -eq 0) {
        Write-Host '补丁已应用，无需重复修改。' -ForegroundColor Green
        return
    }

    $patchOffset = $base.Offset
    Write-Host "已定位补丁位置：文件偏移 0x$('{0:X}' -f $patchOffset)，方式：$($base.Method)" -ForegroundColor Green
    $original = $originalCopies[0].Bytes
    $patched = [byte[]]$original.Clone()
    $patched[$patchOffset] = 0x39
    $patched[$patchOffset + 1] = 0xC0
    $sha = Get-BytesSha256 $original
    $newSha = Get-BytesSha256 $patched

    $version = (Get-Item -LiteralPath $Target).VersionInfo.FileVersion
    $safeVersion = ($version -replace '[^0-9A-Za-z._-]', '_')
    if ([string]::IsNullOrWhiteSpace($safeVersion)) { $safeVersion = 'unknown' }
    $backup = Join-Path $BackupDir "amdxcffx64.$safeVersion.$($sha.Substring(0,16)).original.dll"
    if (-not (Test-Path -LiteralPath $BackupDir)) {
        New-Item -ItemType Directory -Force -Path $BackupDir | Out-Null
    }
    if (-not (Test-Path -LiteralPath $backup)) {
        [IO.File]::WriteAllBytes($backup, $original)
    }
    elseif ((Get-Sha256 $backup) -ne $sha) {
        throw "现有备份的哈希与当前文件不一致：$backup"
    }

    $targets = @()
    foreach ($copy in $applyCopies) {
        $targets += [pscustomobject]@{ Path = $copy.Path; FileState = (Get-FileState $copy.Path) }
    }
    Write-Host "待统一写入的副本：$($targets.Count) 个"
    Invoke-WithAclWriteAccess -WriteAction {
        param($ctx)
        foreach ($copy in $ctx.Copies) {
            Write-ChangedBytes -Path $copy.Path -Bytes $ctx.Bytes
        }
    } -Context @{ Copies = $targets; Bytes = $patched } -Copies $targets

    foreach ($target in $targets) {
        if ((Get-Sha256 $target.Path) -ne $newSha) {
            throw "补丁校验失败：$($target.Path)"
        }
    }
    Write-PatchMetadata ([pscustomobject]@{
        TargetPath = $Target
        FileVersion = $version
        OriginalHash = $sha
        PatchedHash = $newSha
        PatchOffset = $patchOffset
        Method = $base.Method
        BackupPath = $backup
        Copies = $targets
    })
    Write-Host 'P2 补丁应用成功。' -ForegroundColor Green
    Write-Host '请重启电脑后再启动游戏：重启前驱动文件缓存状态不确定。' -ForegroundColor Yellow
    Show-Status
}

function Restore-Original {
    Assert-Admin
    if ([string]::IsNullOrWhiteSpace($Target) -or -not (Test-Path -LiteralPath $Target)) {
        throw '无法定位当前正在使用的 amdxcffx64.dll。'
    }
    $meta = Read-PatchMetadata
    if (-not $meta -or -not $meta.TargetPath -or $meta.TargetPath -ine $Target) {
        throw '当前驱动没有本工具生成的补丁记录和备份，无法自动卸载补丁。请从安装时的目录运行“卸载补丁.cmd”，或重新安装 AMD 驱动。'
    }
    $backup = $meta.BackupPath
    if ([string]::IsNullOrWhiteSpace($backup)) {
        throw '补丁记录中没有原始备份路径，无法自动卸载补丁。'
    }
    if (-not [IO.Path]::IsPathRooted($backup)) {
        $backup = Join-Path $BackupDir $backup
    }
    if (-not (Test-Path -LiteralPath $backup)) {
        throw "未找到原始备份：$backup"
    }
    $original = [IO.File]::ReadAllBytes($backup)
    if ((Get-BytesSha256 $original) -ne $meta.OriginalHash) {
        throw '备份 SHA256 与记录的原始哈希不一致。'
    }

    Show-Status
    $entries = @()
    if ($meta.Copies) {
        $entries = @($meta.Copies)
    }
    else {
        $entries = @([pscustomobject]@{ Path = $meta.TargetPath; FileState = $meta.FileState })
    }
    $targets = @()
    foreach ($entry in $entries) {
        if (-not (Test-Path -LiteralPath $entry.Path)) { continue }
        $current = [IO.File]::ReadAllBytes($entry.Path)
        if ($current.Length -ne $original.Length) {
            if ($entry.Path -ieq $meta.TargetPath) {
                throw "主驱动文件大小与备份不一致，已拒绝卸载补丁：$($entry.Path)"
            }
            Write-Host "跳过（文件大小与备份不一致）：$($entry.Path)" -ForegroundColor Yellow
            continue
        }
        $diff = [FSR4PatchByteScan]::DiffRange($original, $current)
        if (-not $diff) { continue }
        if ($diff[0] -ne [int]$meta.PatchOffset -or $diff[1] -ne 2) {
            if ($entry.Path -ieq $meta.TargetPath) {
                throw "主驱动文件内容与记录的补丁状态不符，已拒绝卸载补丁：$($entry.Path)"
            }
            Write-Host "跳过（内容与记录的补丁状态不符）：$($entry.Path)" -ForegroundColor Yellow
            continue
        }
        $targets += $entry
    }
    if ($targets.Count -eq 0) {
        Write-Host '没有需要修改的副本。' -ForegroundColor Green
        return
    }

    Invoke-WithAclWriteAccess -WriteAction {
        param($ctx)
        foreach ($copy in $ctx.Copies) {
            Write-ChangedBytes -Path $copy.Path -Bytes $ctx.Bytes
        }
    } -Context @{ Copies = $targets; Bytes = $original } -Copies $targets
    foreach ($target in $targets) {
        if ((Get-Sha256 $target.Path) -ne $meta.OriginalHash) {
            throw "卸载后文件校验失败：$($target.Path)"
        }
    }
    Write-Host '补丁已卸载，记录的副本已恢复原版。' -ForegroundColor Green
    Write-Host '请重启电脑后再启动游戏。' -ForegroundColor Yellow
    Show-Status
}

$Target = Resolve-CurrentTarget

switch ($Action) {
    'Apply'   { Apply-Patch }
    'Restore' { Restore-Original }
}
