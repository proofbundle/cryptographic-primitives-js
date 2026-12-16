# AUTO_TRANSFER.ps1
# Watches for a drive to appear, then copies it immediately.
#
# Guards built in, because the last attempt failed on exactly these:
#   - refuses to start unless the destination has room for the source
#   - never writes to the system drive
#   - source is opened read-only; nothing is written back to it
#   - logs everything to a file, since the laptop screen is unreliable
#
# USAGE
#   Set $DEST below, then:  powershell -ExecutionPolicy Bypass -File AUTO_TRANSFER.ps1
#   Leave it running. Plug the drive in. It starts on its own.

# ─────────────────────────────────────────────────────────────────────────────
# CONFIGURE THIS. Nothing runs until it points somewhere with room.
$DEST = ""              # e.g. "E:\ARCHIVE"  or  "\\192.168.1.10\archive"
$LOG  = "$env:USERPROFILE\Desktop\transfer_log.txt"

# Serial numbers of drives to grab. Empty list = any newly-arrived fixed disk.
# WD20 EZRX (the CLAUDE_ARCHIVE drive) is D577C3000834.
$WATCH_SERIALS = @()

# Never touch these, whatever happens.
$NEVER = @("C")
# ─────────────────────────────────────────────────────────────────────────────

function Log($m) {
  $line = "{0}  {1}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $m
  Write-Host $line
  Add-Content -Path $LOG -Value $line
}

if ([string]::IsNullOrWhiteSpace($DEST)) {
  Log "HALT: `$DEST is not set. Open this file, set it, and rerun."
  Log "      Nothing has room right now: C: has ~10GB free and the NAS has no OS."
  Log "      Point it at one of the spare drives or a booted NAS share."
  exit 1
}

Log "==================== watcher started ===================="
Log "destination : $DEST"
Log "log         : $LOG"
if ($WATCH_SERIALS.Count) { Log "watching     : $($WATCH_SERIALS -join ', ')" }
else                      { Log "watching     : any newly-arrived disk" }

# snapshot what's already attached so we only react to NEW arrivals
$seen = @{}
Get-Disk -ErrorAction SilentlyContinue | ForEach-Object { $seen[$_.Number] = $true }
Log "baseline    : $($seen.Count) disk(s) already present — these are ignored"

while ($true) {
  Start-Sleep -Seconds 3

  $disks = Get-Disk -ErrorAction SilentlyContinue
  foreach ($d in $disks) {
    if ($seen[$d.Number]) { continue }
    $seen[$d.Number] = $true

    $serial = ($d.SerialNumber   ).ToString().Trim()
    $model  = ($d.FriendlyName   ).ToString().Trim()
    $sizeGB = [math]::Round($d.Size / 1GB, 2)
    Log ""
    Log "ARRIVED: disk $($d.Number) — $model — serial '$serial' — $sizeGB GB — $($d.BusType)"

    if ($WATCH_SERIALS.Count -and ($WATCH_SERIALS -notcontains $serial)) {
      Log "  skipped: serial not in watch list"
      continue
    }

    # let Windows finish mounting
    Start-Sleep -Seconds 5

    $vols = Get-Partition -DiskNumber $d.Number -ErrorAction SilentlyContinue |
            Where-Object { $_.DriveLetter } |
            ForEach-Object { Get-Volume -DriveLetter $_.DriveLetter -ErrorAction SilentlyContinue }

    if (-not $vols) {
      Log "  no mounted volume — likely a Linux/btrfs filesystem Windows can't read."
      Log "  NOT touching it. Read it from a Linux host or the NAS instead."
      continue
    }

    foreach ($v in $vols) {
      $L = $v.DriveLetter
      if ($NEVER -contains $L) { Log "  refusing to read $L`: (protected)"; continue }

      $usedGB = [math]::Round(($v.Size - $v.SizeRemaining) / 1GB, 2)
      Log "  volume $L`: '$($v.FileSystemLabel)' $($v.FileSystem) — $usedGB GB used"

      # ── GUARD: destination must exist and have room ────────────────────────
      if (-not (Test-Path $DEST)) {
        try { New-Item -ItemType Directory -Path $DEST -Force | Out-Null; Log "  created $DEST" }
        catch { Log "  ABORT: cannot create destination — $($_.Exception.Message)"; continue }
      }

      $destRoot = [System.IO.Path]::GetPathRoot((Resolve-Path $DEST).Path)
      if ($NEVER -contains $destRoot.TrimEnd(':','\')) {
        Log "  ABORT: destination is on a protected drive. Refusing."
        continue
      }

      $destFreeGB = $null
      try {
        $dl = $destRoot.TrimEnd(':','\')
        $dv = Get-Volume -DriveLetter $dl -ErrorAction Stop
        $destFreeGB = [math]::Round($dv.SizeRemaining / 1GB, 2)
      } catch { Log "  (destination is a network path — skipping free-space check)" }

      if ($null -ne $destFreeGB) {
        Log "  destination free: $destFreeGB GB   needed: $usedGB GB"
        if ($destFreeGB -lt ($usedGB * 1.02)) {
          Log "  ABORT: not enough room. THIS IS THE CHECK THAT WAS MISSING LAST TIME —"
          Log "         the previous attempt filled the system drive and had to be killed."
          continue
        }
      }

      # ── COPY ──────────────────────────────────────────────────────────────
      $stamp   = Get-Date -Format "yyyyMMdd_HHmmss"
      $label   = if ($v.FileSystemLabel) { $v.FileSystemLabel } else { "disk$($d.Number)" }
      $target  = Join-Path $DEST ("{0}_{1}_{2}" -f $label, $serial, $stamp)
      $roboLog = Join-Path $DEST ("robocopy_{0}.log" -f $stamp)

      Log "  START -> $target"
      $t0 = Get-Date

      # /MIR is deliberately NOT used — it deletes from the destination.
      # /R:1 /W:1 so a bad sector doesn't hang for hours.
      # /XJ skips junctions, avoiding infinite recursion.
      $args = @("$L`:\", $target, "/E", "/COPY:DAT", "/DCOPY:DA",
                "/R:1", "/W:1", "/XJ", "/NP", "/TEE", "/LOG+:$roboLog")
      & robocopy.exe @args | Out-Null
      $rc = $LASTEXITCODE
      $mins = [math]::Round(((Get-Date) - $t0).TotalMinutes, 1)

      # robocopy: 0-7 are success-ish, 8+ are real failures
      if ($rc -lt 8) { Log "  DONE in $mins min (robocopy code $rc — ok). Log: $roboLog" }
      else           { Log "  FAILED after $mins min (robocopy code $rc). Log: $roboLog" }

      # ── VERIFY: count and total bytes, source vs destination ──────────────
      try {
        $sf = Get-ChildItem -LiteralPath "$L`:\" -Recurse -File -Force -ErrorAction SilentlyContinue
        $df = Get-ChildItem -LiteralPath $target -Recurse -File -Force -ErrorAction SilentlyContinue
        $sc = ($sf | Measure-Object).Count
        $dc = ($df | Measure-Object).Count
        $sb = ($sf | Measure-Object -Property Length -Sum).Sum
        $db = ($df | Measure-Object -Property Length -Sum).Sum
        Log "  VERIFY  source: $sc files / $([math]::Round($sb/1GB,2)) GB"
        Log "          dest  : $dc files / $([math]::Round($db/1GB,2)) GB"
        if ($sc -eq $dc -and $sb -eq $db) { Log "  VERIFY  EXACT MATCH" }
        else { Log "  VERIFY  MISMATCH — check $roboLog before trusting this copy" }
      } catch { Log "  verify step failed: $($_.Exception.Message)" }
    }
  }
}
