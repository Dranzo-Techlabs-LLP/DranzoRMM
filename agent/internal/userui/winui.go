package userui

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dranzo/dranzormm/agent/internal/platform"
)

// Windows implementation.
//
//   - Notify and Confirm: WTSSendMessageW shows a system message box on the
//     console user's desktop (the agent itself runs in session 0 and has no
//     desktop). Confirm waits for Yes / No with the question's timeout.
//   - Indicator: a notification-area (system tray) icon with a tooltip
//     "Remote session active: ..." and a right-click "End session" item,
//     drawn by Windows PowerShell (WinForms NotifyIcon) started in the user's
//     session with the user's own token. Only the PowerShell console is
//     hidden; the tray icon is visible for the whole session.
//
// The PowerShell source is a constant read from standard input; title and
// message travel in environment variables. Nothing from the server is ever
// part of a command line or of script text.
//
// This file has no build tag so that the logic is unit-tested on every OS;
// the Win32 call lives in wts_windows.go and only new_windows.go selects it.

// Win32 MessageBox styles and results used with WTSSendMessageW.
const (
	mbOK              = 0x00000000
	mbYesNo           = 0x00000004
	mbIconQuestion    = 0x00000020
	mbIconInformation = 0x00000040
	mbDefButton2      = 0x00000100
	mbSystemModal     = 0x00001000
	mbSetForeground   = 0x00010000

	idYes     = 6
	idNo      = 7
	idTimeout = 32000
)

// Exit codes and the readiness marker of the indicator script.
const (
	winIndicatorEnded  = 100
	winIndicatorClosed = 101
	winIndicatorShown  = "dranzo-indicator-shown"
)

// messageBoxer shows a message box in an interactive session. With wait it
// blocks until the user answered or timeoutSeconds passed and returns the
// button id.
type messageBoxer interface {
	Send(sessionID uint32, title, text string, style, timeoutSeconds uint32, wait bool) (response uint32, err error)
}

// winIndicatorScript is fed to "powershell.exe -Command -" on standard
// input. Every statement is on one line because PowerShell executes standard
// input line by line. It is a constant: texts come from the environment.
//
// The indicator is a notification-area (system tray) icon: a small red dot
// whose tooltip names who is connected, with a right-click "End session"
// item and a short balloon when the session starts. It does not cover the
// screen. The icon stays for the whole session; it removes itself when the
// agent stops the session (the stop file disappears) or the agent is gone
// (the parent process id), so no stale icon is left behind.
const winIndicatorScript = `$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()
$global:dzEnded = $false
$dzText = [string]$env:` + EnvMessage + `
if ($dzText.Length -gt 120) { $dzText = $dzText.Substring(0, 120) }
$dzWatchLock = (([string]$env:` + EnvStopFile + `).Length -gt 0) -and (Test-Path -LiteralPath $env:` + EnvStopFile + `)
$bmp = New-Object System.Drawing.Bitmap 16, 16
$gfx = [System.Drawing.Graphics]::FromImage($bmp)
$gfx.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
$gfx.FillEllipse((New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(220, 48, 48))), 2, 2, 11, 11)
$gfx.Dispose()
$notify = New-Object System.Windows.Forms.NotifyIcon
$notify.Icon = [System.Drawing.Icon]::FromHandle($bmp.GetHicon())
$notify.Text = $dzText
$notify.Visible = $true
$menu = New-Object System.Windows.Forms.ContextMenuStrip
$item = $menu.Items.Add($env:` + EnvEndLabel + `)
$item.add_Click({ $global:dzEnded = $true; [System.Windows.Forms.Application]::Exit() })
$notify.ContextMenuStrip = $menu
$notify.BalloonTipTitle = [string]$env:` + EnvTitle + `
$notify.BalloonTipText = $dzText
$notify.ShowBalloonTip(3000)
$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = 1000
$timer.add_Tick({ $alive = Get-Process -Id ([int]$env:` + EnvParentPID + `) -ErrorAction SilentlyContinue; if ((-not $alive) -or ($dzWatchLock -and -not (Test-Path -LiteralPath $env:` + EnvStopFile + `))) { [System.Windows.Forms.Application]::Exit() } })
$timer.Start()
[Console]::Out.WriteLine('` + winIndicatorShown + `'); [Console]::Out.Flush()
[System.Windows.Forms.Application]::Run((New-Object System.Windows.Forms.ApplicationContext))
$timer.Stop()
$notify.Visible = $false
$notify.Dispose()
if ($global:dzEnded) { exit 100 } else { exit 101 }
`

// winIndicatorArgs are the PowerShell arguments: no profile, no prompt, the
// console window hidden, commands from standard input.
func winIndicatorArgs() []string {
	return []string{"-NoLogo", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", "-"}
}

// winIndicatorEnv carries the texts to the script. stopFile may be empty.
func winIndicatorEnv(title, message string, parentPID int, stopFile string) []string {
	return []string{
		EnvTitle + "=" + title,
		EnvMessage + "=" + message,
		EnvEndLabel + "=" + EndSessionLabel,
		EnvParentPID + "=" + strconv.Itoa(parentPID),
		EnvStopFile + "=" + stopFile,
	}
}

// newStopFile creates the file the tray indicator watches while the session
// is wanted. It lives where the console user can see it (the Public profile,
// readable by every user), so the helper running as that user can watch it.
// On any failure it returns "" and the indicator falls back to being killed.
func newStopFile() (path string, remove func()) {
	dir := os.Getenv("PUBLIC")
	if dir == "" {
		dir = os.TempDir()
	}
	f, err := os.CreateTemp(dir, "dranzo-session-*.lock")
	if err != nil {
		return "", func() {}
	}
	name := f.Name()
	_ = f.Close()
	var once sync.Once
	return name, func() { once.Do(func() { _ = os.Remove(name) }) }
}

// winConfirmText adds what the fixed Yes / No buttons mean when the caller
// asked for other captions (a system message box cannot rename its buttons).
func winConfirmText(q Question) string {
	if q.YesLabel == defaultYesLabel && q.NoLabel == defaultNoLabel {
		return q.Message
	}
	return q.Message + "\n\nYes = " + q.YesLabel + "\nNo = " + q.NoLabel
}

func winConfirmStyle(q Question) uint32 {
	style := uint32(mbYesNo | mbIconQuestion | mbSystemModal | mbSetForeground)
	if !q.DefaultYes {
		style |= mbDefButton2
	}
	return style
}

type winUI struct {
	plat    platform.Platform
	msg     messageBoxer
	ps      func() string
	pid     int
	timings indicatorTimings
}

func newWinUI(plat platform.Platform, msg messageBoxer) *winUI {
	tm := defaultIndicatorTimings()
	// The script reports when the window is on screen.
	tm.presumeReady = 0
	return &winUI{plat: plat, msg: msg, ps: windowsPowerShell, pid: os.Getpid(), timings: tm}
}

// windowsPowerShell is Windows PowerShell 5.1, which ships with every
// supported Windows version.
func windowsPowerShell() string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	return filepath.Join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
}

// Notify implements UI.
func (w *winUI) Notify(ctx context.Context, title, message string) error {
	u, err := consoleUser(ctx, w.plat)
	if err != nil || u == nil {
		return err
	}
	// Not waiting: the box closes by itself after the timeout.
	_, err = w.msg.Send(u.SessionID, cleanLine(title, maxTitleLen), cleanText(message, maxMessageLen),
		mbOK|mbIconInformation|mbSetForeground, uint32(notifyTimeout.Seconds()), false)
	if err != nil {
		return fmt.Errorf("show notification: %w", err)
	}
	return nil
}

// Confirm implements UI.
func (w *winUI) Confirm(ctx context.Context, q Question) (yes, asked bool, err error) {
	u, err := consoleUser(ctx, w.plat)
	if err != nil || u == nil {
		return false, false, err
	}
	q = normalize(q)
	type answer struct {
		response uint32
		err      error
	}
	done := make(chan answer, 1)
	secs := timeoutSeconds(q)
	go func() {
		// The Win32 call cannot be interrupted; it returns after at most
		// the timeout, so the goroutine is bounded.
		r, err := w.msg.Send(u.SessionID, q.Title, winConfirmText(q), winConfirmStyle(q), uint32(secs), true) //nolint:gosec // G115: secs is between 1 and 600
		done <- answer{r, err}
	}()
	select {
	case <-ctx.Done():
		return false, false, ctx.Err()
	case a := <-done:
		if a.err != nil {
			return false, false, fmt.Errorf("show prompt: %w", a.err)
		}
		switch a.response {
		case idYes:
			return true, true, nil
		case idNo:
			return false, true, nil
		case idTimeout:
			return q.DefaultYes, true, nil
		default:
			return false, false, fmt.Errorf("show prompt: unexpected message box result %d", a.response)
		}
	}
}

// ShowIndicator implements UI.
func (w *winUI) ShowIndicator(ctx context.Context, title, message string) (stop func(), ended <-chan struct{}, shown bool, err error) {
	title = cleanLine(title, maxTitleLen)
	// An environment variable cannot hold NUL; cleanText already removed it.
	message = cleanText(message, maxMessageLen)
	return runIndicator(ctx, w.plat, w.timings, func(ctx context.Context, u *platform.User, ready func()) (showResult, error) {
		// A tray icon must dispose itself, so on a normal stop the helper is
		// asked to exit (the stop file is removed) and only hard-killed if it
		// does not exit within the grace period. runCtx is not cancelled by
		// ctx; the goroutine below cancels it.
		stopFile, removeStop := newStopFile()
		defer removeStop()
		runCtx, cancelRun := context.WithCancel(context.WithoutCancel(ctx))
		defer cancelRun()
		procDone := make(chan struct{})
		go func() {
			select {
			case <-ctx.Done():
				removeStop()
				select {
				case <-procDone:
				case <-time.After(w.timings.stopGrace):
				}
				cancelRun()
			case <-procDone:
			}
		}()

		var errb limitedBuffer
		code, err := w.plat.Run(runCtx, platform.Command{
			Path:   w.ps(),
			Args:   winIndicatorArgs(),
			Env:    winIndicatorEnv(title, message, w.pid, stopFile),
			Stdin:  strings.NewReader(winIndicatorScript),
			Stdout: &markerWriter{marker: winIndicatorShown, fn: ready},
			Stderr: &errb,
			AsUser: u,
		})
		close(procDone)
		if err != nil {
			return showClosed, fmt.Errorf("show indicator: %w", err)
		}
		if code == winIndicatorEnded {
			return showEnded, nil
		}
		// 101 is the normal exit when the agent stops the session or is gone;
		// the indicator loop reshows it if it is still wanted.
		if code == winIndicatorClosed {
			return showClosed, nil
		}
		return showClosed, fmt.Errorf("show indicator: powershell exit code %d: %s", code, firstLine(errb.String()))
	})
}
