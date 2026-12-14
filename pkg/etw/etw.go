package etw

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// DefenderEvent represents a captured ETW event from Defender
type DefenderEvent struct {
	Timestamp   time.Time
	EventID     int
	Level       string // Info, Warning, Error, Critical
	Provider    string
	Message     string
	ProcessID   int
	ThreatName  string
	ActionTaken string
	Category    string
}

// CaptureResult holds the ETW monitoring session results
type CaptureResult struct {
	Events      []DefenderEvent
	Duration    time.Duration
	StartTime   time.Time
	EndTime     time.Time
	TotalEvents int
}

// Known Defender ETW providers
const (
	ProviderDefender     = "Microsoft-Antimalware-Service"
	ProviderDefenderRTP  = "Microsoft-Windows-Windows Defender"
	ProviderAMSI         = "Microsoft-Antimalware-Scan-Interface"
	ProviderDefenderNRI  = "Microsoft-Windows-Windows Defender/Network Runtime Inspection"
)

// Known Defender event IDs
var eventDescriptions = map[int]string{
	1000: "Antimalware scan started",
	1001: "Antimalware scan completed",
	1002: "Antimalware scan cancelled",
	1005: "Antimalware scan failed",
	1006: "Malware detected",
	1007: "Malware action taken",
	1008: "Malware action failed",
	1009: "Item restored from quarantine",
	1010: "Item not restored from quarantine",
	1013: "Malware history deleted",
	1015: "Behavior detected",
	1116: "Threat detected (real-time)",
	1117: "Threat remediation action",
	1118: "Threat remediation action failed",
	1119: "Threat remediation critical failure",
	1120: "Threat active",
	1150: "Service started",
	1151: "Service stopped",
	2000: "Signature update started",
	2001: "Signature update succeeded",
	2002: "Signature update failed",
	2003: "Engine update failed",
	2004: "Revert to last known good signatures",
	2010: "Platform update started",
	2011: "Platform update succeeded",
	2012: "Platform update failed",
	3002: "Real-time protection feature configured",
	5000: "RTP enabled",
	5001: "RTP disabled",
	5004: "RTP configuration changed",
	5007: "Configuration changed",
	5008: "Engine failure",
	5010: "Spyware scanning disabled",
	5012: "Virus scanning disabled",
}

// Capture starts ETW monitoring, runs the given function, then stops and returns events
func Capture(ctx context.Context, fn func() error) (*CaptureResult, error) {
	result := &CaptureResult{
		StartTime: time.Now(),
	}

	// Start ETW trace session
	sessionName := fmt.Sprintf("SigCheck_ETW_%d", time.Now().UnixNano())
	logFile := fmt.Sprintf("%%TEMP%%\\%s.etl", sessionName)

	// Start the trace
	startCmd := exec.CommandContext(ctx, "logman", "start", sessionName,
		"-p", ProviderDefenderRTP, "0xFFFFFFFF", "0xFF",
		"-ets", "-o", logFile, "-bs", "64", "-nb", "16", "256")
	if err := startCmd.Run(); err != nil {
		// Fallback: try with PowerShell Get-WinEvent instead of real-time ETW
		return captureViaEventLog(ctx, fn)
	}

	// Execute the scan function
	fnErr := fn()

	// Small delay to capture trailing events
	time.Sleep(2 * time.Second)

	// Stop the trace
	stopCmd := exec.CommandContext(ctx, "logman", "stop", sessionName, "-ets")
	stopCmd.Run()

	result.EndTime = time.Now()
	result.Duration = result.EndTime.Sub(result.StartTime)

	// Parse the ETL file
	events, err := parseETL(ctx, logFile)
	if err != nil {
		// Fallback to event log
		fallbackResult, _ := captureViaEventLog(ctx, func() error { return nil })
		if fallbackResult != nil {
			events = fallbackResult.Events
		}
	}

	result.Events = events
	result.TotalEvents = len(events)

	// Cleanup ETL file
	exec.Command("cmd", "/c", "del", logFile).Run()

	if fnErr != nil {
		return result, fnErr
	}

	return result, nil
}

// captureViaEventLog uses Get-WinEvent as a fallback when real-time ETW fails
func captureViaEventLog(ctx context.Context, fn func() error) (*CaptureResult, error) {
	result := &CaptureResult{
		StartTime: time.Now(),
	}

	// Record start time for event filtering
	startTimeStr := result.StartTime.UTC().Format("2006-01-02T15:04:05.000Z")

	// Run the scan function
	fnErr := fn()

	time.Sleep(2 * time.Second)
	result.EndTime = time.Now()
	result.Duration = result.EndTime.Sub(result.StartTime)

	// Query Defender events from Windows Event Log
	psCmd := fmt.Sprintf(`
$start = [DateTime]::Parse('%s')
Get-WinEvent -LogName 'Microsoft-Windows-Windows Defender/Operational' -ErrorAction SilentlyContinue |
  Where-Object { $_.TimeCreated -ge $start } |
  ForEach-Object {
    "$($_.TimeCreated.ToString('o'))|$($_.Id)|$($_.LevelDisplayName)|$($_.Message -replace '\r?\n',' ')"
  }
`, startTimeStr)

	cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-Command", psCmd)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return result, fnErr
	}

	// Parse event log output
	for _, line := range strings.Split(string(output), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		parts := strings.SplitN(line, "|", 4)
		if len(parts) < 4 {
			continue
		}

		ts, _ := time.Parse(time.RFC3339Nano, parts[0])
		eventID := 0
		fmt.Sscanf(parts[1], "%d", &eventID)

		event := DefenderEvent{
			Timestamp: ts,
			EventID:   eventID,
			Level:     parts[2],
			Provider:  ProviderDefenderRTP,
			Message:   parts[3],
		}

		// Extract threat name if present
		if strings.Contains(event.Message, "Name:") {
			nameIdx := strings.Index(event.Message, "Name:")
			nameEnd := strings.Index(event.Message[nameIdx+5:], " ")
			if nameEnd > 0 {
				event.ThreatName = strings.TrimSpace(event.Message[nameIdx+5 : nameIdx+5+nameEnd])
			} else {
				event.ThreatName = strings.TrimSpace(event.Message[nameIdx+5:])
			}
		}

		// Categorize by event ID
		if desc, ok := eventDescriptions[eventID]; ok {
			event.Category = desc
		}

		result.Events = append(result.Events, event)
	}

	result.TotalEvents = len(result.Events)
	return result, fnErr
}

// parseETL parses events from an ETL trace file using tracerpt
func parseETL(ctx context.Context, etlPath string) ([]DefenderEvent, error) {
	// Convert ETL to CSV using tracerpt
	csvPath := strings.TrimSuffix(etlPath, ".etl") + ".csv"
	cmd := exec.CommandContext(ctx, "tracerpt", etlPath, "-o", csvPath, "-of", "CSV", "-y")
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("tracerpt failed: %w", err)
	}
	defer exec.Command("cmd", "/c", "del", csvPath).Run()

	// Read and parse the CSV
	output, err := exec.CommandContext(ctx, "powershell", "-NoProfile", "-Command",
		fmt.Sprintf("Get-Content '%s' | Select-Object -Skip 1", csvPath)).CombinedOutput()
	if err != nil {
		return nil, err
	}

	var events []DefenderEvent
	for _, line := range strings.Split(string(output), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// CSV format: EventName, Type, Event ID, Version, ...
		fields := strings.Split(line, ",")
		if len(fields) < 5 {
			continue
		}

		eventID := 0
		fmt.Sscanf(strings.Trim(fields[2], "\" "), "%d", &eventID)

		events = append(events, DefenderEvent{
			EventID:  eventID,
			Provider: strings.Trim(fields[0], "\" "),
			Message:  line,
		})
	}

	return events, nil
}

// Summary returns a formatted summary of captured events
func Summary(result *CaptureResult) string {
	var sb strings.Builder

	sb.WriteString("╔══════════════════════════════════════════════════════════╗\n")
	sb.WriteString("║            DEFENDER ETW EVENT CAPTURE                   ║\n")
	sb.WriteString("╠══════════════════════════════════════════════════════════╣\n")
	sb.WriteString(fmt.Sprintf("║ Duration:    %-42s ║\n", result.Duration.Round(time.Millisecond)))
	sb.WriteString(fmt.Sprintf("║ Events:      %-42d ║\n", result.TotalEvents))
	sb.WriteString("╠══════════════════════════════════════════════════════════╣\n")

	if len(result.Events) == 0 {
		sb.WriteString("║ (no Defender events captured during scan)              ║\n")
	}

	// Group by event type
	counts := make(map[int]int)
	for _, e := range result.Events {
		counts[e.EventID]++
	}

	for id, count := range counts {
		desc := fmt.Sprintf("Event %d", id)
		if d, ok := eventDescriptions[id]; ok {
			desc = d
		}
		if len(desc) > 42 {
			desc = desc[:39] + "..."
		}
		sb.WriteString(fmt.Sprintf("║   %-42s x%d\n", desc, count))
	}

	// Show detection events in detail
	sb.WriteString("╠══════════════════════════════════════════════════════════╣\n")
	sb.WriteString("║ DETECTION EVENTS                                       ║\n")
	detections := 0
	for _, e := range result.Events {
		if e.EventID == 1006 || e.EventID == 1116 || e.EventID == 1015 || e.EventID == 1007 || e.EventID == 1117 {
			detections++
			ts := e.Timestamp.Format("15:04:05.000")
			msg := e.Message
			if len(msg) > 40 {
				msg = msg[:37] + "..."
			}
			sb.WriteString(fmt.Sprintf("║   [%s] %-6d %s\n", ts, e.EventID, msg))
		}
	}
	if detections == 0 {
		sb.WriteString("║   (none)                                               ║\n")
	}

	sb.WriteString("╚══════════════════════════════════════════════════════════╝\n")
	return sb.String()
}
