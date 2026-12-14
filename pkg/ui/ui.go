package ui

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

// Colors - ANSI escape codes
const (
	Reset     = "\033[0m"
	Bold      = "\033[1m"
	Dim       = "\033[2m"
	Italic    = "\033[3m"
	Underline = "\033[4m"

	Red     = "\033[31m"
	Green   = "\033[32m"
	Yellow  = "\033[33m"
	Blue    = "\033[34m"
	Magenta = "\033[35m"
	Cyan    = "\033[36m"
	White   = "\033[37m"
	Gray    = "\033[90m"

	BgRed     = "\033[41m"
	BgGreen   = "\033[42m"
	BgYellow  = "\033[43m"
	BgBlue    = "\033[44m"
	BgMagenta = "\033[45m"
	BgCyan    = "\033[46m"

	BrightRed    = "\033[91m"
	BrightGreen  = "\033[92m"
	BrightYellow = "\033[93m"
	BrightBlue   = "\033[94m"
	BrightCyan   = "\033[96m"
)

// Colorize wraps text with ANSI color
func Colorize(color, text string) string {
	return color + text + Reset
}

// Banner prints the tool banner
func Banner() string {
	return Colorize(BrightCyan, `
   _____ _        _____ _               _
  / ____(_)      / ____| |             | |
 | (___  _  __ _| |    | |__   ___  ___| | __
  \___ \| |/ _`+"`"+` | |    | '_ \ / _ \/ __| |/ /
  ____) | | (_| | |____| | | |  __/ (__|   <
 |_____/|_|\__, |\_____|_| |_|\___|\___|_|\_\
             __/ |
            |___/   `)+Colorize(Gray, "v1.0.0 -- Advanced Defender Signature Analyzer")+"\n"
}

// SectionHeader prints a colored section header
func SectionHeader(title string) string {
	line := strings.Repeat("─", 56)
	return fmt.Sprintf("\n%s┌%s┐%s\n%s│ %-54s │%s\n%s└%s┘%s\n",
		Cyan, line, Reset,
		Cyan, Colorize(Bold+BrightCyan, title), Reset,
		Cyan, line, Reset)
}

// StatusLine prints a key-value status line
func StatusLine(key, value string) string {
	return fmt.Sprintf("  %s%-20s%s %s", Gray, key+":", Reset, value)
}

// Detected prints threat detection in red
func Detected(threat string) string {
	return fmt.Sprintf("  %s[!] DETECTED: %s%s", BrightRed+Bold, threat, Reset)
}

// Clean prints clean status in green
func Clean(msg string) string {
	return fmt.Sprintf("  %s[+] %s%s", BrightGreen, msg, Reset)
}

// Warning prints a warning
func Warning(msg string) string {
	return fmt.Sprintf("  %s[!] %s%s", BrightYellow, msg, Reset)
}

// Info prints info message
func Info(msg string) string {
	return fmt.Sprintf("  %s[*] %s%s", BrightBlue, msg, Reset)
}

// Error prints error message
func Error(msg string) string {
	return fmt.Sprintf("  %s[-] %s%s", BrightRed, msg, Reset)
}

// Success prints success message
func Success(msg string) string {
	return fmt.Sprintf("  %s[+] %s%s", BrightGreen, msg, Reset)
}

// MatchHighlight formats a signature match
func MatchHighlight(offset int, size int, section, threat string) string {
	return fmt.Sprintf("  %s>%s Offset %s0x%08X%s  Size %s%d%s bytes  Section %s%s%s  -> %s%s%s",
		BrightRed, Reset,
		Yellow, offset, Reset,
		Yellow, size, Reset,
		Cyan, section, Reset,
		BrightRed+Bold, threat, Reset)
}

// HexDumpColored formats a hex dump with signature bytes highlighted
func HexDumpColored(hexDump string) string {
	lines := strings.Split(hexDump, "\n")
	var result []string
	for _, line := range lines {
		if line == "" {
			continue
		}
		// Color the offset part
		if len(line) > 10 {
			result = append(result, Gray+line[:10]+Reset+line[10:])
		} else {
			result = append(result, line)
		}
	}
	return strings.Join(result, "\n")
}

// Progress represents a progress bar
type Progress struct {
	mu       sync.Mutex
	total    int
	current  int
	width    int
	prefix   string
	out      io.Writer
	start    time.Time
	done     bool
	spinner  int
	spinChrs []string
}

// NewProgress creates a new progress bar
func NewProgress(total int, prefix string) *Progress {
	return &Progress{
		total:    total,
		prefix:   prefix,
		width:    30,
		out:      os.Stderr,
		start:    time.Now(),
		spinChrs: []string{"|", "/", "-", "\\"},
	}
}

// Increment advances the progress bar
func (p *Progress) Increment() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.current++
	p.spinner++
	p.render()
}

// Set sets progress to a specific value
func (p *Progress) Set(n int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.current = n
	p.render()
}

// SetMessage updates the prefix message
func (p *Progress) SetMessage(msg string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.prefix = msg
}

// Finish completes the progress bar
func (p *Progress) Finish() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.current = p.total
	p.done = true
	p.render()
	fmt.Fprintln(p.out)
}

func (p *Progress) render() {
	if p.total <= 0 {
		// Spinner mode (indeterminate)
		spin := p.spinChrs[p.spinner%len(p.spinChrs)]
		elapsed := time.Since(p.start).Round(time.Millisecond)
		fmt.Fprintf(p.out, "\r%s%s %s%s %s[%s]%s",
			Cyan, spin, Reset, p.prefix,
			Gray, elapsed, Reset)
		return
	}

	pct := float64(p.current) / float64(p.total)
	filled := int(pct * float64(p.width))
	if filled > p.width {
		filled = p.width
	}

	bar := strings.Repeat("#", filled) + strings.Repeat("-", p.width-filled)
	elapsed := time.Since(p.start).Round(time.Second)

	color := Yellow
	if pct >= 1.0 {
		color = BrightGreen
	} else if pct > 0.5 {
		color = Cyan
	}

	fmt.Fprintf(p.out, "\r  %s %s%s%s %s%3.0f%%%s %s[%v]%s",
		p.prefix, color, bar, Reset,
		Bold, pct*100, Reset,
		Gray, elapsed, Reset)
}

// Spinner is an indeterminate progress indicator
type Spinner struct {
	mu       sync.Mutex
	message  string
	out      io.Writer
	done     chan struct{}
	stopped  bool
	spinChrs []string
}

// NewSpinner creates a spinner with a message
func NewSpinner(message string) *Spinner {
	return &Spinner{
		message:  message,
		out:      os.Stderr,
		done:     make(chan struct{}),
		spinChrs: []string{"|", "/", "-", "\\"},
	}
}

// Start begins the spinner animation
func (s *Spinner) Start() {
	go func() {
		i := 0
		for {
			select {
			case <-s.done:
				return
			default:
				s.mu.Lock()
				fmt.Fprintf(s.out, "\r  %s%s%s %s",
					Cyan, s.spinChrs[i%len(s.spinChrs)], Reset, s.message)
				s.mu.Unlock()
				i++
				time.Sleep(80 * time.Millisecond)
			}
		}
	}()
}

// Stop stops the spinner
func (s *Spinner) Stop(finalMsg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.stopped {
		s.stopped = true
		close(s.done)
		fmt.Fprintf(s.out, "\r  %s[+]%s %s\n", BrightGreen, Reset, finalMsg)
	}
}

// StopError stops the spinner with an error message
func (s *Spinner) StopError(finalMsg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.stopped {
		s.stopped = true
		close(s.done)
		fmt.Fprintf(s.out, "\r  %s[-]%s %s\n", BrightRed, Reset, finalMsg)
	}
}

// UpdateMessage updates the spinner message
func (s *Spinner) UpdateMessage(msg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.message = msg
}

// Table prints a simple formatted table
func Table(headers []string, rows [][]string) string {
	// Calculate column widths
	widths := make([]int, len(headers))
	for i, h := range headers {
		widths[i] = len(h)
	}
	for _, row := range rows {
		for i, cell := range row {
			if i < len(widths) && len(cell) > widths[i] {
				widths[i] = len(cell)
			}
		}
	}

	var sb strings.Builder

	// Header
	sb.WriteString("  " + Gray)
	for i, h := range headers {
		sb.WriteString(fmt.Sprintf("%-*s  ", widths[i], h))
	}
	sb.WriteString(Reset + "\n")

	// Separator
	sb.WriteString("  " + Gray)
	for i := range headers {
		sb.WriteString(strings.Repeat("─", widths[i]) + "  ")
	}
	sb.WriteString(Reset + "\n")

	// Rows
	for _, row := range rows {
		sb.WriteString("  ")
		for i, cell := range row {
			if i < len(widths) {
				sb.WriteString(fmt.Sprintf("%-*s  ", widths[i], cell))
			}
		}
		sb.WriteString("\n")
	}

	return sb.String()
}
