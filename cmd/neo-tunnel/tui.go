package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type menuView struct {
	Title   string
	Lines   []string
	Actions []string
	Initial int
}

var keyTimeout = errors.New("terminal input timeout")

type menuKeys struct {
	ctx context.Context
	in  *bufio.Reader
}

func (k menuKeys) ReadByte() (byte, error) {
	if err := k.ctx.Err(); err != nil {
		return 0, err
	}
	key, err := k.in.ReadByte()
	if errors.Is(err, io.EOF) {
		err = keyTimeout
	}
	return key, err
}

func chooseMenuInput(keys io.ByteReader, redraw func(int), count, selected int) (int, error) {
	for {
		redraw(selected)
		key, err := keys.ReadByte()
		for errors.Is(err, keyTimeout) {
			key, err = keys.ReadByte()
		}
		if err != nil {
			return -1, err
		}
		if key >= '1' && key <= '9' {
			if index := int(key - '1'); index < count {
				return index, nil
			}
			continue
		}
		switch key {
		case 'q', 'Q', '0', 4:
			return -1, nil
		case '\r', '\n':
			return selected, nil
		case 'j':
			selected = (selected + 1) % count
		case 'k':
			selected = (selected + count - 1) % count
		case 27:
			prefix, err := keys.ReadByte()
			if errors.Is(err, keyTimeout) || errors.Is(err, io.EOF) {
				return -1, nil
			}
			if err != nil {
				return -1, err
			}
			if prefix != '[' && prefix != 'O' {
				continue
			}
			direction, err := keys.ReadByte()
			if err == nil {
				switch direction {
				case 'A':
					selected = (selected + count - 1) % count
				case 'B':
					selected = (selected + 1) % count
				}
			}
		}
	}
}

func terminalSettings(args ...string) (string, error) {
	cmd := exec.Command("stty", args...)
	cmd.Stdin = os.Stdin
	response, err := cmd.Output()
	return strings.TrimSpace(string(response)), err
}

func chooseMenu(ctx context.Context, in *bufio.Reader, view menuView) (int, error) {
	plain := func() (int, error) {
		fmt.Printf("\n%s\n", view.Title)
		for _, line := range view.Lines {
			fmt.Println(line)
		}
		for i, label := range view.Actions {
			fmt.Printf("%d. %s\n", i+1, label)
		}
		fmt.Println("0. Back / Exit")
		for {
			input, err := ask(in, "Select an option", strconv.Itoa(view.Initial+1))
			if errors.Is(err, io.EOF) || input == "0" || input == "q" {
				return -1, nil
			}
			if err != nil {
				return -1, err
			}
			if n, err := strconv.Atoi(input); err == nil && n >= 1 && n <= len(view.Actions) {
				return n - 1, nil
			}
			fmt.Println("Choose a number from the menu.")
		}
	}

	info, err := os.Stdout.Stat()
	if term := os.Getenv("TERM"); term == "" || term == "dumb" || err != nil || info.Mode()&os.ModeCharDevice == 0 {
		return plain()
	}
	saved, err := terminalSettings("-g")
	if err != nil {
		return plain()
	}
	width, height := 76, 24
	if size, err := terminalSettings("size"); err == nil {
		var rows, columns int
		if n, _ := fmt.Sscan(size, &rows, &columns); n == 2 && rows > 0 && columns > 0 {
			width, height = columns, rows
		}
	}
	if _, err := terminalSettings("-icanon", "-echo", "min", "0", "time", "1"); err != nil {
		return plain()
	}
	fmt.Print("\x1b[?1049h\x1b[?25l")
	defer func() {
		fmt.Print("\x1b[0m\x1b[?25h\x1b[?1049l")
		_, _ = terminalSettings(saved)
	}()
	_, noColor := os.LookupEnv("NO_COLOR")
	return chooseMenuInput(menuKeys{ctx: ctx, in: in}, func(index int) {
		renderMenu(os.Stdout, view, index, width, height, !noColor)
	}, len(view.Actions), view.Initial)
}

func renderMenu(out io.Writer, view menuView, selected, width, height int, color bool) {
	width = min(max(width, 1), 80)
	height = max(height, 5)
	var screen strings.Builder
	screen.WriteString("\x1b[H\x1b[2J")
	line := func(value, style string) {
		if color && style != "" {
			screen.WriteString(style)
		}
		screen.WriteString(value[:min(width-1, len(value))])
		if color && style != "" {
			screen.WriteString("\x1b[0m")
		}
		screen.WriteString("\r\n")
	}
	line("  "+view.Title, "\x1b[1;96m")
	line("  "+strings.Repeat("-", max(0, width-4)), "\x1b[36m")
	lines := view.Lines
	if height < len(lines)+len(view.Actions)+6 {
		lines = lines[:min(len(lines), max(0, height-len(view.Actions)-6))]
	}
	for _, value := range lines {
		line("  "+value, "")
	}
	if len(lines) > 0 {
		line("", "")
	}
	available := max(1, height-len(lines)-5)
	start := max(0, selected-available+1)
	for index := start; index < min(start+available, len(view.Actions)); index++ {
		marker, style := " ", ""
		if index == selected {
			marker, style = ">", "\x1b[1;30;106m"
		}
		line(fmt.Sprintf(" %s %d  %s", marker, index+1, view.Actions[index]), style)
	}
	line("", "")
	line("  Up/Down Move  Enter Select  0 Back", "\x1b[36m")
	_, _ = io.WriteString(out, screen.String())
}

func menuController(ctx context.Context, command string) (pathReport, error) {
	executable, err := os.Executable()
	if err != nil {
		return pathReport{}, err
	}
	binary, args := executable, []string{command, "--json"}
	if runtime.GOOS == "linux" && os.Geteuid() == 0 {
		binary, args = "runuser", append([]string{"-u", "neo", "--", executable}, args...)
	}
	cmd := exec.CommandContext(ctx, binary, args...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if command == "scan" {
		cmd.Env = append(os.Environ(), "NEO_SCAN_PROGRESS=1")
		cmd.Stderr = io.MultiWriter(os.Stderr, &stderr)
	}
	raw, err := cmd.Output()
	if err != nil {
		if detail := strings.TrimSpace(stderr.String()); detail != "" {
			return pathReport{}, errors.New(detail)
		}
		return pathReport{}, fmt.Errorf("%s: %w", command, err)
	}
	var report pathReport
	err = decodeJSON(strings.NewReader(string(raw)), &report)
	return report, err
}

func pathName(report pathReport, id string) string {
	for _, row := range report.Paths {
		if row.ID == id {
			return asciiConsole(row.Carrier)
		}
	}
	return "Unavailable"
}

func routeOverview(report pathReport) []string {
	auto := "On"
	if !report.Automatic {
		auto = "Off"
	}
	return []string{
		"New TCP connections   " + pathName(report, report.Selected),
		"Preferred protocol   " + pathName(report, report.Preferred),
		"Automatic quality switching   " + auto,
	}
}

func testTable(report pathReport) []string {
	lines := []string{fmt.Sprintf("%-1s %-8s %3s %5s %6s %6s", "", "Protocol", "OK", "p95", "Down", "Up")}
	recommended := false
	for _, row := range report.Paths {
		marker := ""
		if row.Selectable && !recommended {
			recommended, marker = true, "*"
		}
		rate := func(value *float64) string {
			if value == nil {
				return "-"
			}
			return fmt.Sprintf("%.1f", *value)
		}
		pings := "-"
		if row.Latency != nil {
			pings = fmt.Sprintf("%d/%d", row.Samples, pathSamples)
		}
		lines = append(lines, fmt.Sprintf("%-1s %-8.8s %3s %5s %6s %6s",
			marker, asciiConsole(row.Carrier), pings, rate(row.Latency), rate(row.Download), rate(row.Upload)))
		if row.Status != "Ready" {
			lines[len(lines)-1] += "  " + row.Status
		}
	}
	lines = append(lines, "p95 ms  |  Mbps   * Recommended")
	return lines
}

func printPathReport(out io.Writer, report pathReport, tested bool) {
	for _, line := range routeOverview(report) {
		fmt.Fprintln(out, line)
	}
	if tested {
		fmt.Fprintln(out)
		for _, line := range testTable(report) {
			fmt.Fprintln(out, line)
		}
	} else {
		for _, row := range report.Paths {
			fmt.Fprintf(out, "%s (%s)  %s\n", asciiConsole(row.Carrier), row.ID, row.Status)
		}
	}
	for _, row := range report.Paths {
		if row.Detail != "" {
			fmt.Fprintf(out, "%s  %s\n", asciiConsole(row.Carrier), asciiConsole(row.Detail))
		}
	}
}

func runPathTests(ctx context.Context, in *bufio.Reader) error {
	fmt.Println("\nTesting Iran <-> foreign routes (up to 6 MiB of test payload).")
	report, err := menuController(ctx, "scan")
	if err != nil {
		return err
	}
	// Keep the measurements and explanations available in the terminal scrollback.
	printPathReport(os.Stdout, report, true)
	view := menuView{Title: "NEO Tunnel / Test results", Lines: testTable(report)}
	var ids []string
	for _, row := range report.Paths {
		if !row.Selectable {
			continue
		}
		label := "Use " + asciiConsole(row.Carrier)
		if row.ID == report.Preferred {
			label = "Keep " + asciiConsole(row.Carrier) + " (preferred)"
		}
		ids = append(ids, row.ID)
		view.Actions = append(view.Actions, label)
	}
	if len(ids) == 0 {
		_, err := ask(in, "No candidate is ready to select. Press Enter to go back", "")
		return err
	}
	choice, err := chooseMenu(ctx, in, view)
	if err != nil || choice < 0 {
		return err
	}
	if ids[choice] == report.Preferred {
		return nil
	}
	if err := run(ctx, []string{"select", ids[choice], report.Version}); err != nil {
		return err
	}
	_, err = ask(in, "Path selected for new TCP connections. Press Enter to go back", "")
	return err
}

func waitForForeign(ctx context.Context, in *bufio.Reader) error {
	answer, err := ask(in, "Wait for the foreign server and run path tests? (yes/no)", "yes")
	if err != nil || answer != "yes" {
		return err
	}
	ctxWait, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	fmt.Println("Waiting up to two minutes for the foreign server to join.")
	var firstReady time.Time
	for ctxWait.Err() == nil {
		report, err := menuController(ctxWait, "paths")
		if err == nil && report.Selected != "" {
			if firstReady.IsZero() {
				firstReady = time.Now()
				fmt.Println("Foreign server connected. Checking the standby path.")
			}
			ready := 0
			for _, path := range report.Paths {
				if path.Selectable {
					ready++
				}
			}
			if ready >= 2 || time.Since(firstReady) >= 45*time.Second {
				return runPathTests(ctx, in)
			}
		}
		_ = wait(ctxWait, 2*time.Second)
	}
	if !firstReady.IsZero() && ctx.Err() == nil {
		return runPathTests(ctx, in)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return errors.New("no ready route was detected; after joining, open Manage routes and run the tests")
}

func manageRoutes(ctx context.Context, in *bufio.Reader) error {
	for {
		report, reportErr := menuController(ctx, "paths")
		lines := []string{"Route status unavailable. Verify this is the Iran host."}
		toggle := "Enable automatic quality switching"
		if reportErr == nil {
			lines = routeOverview(report)
			if report.Automatic {
				toggle = "Disable automatic quality switching"
			}
		}
		view := menuView{Title: "NEO Tunnel / Manage routes", Lines: lines, Actions: []string{
			"Test and rank protocols", toggle, "Refresh route status", "Run advanced calibration",
			"Apply calibration proposal", "Roll back route", "Show foreign setup command",
		}}
		index, err := chooseMenu(ctx, in, view)
		if err != nil || index < 0 {
			return err
		}
		switch index {
		case 0:
			err = runPathTests(ctx, in)
		case 1:
			if reportErr != nil {
				err = reportErr
				break
			}
			mode := "on"
			if report.Automatic {
				mode = "off"
			}
			err = run(ctx, []string{"auto", mode})
		case 2:
			continue
		case 3:
			var profile string
			profile, err = ask(in, "Profile to calibrate (Enter for default)", "")
			if err == nil {
				args := []string{"calibrate"}
				if profile != "" {
					args = append(args, profile)
				}
				err = run(ctx, args)
			}
		case 4:
			var id string
			id, err = ask(in, "Proposal ID", "")
			if err == nil && id != "" {
				err = run(ctx, []string{"apply", id})
			}
		case 5:
			confirm, confirmErr := ask(in, "Restore the previous route? (yes/no)", "no")
			err = confirmErr
			if err == nil && confirm == "yes" {
				err = run(ctx, []string{"rollback"})
			}
		case 6:
			if err := run(ctx, []string{"issue-link"}); err != nil {
				return err
			}
			return waitForForeign(ctx, in)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, asciiConsole(err.Error()))
		}
		if index >= 3 || err != nil {
			if _, err := ask(in, "Press Enter to go back", ""); err != nil {
				return err
			}
		}
	}
}
