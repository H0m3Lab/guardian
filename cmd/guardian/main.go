// guardian: daemon + CLI for the Guardian Unraid plugin.
//
//	guardian daemon [-config FILE] [-data-dir DIR]   run the monitor (started by the plugin's rc script)
//	guardian status                                  print the combined status JSON
//	guardian poll-once -target ID                    poll one target once and print the normalised result
//	guardian peer-api <caller>                       forced command for a paired peer's SSH key (v1 status)
//	guardian pairing                                 print this server's pairing string
//	guardian dr-run <id>                             detached DR action runner (started by the daemon)
//	guardian dr-busy                                 exit 0 while a DR action holds the lock (plugin upgrade guard)
//	guardian version
//	guardian run <job>                               one scheduled DR job (called by the managed cron lines)
//	guardian schedule-restore                        put the original DR cron file back (plugin removal)
//	guardian unpair-all                              remove every peer's SSH access (plugin removal)
//
// This file only picks the command and holds the small ones. Who calls it: rc.guardian, the plugin's install and
// remove scripts, sshd (peer-api), cron (run), the daemon itself (dr-run) and an admin in a shell. It talks to the
// daemon over the root-only socket. Untrusted input: SSH_ORIGINAL_COMMAND, which is text from the other server.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/H0m3Lab/guardian/internal/config"
	"github.com/H0m3Lab/guardian/internal/poller"
)

// version is set when the release is built (-X main.version).
var version = "dev"

// sockPath is where the daemon listens; only root can open it (see api.Listen).
const sockPath = "/var/run/guardian.sock"

func defaultConfig() string { return filepath.Join(config.DefaultDir, config.DefaultFile) }

// --- Command line: which subcommand runs ---

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmd, args := os.Args[1], os.Args[2:]
	switch cmd {
	case "daemon":
		fs := flag.NewFlagSet("daemon", flag.ExitOnError)
		cfgPath := fs.String("config", defaultConfig(), "config file")
		dataOverride := fs.String("data-dir", "", "override data dir (rc script passes a RAM dir while the array stops)")
		observeEvery := fs.Duration("observe-every", 5*time.Minute, "DR observer interval (tests use seconds)")
		peerEvery := fs.Duration("peer-every", time.Minute, "peer pull interval")
		_ = fs.Parse(args)
		os.Exit(runDaemon(*cfgPath, *dataOverride, *observeEvery, *peerEvery))
	case "status":
		os.Exit(getSocket("/v1/status", os.Stdout))
	case "pairing":
		os.Exit(getSocket("/v1/pairing", os.Stdout))
	case "poll-once":
		fs := flag.NewFlagSet("poll-once", flag.ExitOnError)
		cfgPath := fs.String("config", defaultConfig(), "config file")
		target := fs.String("target", "", "target id")
		_ = fs.Parse(args)
		os.Exit(pollOnce(*cfgPath, *target))
	// args come from the forced command in authorized_keys (trusted: written at pairing). SSH_ORIGINAL_COMMAND is what
	// the other server asked for (untrusted: peer.ParseCommand checks it).
	case "peer-api":
		os.Exit(peerAPI(defaultConfig(), args, os.Getenv("SSH_ORIGINAL_COMMAND"), os.Stdout))
	case "dr-run":
		os.Exit(drRun(defaultConfig(), args))
	case "run":
		os.Exit(schedRun(defaultConfig(), args))
	case "schedule-restore":
		os.Exit(scheduleRestoreCLI(defaultConfig()))
	case "dr-busy":
		os.Exit(drBusy(defaultConfig()))
	case "unpair-all":
		os.Exit(unpairAll(defaultConfig()))
	case "version":
		fmt.Println(version)
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: guardian daemon|status|pairing|poll-once -target ID|peer-api <caller>|run <job>|dr-run <id>|dr-busy|schedule-restore|unpair-all|version")
	os.Exit(2)
}

// --- Talking to the running daemon ---

// socketClient is an HTTP client that always connects to the daemon's socket; the host name in the URL is ignored.
func socketClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
		}}}
}

// getSocket prints one daemon reply as it is. Exit 1 when the daemon does not answer, answers with an error (printed
// too) or stops halfway, so a script can rely on exit 0. Proven: start_test.go TestStatusCommandReportsAnError.
func getSocket(path string, out io.Writer) int {
	resp, err := socketClient(10 * time.Second).Get("http://guardian" + path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "daemon not reachable:", err)
		return 1
	}
	defer resp.Body.Close()
	if _, err := io.Copy(out, resp.Body); err != nil {
		fmt.Fprintln(os.Stderr, "reply cut off:", err)
		return 1
	}
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintln(os.Stderr, "daemon answered:", resp.Status)
		return 1
	}
	return 0
}

// loadConfig: the settings the daemon would use, so a damaged config.json means the same saved version for the DR runner,
// the schedule, the upgrade guard and the removal. Proven: daemon_test.go TestCommandsUseTheSavedVersionToo.
func loadConfig(cfgPath string) (*config.Config, error) {
	c, _, err := config.LoadWithFallback(cfgPath, config.Versions{Dir: filepath.Join(filepath.Dir(cfgPath), "versions")})
	return c, err
}

// pollOnce reads one target without the daemon and without saving anything. The result is printed even when the poll
// failed, so the admin sees how far it got; the exit code is then 1.
func pollOnce(cfgPath, target string) int {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "config:", err)
		return 1
	}
	p := poller.New(cfg, filepath.Dir(cfgPath), nil)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	ts, err := p.PollOnce(ctx, target)
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", " ")
	_ = enc.Encode(ts)
	if err != nil {
		fmt.Fprintln(os.Stderr, "poll failed:", err)
		return 1
	}
	return 0
}
