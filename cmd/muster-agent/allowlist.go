package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/Muster-dev/muster-fleet-cloud/pkg/config"
)

// allowlistSourceText describes where the effective allowlist comes from.
func allowlistSourceText(al config.Allowlist) string {
	if al.Source == config.AllowlistSourceLegacy {
		return "allowed_commands in the config (legacy explicit list; replaces the defaults)"
	}
	parts := []string{"defaults of muster-agent " + version}
	if len(al.Extra) > 0 {
		parts = append(parts, "+ extra_commands")
	}
	if len(al.Denied) > 0 {
		parts = append(parts, "- denied_commands")
	}
	return strings.Join(parts, " ")
}

// cmdAllowlist prints the effective exec allowlist and where it comes from.
func cmdAllowlist(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("allowlist", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", config.AgentConfigPath(), "agent config file")
	asJSON := fs.Bool("json", false, "print JSON")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: muster-agent allowlist [--json] [--config PATH]")
		fmt.Fprintln(stderr)
		fmt.Fprintln(stderr, "Shows the commands this agent runs (defaults + extra_commands - denied_commands,")
		fmt.Fprintln(stderr, "or a legacy allowed_commands list) and where the list comes from.")
		fmt.Fprintln(stderr)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	cfg, err := config.LoadAgentConfigFrom(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "No agent config found at %s. Run 'muster-agent pair' (or 'join') first.\n", *configPath)
		return 1
	}
	al := cfg.EffectiveAllowlist()

	if *asJSON {
		out := struct {
			config.Allowlist
			AllowShell bool     `json:"allow_shell"`
			Defaults   []string `json:"defaults"`
			Version    string   `json:"agent_version"`
		}{al, cfg.AllowShell, config.DefaultAllowedCommands(), version}
		if out.Commands == nil {
			out.Commands = []string{}
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
		return 0
	}

	if cfg.AllowShell {
		fmt.Fprintln(stdout, "allow_shell is on: exec runs any command through bash -c and the list below is not checked.")
		fmt.Fprintln(stdout)
	}
	fmt.Fprintf(stdout, "Source: %s\n", allowlistSourceText(al))
	fmt.Fprintln(stdout, "Allowed commands (word-prefix match, no shell):")
	if len(al.Commands) == 0 {
		fmt.Fprintln(stdout, "  (none)")
	}
	for _, c := range al.Commands {
		note := ""
		if c == config.ExplainCommand {
			note = "  (only [service] --json --last --no-verify; --fix and --log are always refused)"
		}
		fmt.Fprintf(stdout, "  %s%s\n", c, note)
	}
	if len(al.Extra) > 0 {
		fmt.Fprintf(stdout, "extra_commands:  %s\n", strings.Join(al.Extra, ", "))
	}
	if len(al.Denied) > 0 {
		fmt.Fprintf(stdout, "denied_commands: %s\n", strings.Join(al.Denied, ", "))
	}
	if len(al.MissingDefaults) > 0 {
		fmt.Fprintln(stdout)
		fmt.Fprintf(stdout, "Not allowed because allowed_commands replaces the defaults: %s\n", strings.Join(al.MissingDefaults, ", "))
		fmt.Fprintln(stdout, "Run 'muster-agent config migrate-allowlist' to keep your changes as extra/denied")
		fmt.Fprintln(stdout, "commands and pick up new default commands after updates.")
	}
	fmt.Fprintf(stdout, "Config: %s\n", *configPath)
	return 0
}

// cmdConfig handles `muster-agent config <subcommand>`.
func cmdConfig(args []string, stdout, stderr io.Writer) int {
	usage := func() {
		fmt.Fprintln(stderr, "Usage: muster-agent config migrate-allowlist [--dry-run] [--config PATH]")
		fmt.Fprintln(stderr)
		fmt.Fprintln(stderr, "migrate-allowlist  Replace a legacy allowed_commands list with extra_commands and")
		fmt.Fprintln(stderr, "                   denied_commands relative to the current defaults. What runs today")
		fmt.Fprintln(stderr, "                   stays the same; commands added in later versions become allowed.")
	}
	if len(args) == 0 {
		usage()
		return 2
	}
	switch args[0] {
	case "migrate-allowlist":
		return cmdMigrateAllowlist(args[1:], stdout, stderr)
	case "--help", "-h", "help":
		usage()
		return 0
	default:
		fmt.Fprintf(stderr, "unknown config command: %s\n", args[0])
		usage()
		return 2
	}
}

func cmdMigrateAllowlist(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("config migrate-allowlist", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", config.AgentConfigPath(), "agent config file")
	dryRun := fs.Bool("dry-run", false, "show the result without writing the config")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	cfg, err := config.LoadAgentConfigFrom(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "No agent config found at %s. Run 'muster-agent pair' (or 'join') first.\n", *configPath)
		return 1
	}
	if !cfg.MigrateAllowlist() {
		fmt.Fprintln(stdout, "Nothing to migrate: the config has no allowed_commands list (it already uses the defaults).")
		return 0
	}
	after := cfg.EffectiveAllowlist()

	show := func(label string, list []string) {
		if len(list) == 0 {
			fmt.Fprintf(stdout, "%s (none)\n", label)
			return
		}
		fmt.Fprintf(stdout, "%s %s\n", label, strings.Join(list, ", "))
	}
	show("extra_commands: ", cfg.ExtraCommands)
	show("denied_commands:", cfg.DeniedCommands)
	fmt.Fprintf(stdout, "Effective allowlist: %s\n", strings.Join(after.Commands, ", "))
	if *dryRun {
		fmt.Fprintln(stdout, "Dry run: config not written.")
		return 0
	}
	if err := config.SaveAgentConfigTo(*configPath, cfg); err != nil {
		fmt.Fprintf(stderr, "write config: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Wrote %s (mode 0600).\n", *configPath)
	fmt.Fprintln(stdout, "What runs today is unchanged. Commands added to the defaults in later versions")
	fmt.Fprintln(stdout, "will be allowed unless you add them to denied_commands.")
	return 0
}
