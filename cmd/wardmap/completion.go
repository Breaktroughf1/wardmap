package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"sort"
	"strings"
)

// completionShells lists the shells `wardmap completion` accepts, in the
// order they are offered by the generated scripts.
var completionShells = []string{"bash", "zsh", "fish", "powershell"}

const completionUsage = `Usage: wardmap completion <bash|zsh|fish|powershell>

Print a shell completion script to stdout.
`

// flagCompletion is one flag of a command, as offered by the completion
// scripts. It is derived from a *flag.Flag at generation time, so the
// scripts cannot drift from the real flag sets.
type flagCompletion struct {
	name       string
	usage      string
	isBool     bool
	repeatable bool
}

// form is the spelling offered to the user: "-s" for a one-letter flag,
// "--snapshot" otherwise. (Go's flag package also accepts a single dash
// before a long name; the generated scripts normalise that when working
// out which flag is expecting a value.)
func (f flagCompletion) form() string {
	if len(f.name) == 1 {
		return "-" + f.name
	}
	return "--" + f.name
}

// kind classifies what follows the flag, for the generated scripts.
func (f flagCompletion) kind(command string) string {
	switch {
	case f.isBool:
		return "bool"
	case len(completionValueHints(command, f.name)) > 0:
		return "enum"
	case completionDirFlags[f.name]:
		return "dir"
	case completionFileFlags[f.name]:
		return "file"
	default:
		return "value"
	}
}

// commandCompletion is one top-level command and, for commands that parse
// the shared flag set, the flags they accept.
type commandCompletion struct {
	name        string
	description string
	flags       []flagCompletion // nil when the command parses no flags
}

func (c commandCompletion) hasFlags() bool { return c.flags != nil }

// completionFileFlags and completionDirFlags name the flags whose value is
// a file or a directory, so the scripts can offer path completion for them
// and nothing (or an enumeration) for the rest.
var completionFileFlags = map[string]bool{
	"s": true, "snapshot": true, "o": true, "baseline": true,
	"aws": true, "azure": true, "azure-audit": true, "cloudtrail": true,
	"gcp": true, "terraform": true,
}

var completionDirFlags = map[string]bool{"dir": true, "iocs": true}

// completionValueHints returns the enumerated values for a flag of a
// command, or nil when the value is free-form. The lists mirror what the
// commands actually accept (see scan, hunt and runDemo in main.go).
func completionValueHints(command, name string) []string {
	switch name {
	case "fail-on":
		if command == "hunt" {
			return []string{"none", "low", "medium", "high"}
		}
		return []string{"none", "info", "low", "medium", "high", "critical"}
	case "format":
		switch command {
		case "scan", "check", "run":
			return []string{"md", "markdown", "json", "sarif", "html", "mermaid", "dot"}
		case "hunt", "rotate-plan", "reach":
			return []string{"md", "json"}
		case "demo":
			return []string{"md", "html"}
		}
	}
	return nil
}

// completionCommands is the command list the scripts are generated from.
// Commands parsed through newFlags get their flags from that FlagSet.
func completionCommands() []commandCompletion {
	defs := []struct {
		name        string
		description string
		withFlags   bool
	}{
		{"collect", "Read-only GitHub collection into a snapshot", true},
		{"import", "Add cloud exports to a snapshot", true},
		{"local", "Offline snapshot from workflows on disk", true},
		{"scan", "Reach graph and findings report", true},
		{"check", "Alias for scan", true},
		{"baseline", "Approve current reach as a baseline", true},
		{"reach", "Who can reach a secret, role, environment or repository", true},
		{"hunt", "Match versioned IOC packs against a snapshot", true},
		{"rotate-plan", "Ordered rotation runbook", true},
		{"run", "Collect or local, then import and scan in one step", true},
		{"demo", "Run the whole pipeline on a built-in fictional estate", true},
		{"completion", "Print a shell completion script", false},
		{"rules", "List analysis rules", false},
		{"version", "Print the wardmap version", false},
		{"help", "Show usage", false},
	}
	specs := make([]commandCompletion, 0, len(defs))
	for _, d := range defs {
		spec := commandCompletion{name: d.name, description: d.description}
		if d.withFlags {
			c := newFlags(d.name)
			c.fs.VisitAll(func(fl *flag.Flag) {
				f := flagCompletion{name: fl.Name, usage: cleanUsage(fl.Usage)}
				if bf, ok := fl.Value.(interface{ IsBoolFlag() bool }); ok {
					f.isBool = bf.IsBoolFlag()
				}
				if _, ok := fl.Value.(*multi); ok {
					f.repeatable = true
				}
				spec.flags = append(spec.flags, f)
			})
			sort.Slice(spec.flags, func(i, j int) bool { return spec.flags[i].name < spec.flags[j].name })
		}
		specs = append(specs, spec)
	}
	return specs
}

func cleanUsage(s string) string {
	// Drop backticks: flag.VisitAll usage for --terraform uses them to name
	// the value placeholder, which reads badly (and quotes badly) as a
	// completion description.
	return strings.TrimSpace(strings.ReplaceAll(s, "`", ""))
}

// commandGroup bundles commands whose generated flag specs are identical,
// so a script can offer one spec for "scan|check|run" instead of repeating
// it. Grouping falls apart automatically if flag sets ever diverge.
type commandGroup struct {
	commands []string
	spec     commandCompletion
}

func groupCompletionCommands(specs []commandCompletion) []commandGroup {
	var groups []commandGroup
	bySignature := map[string]int{}
	for _, spec := range specs {
		if !spec.hasFlags() {
			continue
		}
		var sig strings.Builder
		for _, f := range spec.flags {
			fmt.Fprintf(&sig, "%s\x00%s\x00%t\x00%t\x00%s;", f.name, f.usage, f.isBool, f.repeatable,
				strings.Join(completionValueHints(spec.name, f.name), ","))
		}
		if i, ok := bySignature[sig.String()]; ok {
			groups[i].commands = append(groups[i].commands, spec.name)
			continue
		}
		bySignature[sig.String()] = len(groups)
		groups = append(groups, commandGroup{commands: []string{spec.name}, spec: spec})
	}
	return groups
}

func commandNames(specs []commandCompletion) []string {
	names := make([]string, 0, len(specs))
	for _, s := range specs {
		names = append(names, s.name)
	}
	return names
}

func quoteBash(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func quoteFish(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `'`, `\'`)
	return "'" + s + "'"
}

func quotePowerShell(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

func runCompletion(args []string, stdout io.Writer, _ io.Writer) (int, error) {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help" || args[0] == "help") {
		if _, err := fmt.Fprint(stdout, completionUsage); err != nil {
			return 0, err
		}
		return 0, nil
	}
	if len(args) != 1 {
		return 2, errors.New("completion needs exactly one shell: bash, zsh, fish or powershell")
	}
	specs := completionCommands()
	switch args[0] {
	case "bash":
		if _, err := fmt.Fprint(stdout, bashCompletion(specs)); err != nil {
			return 0, err
		}
	case "zsh":
		if _, err := fmt.Fprint(stdout, zshCompletion(specs)); err != nil {
			return 0, err
		}
	case "fish":
		if _, err := fmt.Fprint(stdout, fishCompletion(specs)); err != nil {
			return 0, err
		}
	case "powershell":
		if _, err := fmt.Fprint(stdout, powershellCompletion(specs)); err != nil {
			return 0, err
		}
	default:
		return 2, fmt.Errorf("unknown shell %q (want bash, zsh, fish or powershell)", args[0])
	}
	return 0, nil
}

func bashCompletion(specs []commandCompletion) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# bash completion for wardmap.\n"+
		"# Generated by \"wardmap completion bash\". Source it with:\n"+
		"#   source <(wardmap completion bash)\n\n"+
		"_wardmap_shells=\"%s\"\n\n", strings.Join(completionShells, " "))
	b.WriteString(`_wardmap() {
    local cur prev cmd
    COMPREPLY=()
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]:-}"
    cmd=""
    if [[ "$COMP_CWORD" -ge 1 ]]; then
        cmd="${COMP_WORDS[1]}"
    fi

    if [[ "$cmd" == "completion" && "$COMP_CWORD" -eq 2 ]]; then
        # shellcheck disable=SC2207
        COMPREPLY=( $(compgen -W "$_wardmap_shells" -- "$cur") )
        return 0
    fi

    if [[ "$COMP_CWORD" -eq 1 ]]; then
        if [[ "$cur" == -* ]]; then
            # shellcheck disable=SC2207
            COMPREPLY=( $(compgen -W "-h --help" -- "$cur") )
        else
            # shellcheck disable=SC2207
            COMPREPLY=( $(compgen -W "`)
	fmt.Fprint(&b, strings.Join(commandNames(specs), " "))
	b.WriteString(`" -- "$cur") )
        fi
        return 0
    fi

    # Work out which flag, if any, is expecting a value. Bash splits
    # --flag=value at "=" (COMP_WORDBREAKS), so handle "--flag value",
    # "--flag=value" as one word, and the split form alike.
    local value_flag=""
    if [[ "$prev" == "=" && "$COMP_CWORD" -ge 3 ]]; then
        value_flag="${COMP_WORDS[COMP_CWORD-2]}"
    elif [[ "$cur" == "=" ]]; then
        value_flag="$prev"
    elif [[ "$cur" == *=* ]]; then
        value_flag="${cur%%=*}"
    else
        value_flag="$prev"
    fi
    local value_name="${value_flag#--}"
    if [[ "$value_name" == "$value_flag" && "$value_name" == -* ]]; then
        value_name="${value_name#-}"
    fi

    local value_kind="" value_words=""
    case "$cmd:$value_name" in
`)
	// Enumerated values first, then file and directory flags.
	for _, spec := range specs {
		if !spec.hasFlags() {
			continue
		}
		for _, f := range spec.flags {
			if hints := completionValueHints(spec.name, f.name); len(hints) > 0 {
				fmt.Fprintf(&b, "        \"%s:%s\") value_kind=\"enum\"; value_words=\"%s\" ;;\n",
					spec.name, f.name, strings.Join(hints, " "))
			}
		}
	}
	for _, kind := range []string{"file", "dir"} {
		for _, spec := range specs {
			if !spec.hasFlags() {
				continue
			}
			var patterns []string
			for _, f := range spec.flags {
				if f.kind(spec.name) == kind {
					patterns = append(patterns, fmt.Sprintf("\"%s:%s\"", spec.name, f.name))
				}
			}
			if len(patterns) > 0 {
				fmt.Fprintf(&b, "        %s) value_kind=\"%s\" ;;\n", strings.Join(patterns, "|"), kind)
			}
		}
	}
	b.WriteString(`    esac

    if [[ -n "$value_kind" ]]; then
        local value_cur="$cur"
        if [[ "$cur" == *=* && "$prev" != "=" ]]; then
            value_cur="${cur#*=}"
        fi
        # shellcheck disable=SC2207
        case "$value_kind" in
            enum) COMPREPLY=( $(compgen -W "$value_words" -- "$value_cur") ) ;;
            file)
                COMPREPLY=()
                local _f
                while IFS= read -r _f; do COMPREPLY+=("$_f"); done < <(compgen -f -- "$value_cur")
                ;;
            dir)
                COMPREPLY=()
                local _d
                while IFS= read -r _d; do COMPREPLY+=("$_d"); done < <(compgen -d -- "$value_cur")
                ;;
        esac
        if [[ "$cur" == *=* && "$cur" != "=" && "$prev" != "=" ]]; then
            local value_prefix="${cur%%=*}="
            local i
            for i in "${!COMPREPLY[@]}"; do
                COMPREPLY[i]="$value_prefix${COMPREPLY[i]}"
            done
        fi
        return 0
    fi

    if [[ "$cur" == -* ]]; then
        local -a wardmap_flags=()
        case "$cmd" in
`)
	for _, g := range groupCompletionCommands(specs) {
		forms := []string{"-h", "--help"}
		for _, f := range g.spec.flags {
			forms = append(forms, f.form())
		}
		fmt.Fprintf(&b, "            %s) wardmap_flags=(%s) ;;\n", strings.Join(g.commands, "|"), strings.Join(forms, " "))
	}
	b.WriteString(`        esac
        # shellcheck disable=SC2207
        COMPREPLY=( $(compgen -W "${wardmap_flags[*]}" -- "$cur") )
        return 0
    fi
    return 0
}

complete -F _wardmap wardmap
`)
	return b.String()
}

func zshCompletion(specs []commandCompletion) string {
	var b strings.Builder
	b.WriteString(`#compdef wardmap
# zsh completion for wardmap.
# Generated by "wardmap completion zsh". Install it as _wardmap in a
# directory on $fpath (see ` + "`wardmap completion zsh`" + ` in the README).

_wardmap() {
    local context state line
    typeset -A opt_args
    local ret=1

    _arguments -C \
        '(-h --help)'{-h,--help}'[show help]' \
        '1:command:->command' \
        '*::arg:->args' && ret=0

    case "$state" in
        (command)
            local -a commands
            commands=(
`)
	for _, spec := range specs {
		fmt.Fprintf(&b, "                %s\n", quoteBash(spec.name+":"+spec.description))
	}
	b.WriteString(`            )
            _describe 'command' commands && ret=0
            ;;
        (args)
            case "$line[1]" in
                (completion)
                    _arguments '1:shell:(` + strings.Join(completionShells, " ") + `)' && ret=0
                    ;;
`)
	for _, g := range groupCompletionCommands(specs) {
		speclist := []string{`'(-h --help)'{-h,--help}'[show help]'`}
		for _, f := range g.spec.flags {
			speclist = append(speclist, quoteBash(zshFlagSpec(g.spec.name, f)))
		}
		fmt.Fprintf(&b, "                (%s)\n                    _arguments \\\n", strings.Join(g.commands, "|"))
		for i, s := range speclist {
			sep := " \\\n"
			if i == len(speclist)-1 {
				sep = " && ret=0\n"
			}
			fmt.Fprintf(&b, "                        %s%s", s, sep)
		}
		b.WriteString("                    ;;\n")
	}
	b.WriteString(`            esac
            ;;
    esac
    return "$ret"
}

_wardmap "$@"
`)
	return b.String()
}

// zshFlagSpec renders one _arguments spec for a flag of a command.
func zshFlagSpec(command string, f flagCompletion) string {
	var s strings.Builder
	if f.repeatable {
		s.WriteString("*")
	}
	s.WriteString(f.form())
	if !f.isBool {
		// An "=" in the optspec lets _arguments complete the value in
		// "--flag=value" form as well as "--flag value".
		s.WriteString("=")
	}
	// _arguments ends the description at the first "]", so drop brackets
	// from it (the --azure usage contains "[APPID=]FILE").
	usage := strings.NewReplacer("[", "", "]", "").Replace(f.usage)
	s.WriteString("[" + usage + "]")
	if f.isBool {
		return s.String()
	}
	s.WriteString(":" + f.name + ":")
	switch f.kind(command) {
	case "enum":
		s.WriteString("(" + strings.Join(completionValueHints(command, f.name), " ") + ")")
	case "file":
		s.WriteString("_files")
	case "dir":
		s.WriteString("_files -/")
	}
	return s.String()
}

func fishCompletion(specs []commandCompletion) string {
	var b strings.Builder
	b.WriteString("# fish completion for wardmap.\n" +
		"# Generated by \"wardmap completion fish\". Install it as wardmap.fish in\n" +
		"# ~/.config/fish/completions/ (or another $fish_complete_path directory).\n\n")
	b.WriteString("complete -c wardmap -f\n")
	b.WriteString("complete -c wardmap -n '__fish_use_subcommand' -f -s h -l help -d 'show help'\n")
	for _, spec := range specs {
		fmt.Fprintf(&b, "complete -c wardmap -n '__fish_use_subcommand' -f -a %s -d %s\n",
			quoteFish(spec.name), quoteFish(spec.description))
	}
	for _, shell := range completionShells {
		fmt.Fprintf(&b, "complete -c wardmap -n '__fish_seen_subcommand_from completion' -f -a %s -d %s\n",
			quoteFish(shell), quoteFish(shell+" completion script"))
	}
	for _, g := range groupCompletionCommands(specs) {
		cond := quoteFish("__fish_use_subcommand")
		fmt.Fprintf(&b, "complete -c wardmap -n %s -f -s h -l help -d 'show help'\n", cond)
		for _, f := range g.spec.flags {
			var line strings.Builder
			fmt.Fprintf(&line, "complete -c wardmap -n %s", cond)
			if len(f.name) == 1 {
				fmt.Fprintf(&line, " -s %s", f.name)
			} else {
				fmt.Fprintf(&line, " -l %s", f.name)
			}
			fmt.Fprintf(&line, " -d %s", quoteFish(f.usage))
			switch f.kind(g.spec.name) {
			case "bool":
				line.WriteString(" -f")
			case "enum":
				fmt.Fprintf(&line, " -x -a %s", quoteFish(strings.Join(completionValueHints(g.spec.name, f.name), " ")))
			case "file":
				line.WriteString(" -r -F")
			case "dir":
				line.WriteString(" -r -f -a '(__fish_complete_directories)'")
			default: // value
				line.WriteString(" -x")
			}
			b.WriteString(line.String() + "\n")
		}
	}
	return b.String()
}

func powershellCompletion(specs []commandCompletion) string {
	var b strings.Builder
	b.WriteString("# PowerShell completion for wardmap.\n" +
		"# Generated by \"wardmap completion powershell\". Append it to your $PROFILE\n" +
		"# to keep it between sessions, or pipe it to Invoke-Expression for this one.\n\n" +
		"Register-ArgumentCompleter -CommandName 'wardmap' -ScriptBlock {\n" +
		"    param($wordToComplete, $commandAst, $cursorPosition)\n\n")

	names := commandNames(specs)
	quoted := make([]string, len(names))
	for i, n := range names {
		quoted[i] = quotePowerShell(n)
	}
	fmt.Fprintf(&b, "    $commandNames = @(%s)\n", strings.Join(quoted, ", "))
	b.WriteString("    $commandDescriptions = @{\n")
	for _, spec := range specs {
		fmt.Fprintf(&b, "        %s = %s\n", quotePowerShell(spec.name), quotePowerShell(spec.description))
	}
	b.WriteString("    }\n")
	quoted = quoted[:0]
	for _, s := range completionShells {
		quoted = append(quoted, quotePowerShell(s))
	}
	fmt.Fprintf(&b, "    $shellNames = @(%s)\n\n", strings.Join(quoted, ", "))

	b.WriteString("    $flagGroups = @(\n")
	for _, g := range groupCompletionCommands(specs) {
		cmds := make([]string, len(g.commands))
		for i, c := range g.commands {
			cmds[i] = quotePowerShell(c)
		}
		fmt.Fprintf(&b, "        @{\n            Commands = @(%s)\n            Flags = @(\n", strings.Join(cmds, ", "))
		writePSFlag := func(name, desc string, takesValue bool, kind string) {
			fmt.Fprintf(&b, "                @{ Name = %s; Description = %s; TakesValue = $%t; Kind = %s }\n",
				quotePowerShell(name), quotePowerShell(desc), takesValue, quotePowerShell(kind))
		}
		writePSFlag("-h", "show help", false, "bool")
		writePSFlag("--help", "show help", false, "bool")
		for _, f := range g.spec.flags {
			writePSFlag(f.form(), f.usage, !f.isBool, f.kind(g.spec.name))
		}
		b.WriteString("            )\n        }\n")
	}
	b.WriteString("    )\n\n")

	b.WriteString(`    $newResult = {
        param($Text, $ListItemText, $Type, $ToolTip)
        [System.Management.Automation.CompletionResult]::new($Text, $ListItemText, $Type, $ToolTip)
    }

    $wordStart = $cursorPosition - $wordToComplete.Length
    $prior = @()
    foreach ($element in $commandAst.CommandElements) {
        if ($element.Extent.EndOffset -le $wordStart) {
            $prior += $element.Extent.Text
        }
    }

    if ($prior.Count -le 1) {
        if ($wordToComplete -like '-*') {
            @('-h', '--help') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                & $newResult $_ $_ 'ParameterName' 'show help'
            }
        } else {
            $commandNames | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                & $newResult $_ $_ 'ParameterValue' $commandDescriptions[$_]
            }
        }
        return
    }

    $command = $prior[1]

    if ($command -eq 'completion') {
        if ($prior.Count -eq 2 -and $wordToComplete -notlike '-*') {
            $shellNames | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                & $newResult $_ $_ 'ParameterValue' "$_ completion script"
            }
        }
        elseif ($wordToComplete -like '-*') {
            @('-h', '--help') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                & $newResult $_ $_ 'ParameterName' 'show help'
            }
        }
        return
    }

    $group = $null
    foreach ($candidate in $flagGroups) {
        if ($candidate.Commands -contains $command) {
            $group = $candidate
            break
        }
    }
    if ($null -eq $group) {
        return
    }

    $flagPrefix = ''
    $valueWord = $wordToComplete
    if ($wordToComplete -like '*=*') {
        $equalsIndex = $wordToComplete.IndexOf('=')
        $flagPrefix = $wordToComplete.Substring(0, $equalsIndex + 1)
        $valueWord = $wordToComplete.Substring($equalsIndex + 1)
    }

    $valueFlagName = $null
    if ($flagPrefix -ne '') {
        $valueFlagName = $flagPrefix.TrimEnd('=').TrimStart('-')
    }
    elseif ($wordToComplete -notlike '-*' -and $prior.Count -ge 3) {
        $lastPrior = $prior[-1]
        if ($lastPrior -like '-*') {
            $valueFlagName = $lastPrior.TrimStart('-')
        }
    }

    if ($null -ne $valueFlagName) {
        $entry = $group.Flags | Where-Object { $_.Name.TrimStart('-') -eq $valueFlagName -and $_.TakesValue } | Select-Object -First 1
        if ($null -ne $entry) {
            $hints = @(switch ("${command}:$valueFlagName") {
`)
	for _, spec := range specs {
		if !spec.hasFlags() {
			continue
		}
		for _, f := range spec.flags {
			if hints := completionValueHints(spec.name, f.name); len(hints) > 0 {
				vals := make([]string, len(hints))
				for i, v := range hints {
					vals[i] = quotePowerShell(v)
				}
				fmt.Fprintf(&b, "                %s { @(%s) }\n", quotePowerShell(spec.name+":"+f.name), strings.Join(vals, ", "))
			}
		}
	}
	b.WriteString(`                default { @() }
            })
            if ($hints.Count -gt 0) {
                $hints | Where-Object { $_ -like "$valueWord*" } | ForEach-Object {
                    & $newResult ($flagPrefix + $_) $_ 'ParameterValue' $_
                }
                return
            }
            if ($entry.Kind -eq 'file') {
                Get-ChildItem -Path "$valueWord*" -ErrorAction SilentlyContinue | Sort-Object Name | ForEach-Object {
                    $full = $_.FullName
                    & $newResult ($flagPrefix + $full) $_.Name 'ParameterValue' $full
                }
                return
            }
            if ($entry.Kind -eq 'dir') {
                Get-ChildItem -Directory -Path "$valueWord*" -ErrorAction SilentlyContinue | Sort-Object Name | ForEach-Object {
                    $full = $_.FullName
                    & $newResult ($flagPrefix + $full) $_.Name 'ParameterValue' $full
                }
                return
            }
            return
        }
    }

    if ($wordToComplete -like '-*') {
        $group.Flags | Where-Object { $_.Name -like "$wordToComplete*" } | ForEach-Object {
            $text = $_.Name
            if ($_.TakesValue) {
                $text += '='
            }
            & $newResult $text $_.Name 'ParameterName' $_.Description
        }
    }
}
`)
	return b.String()
}
