# Skarn for Cursor

This Cursor plugin carries the `skarn-audit` skill, the pre-execution guard hooks in audit mode, and a declaration for the local `skarn` MCP server. The recall skill is not part of this plugin. The plugin carries no binary and no detection engine; every part of it calls `skarn` from your PATH.

The vendor renamed the editor on November 30, 2026: it is now Grok Build (formerly Cursor). This page says Cursor, the name that the Cursor Marketplace and the `~/.cursor` paths still carry.

## Install

Install the `skarn` binary first:

```sh
brew install skarn-security/tap/skarn
```

Or run `npm install -g @skarn-security/skarn`, or put the release download from https://github.com/skarn-security/skarn-dist/releases/latest on your PATH. Confirm it with `skarn --version`.

Clone the plugin where Cursor reads local plugins:

```sh
mkdir -p ~/.cursor/plugins/local
git clone https://github.com/skarn-security/cursor-plugin ~/.cursor/plugins/local/skarn
```

To install from a checkout you already have, copy it there with `cp -R`. A symlink does not load, because Cursor rejects a local plugin whose symlink target lies outside `~/.cursor/plugins/local`.

Then run `Developer: Reload Window`. Settings > Tools & MCPs lists `skarn` under Plugin MCP Servers with `4 tools enabled`. Cursor starts plugin MCP servers only while you are signed in to a Cursor account.

To wire the guard hooks without the plugin, run `skarn setup --agent cursor`. It merges the hook into `~/.cursor/hooks.json` without touching other hooks, backs the file up first, and ends with the guard self-test. `--scope project` writes `<repo>/.cursor/hooks.json` instead, and `--print` shows the config without writing it. Cursor reloads `hooks.json` on save, so this route needs no reload.

## Local MCP server

The plugin's `mcp.json` declares one stdio server:

```json
{
  "mcpServers": {
    "skarn": {
      "command": "skarn",
      "args": ["mcp"]
    }
  }
}
```

It runs on your machine, makes no network call, and exposes four read-only tools: `scan_sessions` (findings from past sessions), `vet_configs` (findings on your assistant configuration), `list_sessions` and `session_stats` (metadata and aggregates, never message content). Masking covers detected credential values only: `vet_configs` findings quote excerpts of your hook commands and MCP server definitions, and file paths, session ids, timestamps, and a Compliance API export's user and workspace ids come back unmasked.

Without the binary, a pinned launcher works:

```json
{
  "mcpServers": {
    "skarn": {
      "command": "npx",
      "args": ["-y", "@skarn-security/skarn@0.39.0", "mcp"]
    }
  }
}
```

npx downloads the package on the first start, so that start is slower and needs network access. Keep the version pinned; `skarn vet` reports the unpinned form as `vet-mcp-unpinned`, and a credential written as a literal into a server's `env` or `headers` block as `vet-mcp-plaintext-credential`.

## Guard hooks

`hooks/hooks.json` runs `skarn guard --agent cursor` before five Cursor events, in audit mode, which logs the would-be verdict and changes nothing:

- `beforeSubmitPrompt` scans the prompt text. Under enforce, a prompt carrying a credential is blocked before it leaves the machine, and the user sees the redacted reason and can edit and resubmit.
- `beforeShellExecution` and `beforeMCPExecution` return deny or ask, and Cursor prompts the user on ask.
- `beforeReadFile` runs with `--strict` and returns deny only, for credential-file reconnaissance. It fires on every file read; if the overhead shows, remove that entry.
- `preToolUse`, with the matcher `Write|Delete`, judges Cursor's own file writes, edits and deletes, and returns deny only, because Cursor does not enforce ask on this event: a would-be ask is a deny there. Cursor sends every edit as a `Write` of the whole file after the edit, so a credential already in a file is judged again on each edit, and in enforce the edit is blocked until that value is accepted with `skarn guard accept`. Every other tool on this event is allowed without a scan: the events above judge shell, read and MCP calls, and no wired event judges Grep, Task or any other tool.

Deny means the action leaks a secret into an exfiltration channel, installs a likely malicious or typosquatted package, completes a multi-phase attack chain, removes, downgrades or silences the skarn hook through a shell command or a file write or delete in a way the hook file proves, or trips a critical rule. Ask means a secret is present with no exfiltration channel in the call, or a high-severity finding fires. Allow emits nothing.

In enforce, an unparseable event exits 2 (Cursor's hard block) and a tool input the guard cannot fully classify asks, or denies under `--strict`, except on `preToolUse`, where it denies; the guard log records the policy verdict, ask, or deny under `--strict`, for both, including the exit-2 case. An out-of-scope action allows, and a scan-infrastructure failure allows unless a licensed enforce runs `--strict`. A shell command, or a Cursor file write or delete, that removes, downgrades or silences the skarn hook (`agent-hook-removal`) is denied in enforce when the hook file the guard reads proves the change. Any other edit of the hook, and a change the guard cannot prove, is answered like a call the guard cannot classify, which on `preToolUse` is a deny. A `Delete` of a directory or a link above a hook file is denied in enforce as well. An event over 4 MiB, such as a write of a file near that size, exits 2 in enforce, because the shipped hooks pin `--agent cursor`. A shell command that names a credential file and runs a program whose name is computed at run time (`unresolved-program-exfiltration`) is answered like a call the guard cannot classify.

The hooks run on macOS and Linux only. Each `command` carries a POSIX `VAR=value cmd` prefix that neither PowerShell nor `cmd.exe` accepts, so on native Windows all five entries fail before `skarn guard` starts, and Cursor lets the action through unscanned. `skarn setup --agent cursor` still writes them there and prints one warning line that says so, and `skarn doctor` reports no hook wired. The setup self-test does not exercise that path, so its pass does not mean the hook runs. The MCP server and the skill work on every platform; for a guard on native Windows, use the Codex CLI plugin at https://github.com/skarn-security/agent-guard. Each action is evaluated on its own, with no chain state across actions.

Every event this host fires, and how each one blocks: run `man skarn-guard`, or read https://getskarn.com/manual/.

## Audit first, then enforce

Each flagged action appends one redacted JSONL record to `~/.cache/skarn/guard-cursor-audit.jsonl`; a clean action leaves no record. Review a real window before enforcing:

```sh
skarn guard report --agent cursor --window 30d
```

The report prints a flip command once the window spans at least five days with zero denies. A deny whose top finding carries a secret shows that finding's fingerprint. If the finding is a false positive, accept it, and that finding stops being flagged on the identical call:

```sh
skarn guard accept <fingerprint> --reason 'internal test credential'
```

To enforce a plugin install, change `--guard-mode audit` to `--guard-mode enforce` on all five entries in `~/.cursor/plugins/local/skarn/hooks/hooks.json`, then run `Developer: Reload Window`. The flip command the report prints, `skarn setup --update --agent cursor --mode enforce`, upgrades only the `skarn guard` hooks in `~/.cursor/hooks.json`; on a plugin install it finds no skarn entries there and changes nothing. For a project's `.cursor/hooks.json`, run `skarn setup --update --agent cursor --scope project --mode enforce` in that project. Enforcement runs on any paid tier. Without one the guard stays in audit, and because Cursor's blocking events have no non-deciding channel, it stays silent apart from the audit log.

## Troubleshooting

If the `skarn` row reads `Error - Show Output`, open Show Output. The last error line in the `MCP: plugin-skarn-skarn` panel names the case:

- `spawn skarn ENOENT`: the binary is not on the PATH Cursor resolved from your login shell. Run `skarn --version` in a terminal; if it works there, put the absolute path in `command`.
- `error: unknown command 'mcp'`: the binary predates the MCP server. Upgrade skarn.
- `[unauthenticated] Error`: you are signed out of Cursor, which stops every plugin MCP server. Sign in.

If the hooks do not fire, confirm the plugin is loaded and that `skarn --version` works. A missing binary fails open on Cursor's side, so it shows as silence.

## License, privacy, and support

This repository is MIT licensed and carries configuration only; see LICENSE. The `skarn` binary is a separate, closed-source download under the Skarn End User License Agreement at https://getskarn.com/terms/, which running it accepts. What it reads and what stays on your machine: https://getskarn.com/privacy/. Support: hello@getskarn.com. Vulnerability reports: security@getskarn.com; see SECURITY.md.
