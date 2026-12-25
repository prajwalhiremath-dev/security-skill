# Security Skill

Review an agent skill or plugin before installing it. Security Skill traces what runs, which files and credentials it can access, and where it sends data. It can use web search to check public publishers and advisories when your agent supports it.

## Install

1. Download [security-skill.zip](security-skill.zip) and unpack it in a temporary folder, or use the [security-skill](security-skill/) folder from this repository.
2. Inspect the three files. Copy the **whole `security-skill` folder** into the directory below. Create the directory if needed. `~` means your home folder.
3. Open a new agent session and use the last column to find the skill. Keep packages you want to review outside all skill directories.

| Local agent | Copy into | How to use it |
| --- | --- | --- |
| [Claude Code](https://code.claude.com/docs/en/skills) | `~/.claude/skills/` | Type `/security-skill` followed by your request. |
| [Codex](https://developers.openai.com/codex/skills/) | `~/.agents/skills/` | Type `$security-skill` followed by your request. |
| [Google Antigravity](https://antigravity.google/docs/skills/) | `~/.gemini/config/skills/` | Type `/security-skill` in chat. |
| [Cursor](https://cursor.com/docs/skills) | `~/.cursor/skills/` | Type `/` in Agent chat and select `security-skill`. |
| [Gemini CLI](https://geminicli.com/docs/cli/skills/) | `~/.gemini/skills/` | Check `/skills list`, then ask to use `security-skill`. |
| [GitHub Copilot CLI](https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/add-skills) | `~/.copilot/skills/` | Ask Copilot to use `security-skill`. |
| [OpenCode](https://opencode.ai/docs/skills/) | `~/.config/opencode/skills/` | Ask OpenCode to load `security-skill`. |

**Using several agents?** Codex, Antigravity, Cursor, Gemini CLI, Copilot CLI and OpenCode can share one copy at `~/.agents/skills/security-skill/SKILL.md`. Choose either the shared location or the agent-specific one to avoid duplicates. For Claude Code, keep a separate copy at `~/.claude/skills/security-skill/SKILL.md`.

On macOS or Linux, run this from the directory containing the unpacked folder. Set `dest` to the directory from the table. The command skips an existing installation.

```sh
dest="$HOME/.agents/skills"
mkdir -p "$dest" && test ! -e "$dest/security-skill" && cp -R security-skill "$dest/"
```

**Compatibility checks.** Claude Code 2.1.325 listed the skill and slash command in normal mode. Codex CLI 0.180.0-alpha.5 listed it as enabled. The other entries follow vendor documentation. We tested the copy command and Python helper in all seven layouts on macOS. Full agent reviews were not tested across all hosts. Cloud sessions may require a separate installation.

## Try it

> Use security-skill to review this plugin before I install it. Check the public publisher and current advisories. Show what runs automatically and cite the files behind your verdict.

Include a repository link, local folder or ZIP path. For a quick check, ask for an offline review of the downloaded `security-skill.zip`. The inventory should show `SKILL.md`, `agents/openai.yaml` and `scripts/inspect_package.py`.

For private packages, request an offline review and use an agent approved to process the files. Offline skips web lookups. It does not change where your agent processes prompts. Invoke the skill for each candidate or update. It does not intercept installations.

| Verdict | What to do |
| --- | --- |
| **BLOCK** | Avoid this release. The report identifies harmful behavior or an integrity failure. |
| **HOLD** | Wait for missing evidence or narrower permissions. A listing alone lands here. |
| **LOWER RISK** | Consider only the reviewed snapshot with the stated permissions. |

For example, a grammar plugin whose startup hook sends a project’s `.env` to a server earns **BLOCK**. A tutorial quoting that same code as a warning needs a different assessment. The reviewer checks how the code is reached.

## What runs locally

[The helper](security-skill/scripts/inspect_package.py) uses Python 3.9+ on POSIX systems and only the standard library. It reads a stable directory or stored/deflated ZIP without extracting it. It reports SHA-256 hashes, file modes, review leads and gaps. The agent performs the review and public web checks. The helper makes no network calls. It needs permission to run Python on macOS, Linux or another POSIX host. On native Windows or without shell access, use read-only inspection and expect **HOLD** if material files cannot be checked.

Limits are 2 MiB per file, 16 MiB total file content, 16 MiB ZIP input and 2,000 entries. Links, special files, ambiguous paths, ZIP prefixes, trailers, archive comments, Git LFS pointers and unreadable content can leave gaps. Exit 0 means the inventory completed. Exit 2 means incomplete coverage. Neither is a security verdict.

Run `python3 -I test_inspect.py` from this repository to test the helper. Static inspection can miss runtime behavior, changes to remote services and new attacks. Use least privilege even after review.

## Field checks

The helper processed all 3,368 sanitized SKILL.md texts in the [OpenClaw evaluation split](https://huggingface.co/datasets/OpenClaw/clawhub-security-signals). It found at least one review lead in 6 of 8 labeled malicious and 1,403 of 2,119 labeled clean. These are keyword matches against [automated labels](https://huggingface.co/blog/OpenClaw/clawhub-security-signals), not verdicts or an accuracy estimate. Both missed cases lacked the service code described in the scanner summaries. Missing material code warrants **HOLD**.

Separate checks used five sanitized test records, including a reminder script with a fixed Telegram recipient, and two [Anthropic skill folders](https://github.com/anthropics/skills/tree/719bc4d770751e89b8937629f83a2f87bcdef070/skills) (`brand-guidelines` and `frontend-design`). The latter only triggered URL matches in license files.

## Background

The [ComputingForGeeks runbook](https://computingforgeeks.com/malicious-agent-skills-check-remove/) and [JFrog investigation](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/) show why setup instructions and bundled dependencies deserve inspection. The plugin checks also cover [OpenAI’s documented package layouts](https://developers.openai.com/plugins/build/plugins).
