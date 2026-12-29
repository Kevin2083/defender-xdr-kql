# Umber Finch: local evidence check

Read-only PowerShell check for traces of Claude Desktop's "Umber Finch" device check, which Anthropic ran on some personal accounts from December 15 to 27, 2026 and has since switched off.

## Run it

```powershell
# Current user
.\Get-UmberFinchEvidence.ps1

# Every profile on the machine (elevated)
.\Get-UmberFinchEvidence.ps1 -AllUsers | Export-Csv .\umber-finch.csv -NoTypeInformation
```

No network calls, no downloads, no changes to anything it inspects. It prints paths and timestamps, never record contents. Don't post the JSON files publicly: they can hold keys and an account hash.

## Reading the result

| Signal | Evidence | What it means |
|---|---|---|
| 0 | Affected build installed | Exposure only. Most accounts were never in the test. |
| 1 | `umber-finch.json` | The check started. Not proof that anything was collected. |
| 2 | `[umber-finch] worker forked` in logs, or `umber-finch-2.json` (macOS) | The server unlocked the module. |
| 3 | `umber-finch-3.json` | The server accepted a report. |

## Fleet-wide hunt with sensor health

[`UmberFinch-SensorHealth.kql`](UmberFinch-SensorHealth.kql) runs in Defender XDR Advanced Hunting and returns one row per device, so a dead sensor doesn't pass for a clean result. Suggested by a commenter on LinkedIn.

| Verdict | Meaning |
|---|---|
| 1 - EVIDENCE FOUND | An Umber Finch record file was seen |
| 2 - AFFECTED BUILD RAN | Exposure only |
| 3 - UNKNOWN (sensor never healthy) | No hits, but nothing was watching |
| 4 - UNKNOWN (sensor had gaps) | No hits, with at least one unhealthy day |
| 5 - No evidence | No hits and no unhealthy days recorded. Check `NoDataDays` before trusting it. |

Covers December 15 to 27, 2026 (UTC). Schema validated, not yet run against live telemetry.

## Limits

- New script, not yet widely tested. Read it before you run it, and open an issue if something breaks.
- No evidence is not proof it never ran. Logs rotate, and record 3 is not always written.
- None of this shows what a report contained.
- The meaning of each record comes from independent reading of the macOS app code, not from Anthropic. The exception is record 1, which Anthropic has addressed directly.
- The affected build list is from the same independent research: 19.28495.x, 19.39161.0-7, 19.56994.x, 20.3155.0-1, 20.5529.0.

## Fixed builds

Stable 20.3155.2, latest 20.9373.0, staggered 19.39161.8, per Anthropic. Compare within your release channel.

## Sources

- [Anthropic: Removing a fraud prevention test from Claude](https://support.claude.com/en/articles/19289096-removing-a-fraud-prevention-test-from-claude)
- [LayoutXML: Umber-Finch-check](https://github.com/LayoutXML/Umber-Finch-check)
- [Symbolic Software: Umber Finch analysis](https://symbolic.software/blog/2026-12-29-umber-finch/)
- [LiteLoaderCC: claude-risk-control-report](https://github.com/LiteLoaderCC/claude-risk-control-report)
