# SOC & SIEM | Morning shift

Two people signed in after three failed attempts. One had just called the service desk. The other received an endpoint alert 100 seconds after signing in. **Which case would you pick up first, and what would you ask before closing either one?**

[Inspect the raw shift](events.csv) · [Read the correlation rules](monitor.py) · [Review the tests](test_monitor.py)

This offline Python lab reconstructs a timeline from fictional identity, helpdesk and endpoint events. It uses a small normalized CSV format. No agent, credentials or SIEM subscription required.

## Replay the evidence

Download and extract the repository. Open a terminal in the folder with `monitor.py`. Use Python 3.10 or later. On Windows, substitute `py` for `python` if needed.

```sh
python monitor.py
python monitor.py --json > review.json
python -m unittest -v
```

The sample contains 14 rows. E10 arrived twice and E08 arrived late with a different UTC offset. The replay keeps 13 unique events and produces three cases. The JSON file retains all 13 events, including those that triggered no rule.

## Analyst queue

| Priority | User and device | Evidence in UTC | Decision |
| --- | --- | --- | --- |
| High | noor / WS-17 | E02, E04, E08, E09, E10 | Escalate for review. The file was blocked. Execution and account compromise remain unconfirmed. |
| Medium | elin / WS-04 | E01, E03, E05, E06, E07 | Verify ticket HD-218 and confirm the sign-in with the user through a known contact channel. |
| Medium | alex / WS-21 | E13 | Review the quarantine outcome separately. No matching identity sequence appears in this sample. |

Kim's isolated failure followed by a successful sign-in remains in the timeline without creating a case.

### Shift handover in Swedish

> **WS-17 · Öppet ärende**  
> Tre misslyckade inloggningar följdes av en lyckad kl. 07.04.30 UTC. Kl. 07.06.10 blockerade klientskyddet en fil i samma session, S72. E10 förekommer två gånger i underlaget och räknas en gång. Be andra linjen kontrollera om användaren känner igen inloggningen och om det finns spår av filkörning. Spara händelserna E02, E04, E08, E09 och E10 för fortsatt utredning.

## How the rules work

- **AUTH** groups failures by user and device. A success with at least three failures in the preceding five minutes opens a case. Each success clears that pair's history. A reset is context for review.
- **AUTH+EDR** raises the case to High if an endpoint alert matches user, device and session within ten minutes of that success.
- **EDR** keeps unmatched endpoint alerts visible as separate cases. Both time windows include their endpoints.

These thresholds are exercise settings. High indicates review priority, not a confirmed incident. Session IDs are assumed to be normalized across sources. The replay processes a finite file in memory and preserves input order for equal timestamps. It does not collect live telemetry or take action on devices.

## Try a different explanation

Copy `events.csv` to `alternate.csv`. Change the session on **both** E10 rows from S72 to S99. Run `python monitor.py alternate.csv`.

Expect four Medium cases. The sign-in and endpoint evidence now belong to separate sessions. Changing only one duplicate triggers a conflicting ID error instead. This prevents silently choosing one of two inconsistent records.
