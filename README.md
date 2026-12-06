# logtriage

`logtriage` turns messy log files into a clear, time-ordered list of what happened.

## What it does

Computers keep a diary of what happens on them. Every time someone signs in, runs an admin command, or visits a web page, the system writes a line in a file called a **log**.

Different programs write their logs in different formats. Reading them one by one is slow and confusing. `logtriage` reads those separate files, turns each line into one standard **event**, puts everything in time order, and lets you filter for the lines that matter during **triage** (your first quick review of what happened).

## Who it is for, and what it is not

`logtriage` is built for learning and practicing log review with lab or training files. It is useful for students, trainees, and managers who want to see how security analysts read activity records.

It is **not** a live security monitoring system. It does not watch your computer in real time, it does not block attacks, and it never connects to the internet or any network.

## Quick start

Follow these steps to set up `logtriage` on your computer and run it on the included practice files. You will type commands into a **terminal** (the text window where you give your computer typed instructions).

1. **Open a terminal and move into the project folder.**
   On macOS, open the **Terminal** app. On Windows, open **PowerShell** or **Command Prompt**. Move into the folder where you downloaded this project (replace the example path with your actual folder):

   ```bash
   cd path/to/LogTriage
   ```

   You should see: your prompt changes to end with `LogTriage`.

2. **Create a private Python workspace (virtual environment).**
   A virtual environment keeps this tool's files separate from the rest of your computer. Run the command for your system:

   macOS and Linux:
   ```bash
   python3 -m venv .venv
   ```

   Windows (PowerShell or Command Prompt):
   ```powershell
   python -m venv .venv
   ```

   You should see: no error message, and a new hidden `.venv` folder appears inside `LogTriage`.

3. **Turn on (activate) the virtual environment.**

   macOS and Linux:
   ```bash
   source .venv/bin/activate
   ```

   Windows PowerShell:
   ```powershell
   .venv\Scripts\Activate.ps1
   ```

   Windows Command Prompt:
   ```cmd
   .venv\Scripts\activate.bat
   ```

   You should see: `(.venv)` appears at the start of your command line.

4. **Install `logtriage` and its required libraries.**
   Run this command inside the activated virtual environment:

   ```bash
   pip install -e .
   ```

   You should see: lines showing `PyYAML` and `logtriage` being installed, ending with `Successfully installed logtriage-0.1.0`.

5. **Run your first log review.**
   Ask `logtriage` to show all failed logins in the sample authentication file:

   ```bash
   python -m logtriage data/raw/auth_sample.csv --failed-logins
   ```

   You should see:

   ```text
   TIMESTAMP            | USER  | IP            | ACTION | STATUS  | SOURCE                   | LINE | MESSAGE                               
   ---------------------+-------+---------------+--------+---------+--------------------------+------+---------------------------------------
   2026-01-12 09:04:50Z | bob   | 198.51.100.42 | login  | failure | data/raw/auth_sample.csv | 3    | Invalid password attempt 1            
   2026-01-12 09:04:50Z | bob   | 198.51.100.42 | login  | failure | data/raw/auth_sample.csv | 4    | Invalid password attempt 2            
   2026-01-12 14:22:08Z | dana  | 203.0.113.77  | login  | failure | data/raw/auth_sample.csv | 8    | Account locked after repeated failures
   2026-01-12 14:22:08Z | admin | 203.0.113.77  | login  | failure | data/raw/auth_sample.csv | 9    | Unknown SSH public key                
   2026-01-12 17:58:10Z | eve   | 192.0.2.88    | login  | failure | data/raw/auth_sample.csv | 11   | Expired MFA token                     
   2026-01-12 22:40:05Z | admin | 198.51.100.99 | login  | failure | data/raw/auth_sample.csv | 13   | Brute force SSH attempt blocked       
   2026-01-17 14:10:25Z | frank | 203.0.113.19  | login  | failure | data/raw/auth_sample.csv | 16   | Weekend VPN login denied              
   ```

If something goes wrong, check the [Troubleshooting](#troubleshooting) table below.

## Words you will see

| Term | Plain meaning |
| --- | --- |
| Log | A file where a computer program records what happened and when. |
| Event | One single action taken from a log, cleaned up into standard fields. |
| SOC | Security Operations Center, a team that reviews security alerts and logs. |
| Triage | A fast first check to decide what needs closer attention. |
| Timeline | A list of events sorted in exact order from earliest to latest. |
| Timestamp | The date and time when an event happened. |
| UTC | Coordinated Universal Time, one shared clock so logs from anywhere line up. |
| IP address | A numeric label (like `203.0.113.77`) that identifies a device on a network. |
| Internal and external IP | An internal IP belongs to your private office or lab network; an external IP comes from outside it. |
| Failed login | An attempt to sign in that was rejected because of a bad password, key, or token. |
| Off-hours | Activity that happened outside normal work hours (before 08:00, after 18:00, or on weekends). |
| CSV | Comma-Separated Values, a plain-text table format that spreadsheet apps can open. |
| JSON | A structured text format that stores labeled data inside curly braces `{}`. |
| Exit code | A small number a command returns when it finishes to tell you whether it succeeded (`0`) or hit a problem. |

## Commands

Every command starts with `python -m logtriage`, followed by one or more log file paths, and optional flags that filter or group the output.

### Show me only the failed logins

```bash
python -m logtriage data/raw/auth_sample.csv --failed-logins
```

You should see:

```text
TIMESTAMP            | USER  | IP            | ACTION | STATUS  | SOURCE                   | LINE | MESSAGE                               
---------------------+-------+---------------+--------+---------+--------------------------+------+---------------------------------------
2026-01-12 09:04:50Z | bob   | 198.51.100.42 | login  | failure | data/raw/auth_sample.csv | 3    | Invalid password attempt 1            
2026-01-12 09:04:50Z | bob   | 198.51.100.42 | login  | failure | data/raw/auth_sample.csv | 4    | Invalid password attempt 2            
2026-01-12 14:22:08Z | dana  | 203.0.113.77  | login  | failure | data/raw/auth_sample.csv | 8    | Account locked after repeated failures
2026-01-12 14:22:08Z | admin | 203.0.113.77  | login  | failure | data/raw/auth_sample.csv | 9    | Unknown SSH public key                
2026-01-12 17:58:10Z | eve   | 192.0.2.88    | login  | failure | data/raw/auth_sample.csv | 11   | Expired MFA token                     
2026-01-12 22:40:05Z | admin | 198.51.100.99 | login  | failure | data/raw/auth_sample.csv | 13   | Brute force SSH attempt blocked       
2026-01-17 14:10:25Z | frank | 203.0.113.19  | login  | failure | data/raw/auth_sample.csv | 16   | Weekend VPN login denied              
```

Notice that only rows where `ACTION` is `login` and `STATUS` is `failure` appear, sorted by time.

### Show me all events in time order

```bash
python -m logtriage data/raw/auth_sample.csv --sort timestamp
```

You should see:

```text
TIMESTAMP            | USER       | IP            | ACTION          | STATUS  | SOURCE                   | LINE | MESSAGE                               
---------------------+------------+---------------+-----------------+---------+--------------------------+------+---------------------------------------
2026-01-12 09:04:50Z | bob        | 198.51.100.42 | login           | failure | data/raw/auth_sample.csv | 3    | Invalid password attempt 1            
2026-01-12 09:04:50Z | bob        | 198.51.100.42 | login           | failure | data/raw/auth_sample.csv | 4    | Invalid password attempt 2            
2026-01-12 09:05:12Z | alice      | 10.0.1.15     | login           | success | data/raw/auth_sample.csv | 2    | SSH key authentication accepted       
2026-01-12 09:12:03Z | bob        | 198.51.100.42 | login           | success | data/raw/auth_sample.csv | 5    | VPN login succeeded after retry       
2026-01-12 10:30:00Z | charlie    | 10.0.1.22     | sudo            | success | data/raw/auth_sample.csv | 6    | Executed apt update                   
2026-01-12 11:45:19Z | svc_backup | 172.16.5.10   | login           | success | data/raw/auth_sample.csv | 7    | Automated backup session started      
2026-01-12 14:22:08Z | dana       | 203.0.113.77  | login           | failure | data/raw/auth_sample.csv | 8    | Account locked after repeated failures
2026-01-12 14:22:08Z | admin      | 203.0.113.77  | login           | failure | data/raw/auth_sample.csv | 9    | Unknown SSH public key                
2026-01-12 16:05:44Z | alice      | 10.0.1.15     | password_change | success | data/raw/auth_sample.csv | 10   | Self-service password updated         
2026-01-12 17:58:10Z | eve        | 192.0.2.88    | login           | failure | data/raw/auth_sample.csv | 11   | Expired MFA token                     
2026-01-12 19:15:33Z | frank      | 10.0.2.40     | login           | success | data/raw/auth_sample.csv | 12   | After-hours maintenance login         
2026-01-12 22:40:05Z | admin      | 198.51.100.99 | login           | failure | data/raw/auth_sample.csv | 13   | Brute force SSH attempt blocked       
2026-01-13 06:30:11Z | grace      | 192.168.1.50  | login           | success | data/raw/auth_sample.csv | 14   | Early shift console login             
2026-01-13 08:15:00Z | alice      | 10.0.1.15     | logout          | success | data/raw/auth_sample.csv | 15   | Closed interactive session            
2026-01-17 14:10:25Z | frank      | 203.0.113.19  | login           | failure | data/raw/auth_sample.csv | 16   | Weekend VPN login denied              
2026-01-18 11:02:49Z | svc_deploy | 172.16.5.12   | login           | success | data/raw/auth_sample.csv | 17   | Weekend scheduled deployment          
```

Notice that line 3 and line 4 (`09:04:50Z`) appear before line 2 (`09:05:12Z`) because the raw file was not in time order.

### Which IP addresses were most active or had the most failures?

```bash
python -m logtriage data/raw/auth_sample.csv --group-by ip
```

You should see:

```text
IP            | INTERNAL | TOTAL | FAILED | FAILED_LOGINS | USERS       | FIRST_SEEN           | LAST_SEEN           
--------------+----------+-------+--------+---------------+-------------+----------------------+---------------------
198.51.100.42 | no       | 3     | 2      | 2             | bob         | 2026-01-12 09:04:50Z | 2026-01-12 09:12:03Z
203.0.113.77  | no       | 2     | 2      | 2             | admin, dana | 2026-01-12 14:22:08Z | 2026-01-12 14:22:08Z
192.0.2.88    | no       | 1     | 1      | 1             | eve         | 2026-01-12 17:58:10Z | 2026-01-12 17:58:10Z
198.51.100.99 | no       | 1     | 1      | 1             | admin       | 2026-01-12 22:40:05Z | 2026-01-12 22:40:05Z
203.0.113.19  | no       | 1     | 1      | 1             | frank       | 2026-01-17 14:10:25Z | 2026-01-17 14:10:25Z
10.0.1.15     | yes      | 3     | 0      | 0             | alice       | 2026-01-12 09:05:12Z | 2026-01-13 08:15:00Z
10.0.1.22     | yes      | 1     | 0      | 0             | charlie     | 2026-01-12 10:30:00Z | 2026-01-12 10:30:00Z
10.0.2.40     | yes      | 1     | 0      | 0             | frank       | 2026-01-12 19:15:33Z | 2026-01-12 19:15:33Z
172.16.5.10   | yes      | 1     | 0      | 0             | svc_backup  | 2026-01-12 11:45:19Z | 2026-01-12 11:45:19Z
172.16.5.12   | yes      | 1     | 0      | 0             | svc_deploy  | 2026-01-18 11:02:49Z | 2026-01-18 11:02:49Z
192.168.1.50  | yes      | 1     | 0      | 0             | grace       | 2026-01-13 06:30:11Z | 2026-01-13 06:30:11Z
```

Notice that IP addresses with failures sort to the top, and `INTERNAL` shows whether each address is inside the private ranges listed in [config/settings.yaml](config/settings.yaml). You can also use `--group-by user` to group by user account instead.

### What happened outside normal working hours?

```bash
python -m logtriage data/raw/auth_sample.csv --off-hours
```

You should see:

```text
TIMESTAMP            | REASON       | USER       | IP            | ACTION | STATUS  | SOURCE                   | MESSAGE                        
---------------------+--------------+------------+---------------+--------+---------+--------------------------+--------------------------------
2026-01-12 19:15:33Z | after 18:00  | frank      | 10.0.2.40     | login  | success | data/raw/auth_sample.csv | After-hours maintenance login  
2026-01-12 22:40:05Z | after 18:00  | admin      | 198.51.100.99 | login  | failure | data/raw/auth_sample.csv | Brute force SSH attempt blocked
2026-01-13 06:30:11Z | before 08:00 | grace      | 192.168.1.50  | login  | success | data/raw/auth_sample.csv | Early shift console login      
2026-01-17 14:10:25Z | weekend      | frank      | 203.0.113.19  | login  | failure | data/raw/auth_sample.csv | Weekend VPN login denied       
2026-01-18 11:02:49Z | weekend      | svc_deploy | 172.16.5.12   | login  | success | data/raw/auth_sample.csv | Weekend scheduled deployment   
```

Notice the `REASON` column explains why each event was flagged: `after 18:00`, `before 08:00`, or `weekend`.

### What did one user do after a certain date?

```bash
python -m logtriage data/raw/auth_sample.csv --user alice --since 2024-03-01T00:00:00Z
```

You should see:

```text
TIMESTAMP            | USER  | IP        | ACTION          | STATUS  | SOURCE                   | LINE | MESSAGE                        
---------------------+-------+-----------+-----------------+---------+--------------------------+------+--------------------------------
2026-01-12 09:05:12Z | alice | 10.0.1.15 | login           | success | data/raw/auth_sample.csv | 2    | SSH key authentication accepted
2026-01-12 16:05:44Z | alice | 10.0.1.15 | password_change | success | data/raw/auth_sample.csv | 10   | Self-service password updated  
2026-01-13 08:15:00Z | alice | 10.0.1.15 | logout          | success | data/raw/auth_sample.csv | 15   | Closed interactive session     
```

Notice that all three of `alice`'s events are in January 2026, so `--since 2024-03-01T00:00:00Z` includes all of them. You can also add `--until` to set an end time, or filter with `--ip`, `--action`, and `--status`.

### Save the timeline to a CSV spreadsheet file

```bash
python -m logtriage data/raw/auth_sample.csv --export data/output/timeline.csv
```

This command creates `data/output/timeline.csv` silently with exit code `0`. The first five lines of `data/output/timeline.csv` look like this:

```text
timestamp,user,ip,action,status,source,line_no,message
2026-01-12T09:04:50Z,bob,198.51.100.42,login,failure,data/raw/auth_sample.csv,3,Invalid password attempt 1
2026-01-12T09:04:50Z,bob,198.51.100.42,login,failure,data/raw/auth_sample.csv,4,Invalid password attempt 2
2026-01-12T09:05:12Z,alice,10.0.1.15,login,success,data/raw/auth_sample.csv,2,SSH key authentication accepted
2026-01-12T09:12:03Z,bob,198.51.100.42,login,success,data/raw/auth_sample.csv,5,VPN login succeeded after retry
```

Use `.json` instead of `.csv` to export JSON, or pass `--allow-any-path` if you need to save outside `data/output/`.

### What happens when a file pattern matches nothing?

```bash
python -m logtriage "data/raw/*.missing"
```

You should see:

```text
Error: Pattern matched no files: data/raw/*.missing
```

Check the exit code right after the command:

macOS and Linux:
```bash
echo $?
```

Windows Command Prompt:
```cmd
echo %errorlevel%
```

Windows PowerShell:
```powershell
$LASTEXITCODE
```

You should see: `1`.

### Other available flags

You can also combine these flags from [src/logtriage/cli.py](src/logtriage/cli.py):

- `--format auto|csv|json|text` to force a parser format instead of guessing from the file extension.
- `--show-errors` to print details about malformed lines to standard error.
- `--strict` to return exit code `2` if any malformed line is found.
- `--config PATH` to load a custom YAML settings file instead of `config/settings.yaml`.

## Reading the results: a worked example

Suppose you want to check what happened to the `admin` account across all three sample log files (`auth_sample.csv`, `web_access.json`, and `syslog_sample.log`). Run:

```bash
python -m logtriage data/raw/auth_sample.csv data/raw/web_access.json data/raw/syslog_sample.log --user admin --sort timestamp
```

You should see:

```text
TIMESTAMP            | USER  | IP            | ACTION    | STATUS  | SOURCE                     | LINE | MESSAGE                                                           
---------------------+-------+---------------+-----------+---------+----------------------------+------+-------------------------------------------------------------------
2026-01-12 09:04:40Z | admin | 198.51.100.42 | login     | failure | data/raw/syslog_sample.log | 1    | password for invalid user admin from 198.51.100.42 port 44120 ssh2
2026-01-12 14:22:08Z | admin | 203.0.113.77  | login     | failure | data/raw/auth_sample.csv   | 9    | Unknown SSH public key                                            
2026-01-12 22:40:05Z | admin | 198.51.100.99 | login     | failure | data/raw/auth_sample.csv   | 13   | Brute force SSH attempt blocked                                   
2026-01-12 22:40:10Z | admin | 198.51.100.99 | http_post | failure | data/raw/syslog_sample.log | 5    | /api/login HTTP/1.1                                               
```

Here is how an analyst reads this step by step:

1. At `09:04:40Z`, `syslog_sample.log` shows a failed SSH password attempt for `admin` from external IP `198.51.100.42`.
2. At `14:22:08Z`, `auth_sample.csv` shows a second failed SSH attempt from a different external IP (`203.0.113.77`) using an unknown SSH key. Notice that `dana` also had a failure from that same IP at the exact same second in the full timeline.
3. At `22:40:05Z` (off-hours, after 18:00 UTC), a third external IP (`198.51.100.99`) fails SSH login, and five seconds later (`22:40:10Z`) fails a web login POST to `/api/login`.
4. All four `admin` events failed, so no intruder got into `admin` in this sample.

In real triage work, you always check what happens *after* repeated failures. If three failed logins were followed by a `success` and then a privilege or password change (such as `sudo` or `password_change`), that sequence is worth immediate attention because someone may have guessed or stolen a password and then changed account access. `logtriage` shows you the facts in order; the human analyst decides what those facts mean.

## Using your own logs

`logtriage` supports three log formats:

- **CSV** (`.csv`): Headered CSV tables.
- **JSON** (`.json`, `.jsonl`, `.ndjson`): Both JSON arrays (`[...]`) and JSON Lines (one JSON object `{...}` per line).
- **Raw text** (`.log`, `.txt`): Lines matched by named regular-expression patterns in [config/settings.yaml](config/settings.yaml).

If a file has an unusual extension, `logtriage` checks the file extension first, then peeks at the first non-empty line to guess JSON, CSV, or text. You can override this with `--format csv`, `--format json`, or `--format text`.

If your own CSV or JSON log uses a different column name—for example, `employee_id` instead of `user`—add it under `field_aliases` in [config/settings.yaml](config/settings.yaml):

```yaml
field_aliases:
  user:
    - "user"
    - "username"
    - "employee_id"
```

`logtriage` only reads the specific files or glob patterns you give it on the command line. It never scans your folders in the background.

## Project layout

```text
LogTriage/
├── config/
│   └── settings.yaml            # Business hours, internal IP ranges, field aliases, and text patterns
├── data/
│   ├── raw/                     # Practice log samples (CSV, JSON, and raw text)
│   └── output/                  # Default folder for exported reports (ignored by Git)
├── docs/
│   └── EXAMPLES.md              # Example commands and expected table outputs
├── src/
│   └── logtriage/               # Main Python package (parsers, normalizer, filters, analysis, CLI)
├── tests/                       # Automated tests and golden output fixtures
├── pyproject.toml               # Package metadata, dependencies, and test/lint settings
└── README.md                    # This guide
```

## Troubleshooting

| What you see | What it means | What to do |
| --- | --- | --- |
| `Error: Input file not found: ...` | The path you typed does not exist. | Check the spelling of the file path and make sure you are inside the `LogTriage` folder. |
| `Error: Pattern matched no files: ...` | Your wildcard pattern (such as `*.log`) matched zero files. | Check the folder name and file extension, and wrap wildcard patterns in quotes. |
| Malformed lines skipped (or exit code `2` with `--strict`) | One or more lines had missing columns, invalid JSON, or an unrecognized timestamp format. | Run again with `--show-errors` to see the exact line numbers and reasons, and check `timestamp_formats` in [config/settings.yaml](config/settings.yaml). |
| `python: command not found` or `No module named logtriage` | Python is missing from your `PATH` or the virtual environment is not active. | Activate `.venv` from Step 3 of [Quick start](#quick-start), or run `.venv/bin/python -m logtriage` directly. |
| `Error: Export path ... must be inside ...data/output` | You tried to write an exported file outside `data/output/`. | Save inside `data/output/`, or add `--allow-any-path` if you intentionally want another folder. |

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success. The command finished without blocking errors. |
| `1` | Usage or input error. Check your flags, file path, export path, or config file. |
| `2` | Parse error in `--strict` mode. At least one log line could not be parsed or normalized. |
| `3` | Unexpected internal error. Something broke inside the program itself. |

## Safety and privacy

- **Offline only**: `logtriage` makes zero network calls.
- **Safe exports**: By default, `--export` writes only inside `data/output/` and blocks `..` path traversal unless you pass `--allow-any-path`.
- **Spreadsheet protection**: CSV exports prefix any cell starting with `=`, `+`, `-`, or `@` with an apostrophe (`'`) so spreadsheet apps do not run formulas.
- **Keep real logs out of Git**: The [.gitignore](.gitignore) file ignores `data/output/`, and you should never commit real company or personal logs to Git.
- **Synthetic samples**: All files in `data/raw/` use fake users and documentation IP addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, and private lab ranges).

## Running the tests

Run the automated test suite from the project root with your virtual environment active:

```bash
pytest
```

You should see:

```text
........................................................................ [ 48%]
........................................................................ [ 97%]
....                                                                     [100%]
148 passed in 0.74s
```

## Limitations and next steps

- `logtriage` reads static exported files only; it does not watch live streams or syslog network sockets.
- It does not detect attacks, score risk, or send alerts automatically.
- Raw text logs (`.log`, `.txt`) must match one of the patterns defined in [config/settings.yaml](config/settings.yaml); unmatched lines are recorded as parse errors.
- Each CSV or text log event must fit on a single line within the 64 KB per-line limit.
- There is no web dashboard or graphical interface; all output is text tables, CSV, or JSON.

