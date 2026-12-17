# Cloud-Native Application Protection Platform (CNAPP)

CNAPP locally checks Docker container settings against eight Rego policies,
records Docker start and exec events, calculates a 0–100 risk score, and
displays a configuration-based exposure graph. It uses no AI or machine
learning and creates no demonstration containers or sample data.

## Requirements

- Windows 11 with Docker Desktop running in Linux-container mode
- Python 3.11
- OPA CLI executable named `opa.exe` in this project folder, or set
  `OPA_BINARY` to its full path
- PowerShell

Install the pinned Python libraries and start the dashboard from the project
folder:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
streamlit run app.py
```

Open `http://localhost:8501`. The dashboard starts a background Docker event
listener and refreshes the page panels every five seconds. Use **Scan running
containers** to assess containers that were already running before the listener
started. Docker API access is required.

The policy engine evaluates container configuration only. A Docker `exec_create`
or `exec_start` event is recorded as runtime activity and raises the score to at
least 75 for five minutes. Docker's event stream does not reliably include the
command text, so this project does not claim to identify specific shell
commands. Exec activity can be legitimate; treat the alert as a signal to
investigate, not as proof of compromise.

## Scoring and attack graph

Policy findings add 5 points for low, 10 for medium, and 15 for high severity.
Configuration-only risk is capped at 45. A recent exec event raises risk to at
least 75; the final score is capped at 100. The graph shows published ports
observed in Docker configuration and only connects a container to the Windows
host when a host-access finding is present. It is an exposure map, not evidence
that an attack occurred.

The dashboard never stops containers automatically. It shows `docker inspect`
and `docker stop` commands for operator review. Many hardening settings cannot
be changed on an existing container and require redeployment.

## Data location

SQLite data is written to `cnapp.db` in the project directory by default. Set
`CNAPP_DATABASE` to use another path. The file is created by the application;
there is no bundled database or fabricated sample data.
