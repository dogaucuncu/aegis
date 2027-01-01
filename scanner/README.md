# aegis-scanner — vulnerability scanner (Red Team)

Port scanning (TCP connect + service detection) and web vulnerability scanning (**SQLi / XSS /
open-redirect**). Sends findings to the SOC as events (`vuln_finding`, `open_port`).

> ⚠️ **Ethics:** Use only against targets you own / are authorized to test.

## Running
```powershell
py -3.13 -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m aegis_scanner.main --target 127.0.0.1 \
  --web-url "http://127.0.0.1:5001/user?id=1"
```
For a lab target see [../lab/README.md](../lab/README.md).

If the server runs with `AEGIS_API_KEYS`, put one of these keys into the environment variable
`AEGIS_API_KEY` first (`$env:AEGIS_API_KEY = "..."`). There is no option for it: command lines are visible
to other users of the machine, and the agent records them.
