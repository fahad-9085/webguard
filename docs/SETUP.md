# First run

Use CPython 3.13 and Node 22.14 or newer in the 22 series with npm. The tested combination was 3.13.18 and 22.14.0. Python 3.10 alone is insufficient: the pinned dependencies require Python 3.11 or newer (soupsieve 4.1.6 needs >=3.11.5 and Pillow 13.0.0 needs >=3.11), so `pip install -r requirements-dev.txt` cannot succeed on 3.10. The application code itself avoids 3.11-only APIs (for example `datetime.UTC` is imported through `app/clock.py` with a `timezone.utc` fallback), but that does not make the pinned dependency set installable on 3.10, so 3.10 is not a supported setup. If `py -3.13 -V` prints "Python 3.13 not found" and the launcher lists only `-3.10-64`, install Python 3.13 from https://www.python.org/downloads/windows/ with the launcher option (it installs alongside 3.10; do not uninstall 3.10), reopen Git Bash, then delete the wrong-version environment and recreate it:

```
cd backend
rm -rf .venv
py -3.13 -m venv .venv
source .venv/Scripts/activate
python -V
python -m pip install -r requirements-dev.txt
```

Starting the backend with Python below 3.11 prints these instructions and exits, instead of a traceback. On Windows 10/11 install [Git for Windows](https://git-scm.com/download/win) including Git Bash, [Python](https://www.python.org/downloads/windows/) with launcher and [Node](https://nodejs.org/en/download). Reopen the terminal. Use Microsoft Edge for the Windows browser tests.

Extract the archive into a writable folder. Open that folder in the terminal. The project root contains backend, frontend and docker-compose.yml. Alternatively use `git clone YOUR_REPOSITORY_URL webguard` then `cd webguard`. Begin each terminal at this root. Copy examples only on first setup. Preserve an existing .env.

## Windows Git Bash

Right-click the folder and select Open Git Bash here. Use forward slashes. For example `cd "/c/Users/Student/Documents/webguard"`. In terminal A run

```
git --version
py -3.13 -V
node -v
npm -v
cd backend
py -3.13 -m venv .venv
source .venv/Scripts/activate
python -m pip install -r requirements-dev.txt
test -f .env || cp .env.example .env
python -m pip check
python -m pytest -q
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-access-log --no-proxy-headers
```

Without activation replace `python` by `.venv/Scripts/python.exe` after creating the environment. If the launcher cannot find 3.13, use the full quoted path to your installed 3.13 python.exe in place of `py -3.13`.

Terminal B

```
cd frontend
test -f .env || cp .env.example .env
npm ci
npm run dev -- --host 127.0.0.1 --port 5173 --strictPort
```

## Windows PowerShell

Terminal A

```
Set-Location backend
py -3.13 -m venv .venv
if (!(Test-Path .env)) { Copy-Item .env.example .env }
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-access-log --no-proxy-headers
```

Optional activation is `.\.venv\Scripts\Activate.ps1`. Use the direct commands above if scripts are blocked. No policy change is needed.

Terminal B

```
Set-Location frontend
if (!(Test-Path .env)) { Copy-Item .env.example .env }
npm.cmd ci
npm.cmd run dev -- --host 127.0.0.1 --port 5173 --strictPort
```

## Linux

Install Git with `sudo apt update && sudo apt install git` on Debian-based systems. Use the distribution's Python 3.13 and matching venv package if available, or install Python 3.13 from python.org. Install Node 22 with npm using the Node link above. Verify `python3.13 -V` and `node -v`.

Terminal A

```
cd backend
python3.13 -m venv .venv
source .venv/bin/activate
test -f .env || cp .env.example .env
python -m pip install -r requirements-dev.txt
python -m pytest -q
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-access-log --no-proxy-headers
```

Without activation use `.venv/bin/python`. In terminal B use the Git Bash frontend block. Before Linux browser tests run `npx playwright install --with-deps chromium` inside frontend.

## Verify and configure

Visit http://127.0.0.1:8000/api/health and expect `{"status":"ok"}`. Visit http://127.0.0.1:5173 and check the URL form. For the test-only walkthrough, start the controlled servers in README, open http://127.0.0.1:5174/#demo and choose View sample results. Expect 92/100 and a working PDF download. This walkthrough works offline once dependencies are installed.

Edit backend/.env locally. Enter the Google key once for reputation. Limit that key to Safe Browsing API. See [all settings](DEPLOYMENT.md#settings). Restart the affected server after edits. Shell environment values override file values. Never place a secret in frontend/.env. Stop servers with Ctrl+C. Run `deactivate` to leave an activated environment.

| Symptom | Action |
| --- | --- |
| Cannot find app.main | Run the backend command inside backend using its virtual environment. |
| npm missing or unsupported engine | Reopen the shell after installing Node 22.14+. Check node -v and npm -v. |
| Port busy or native file locked | Stop the previous Vite or API session before npm ci or restarting. Keep 5174 and 8017 free for tests. |
| No connection | Check health, VITE_API_URL and the exact browser origin including scheme and port. |
| Permission required | Tick the ownership/permission confirmation checkbox before starting a full assessment. |
| Python 3.13 not found / only 3.10 listed | Install Python 3.13 alongside 3.10, reopen Git Bash, then `rm -rf .venv` in backend and recreate with `py -3.13 -m venv .venv`. Do not create the venv with plain `py` when 3.10 is the default. |
| Offline or no key | Use the fictional sample or the [controlled test servers](TESTING.md). An unavailable lookup gives no verdict. |
