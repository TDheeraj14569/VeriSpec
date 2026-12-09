$ErrorActionPreference = 'Stop'
python -m venv .venv
& .\.venv\Scripts\python.exe -m pip install --upgrade pip
& .\.venv\Scripts\python.exe -m pip install -r requirements.lock
& .\.venv\Scripts\python.exe -m pip install -e . --no-deps
Push-Location frontend
try { npm ci } finally { Pop-Location }
cmake --preset windows-mingw
cmake --build --preset windows-mingw
