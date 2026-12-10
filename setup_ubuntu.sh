#!/usr/bin/env bash
# One-time setup of MALTRACE on Ubuntu: Python packages, the dashboard and .env.
# Run from the project folder: ./setup_ubuntu.sh   (safe to run again)
set -euo pipefail
cd "$(dirname "$0")"

echo "== MALTRACE setup for Ubuntu"

# 1. System packages. build-essential and python3-dev compile yara-python where no
#    ready-made build exists for this Python version.
needed=(python3 python3-venv python3-dev build-essential nodejs npm)
missing=()
for pkg in "${needed[@]}"; do
    dpkg -s "$pkg" >/dev/null 2>&1 || missing+=("$pkg")
done
if ((${#missing[@]})); then
    echo "Missing system packages: ${missing[*]}"
    echo "Install them, then run this script again:"
    echo "    sudo apt update && sudo apt install -y ${missing[*]}"
    exit 1
fi

# 2. Node.js version: the dashboard build (Vite) needs 20.19+ or 22.12+
node_version=$(node -p 'process.versions.node')
if ! node -e '
    const [a, b] = process.versions.node.split(".").map(Number);
    process.exit((a === 20 && b >= 19) || (a === 22 && b >= 12) || a > 22 ? 0 : 1);'; then
    echo "Node.js $node_version is too old: the dashboard needs 20.19+ or 22.12+."
    echo "Install a newer one, for example from https://nodejs.org or with nvm."
    exit 1
fi

# 3. Python packages, in the project's own virtual environment
VENV=static_analysis_engine/.venv
if [ -e "$VENV/Scripts/python.exe" ]; then
    echo "$VENV holds a Windows environment (copied from Windows); replacing it."
    rm -rf "$VENV"
fi
if [ ! -x "$VENV/bin/python" ]; then
    echo "== Creating the Python environment in $VENV"
    python3 -m venv "$VENV"
fi
echo "== Installing Python packages"
"$VENV/bin/python" -m pip install --upgrade pip
"$VENV/bin/python" -m pip install -r requirements.txt

# 4. The dashboard
echo "== Building the dashboard"
if [ -d frontend/node_modules ] && find frontend/node_modules -maxdepth 3 -name '*.exe' -print -quit | grep -q .; then
    echo "frontend/node_modules was copied from Windows; reinstalling it."
    rm -rf frontend/node_modules
fi
(cd frontend && npm ci && npm run build)

# 5. Settings: a new .env with its own random secret and passwords
if [ ! -f .env ]; then
    echo "== Creating .env"
    cp .env.example .env
    secret=$("$VENV/bin/python" -c 'import secrets; print(secrets.token_urlsafe(48))')
    admin=$("$VENV/bin/python" -c 'import secrets; print(secrets.token_urlsafe(18))')
    analyst=$("$VENV/bin/python" -c 'import secrets; print(secrets.token_urlsafe(18))')
    sed -i -e "s|^JWT_SECRET_KEY=.*|JWT_SECRET_KEY=$secret|" \
           -e "s|^DEFAULT_ADMIN_PASSWORD=.*|DEFAULT_ADMIN_PASSWORD=$admin|" \
           -e "s|^DEFAULT_ANALYST_PASSWORD=.*|DEFAULT_ANALYST_PASSWORD=$analyst|" .env
    chmod 600 .env
    echo "The sign-in passwords for 'admin' and 'analyst' are in .env."
else
    echo "== Keeping the existing .env"
fi

# 6. Check which modules can run
echo "== Checking the analysis libraries"
"$VENV/bin/python" - <<'EOF'
for name in ("pefile", "elftools", "pypdf", "yara", "dpkt", "pytsk3"):
    try:
        __import__(name)
        print(f"  [ok]      {name}")
    except Exception as exc:
        print(f"  [missing] {name}: {exc}")
EOF

echo
echo "Setup finished. Start MALTRACE with:  ./start_platform.sh"
echo "Run all the tests with:              ./run_tests.sh"
