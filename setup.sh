#!/bin/bash
# =============================================================================
#  NetSentinel - Setup & Launch Script
# =============================================================================
#  This script sets up the Python virtual environment, installs dependencies,
#  and launches the NetSentinel dashboard.
#
#  Usage:
#    chmod +x setup.sh
#    ./setup.sh          # First run: install + launch
#    ./setup.sh --run    # Skip install, just launch
#    ./setup.sh --dev    # Launch with auto-reload (development mode)
# =============================================================================

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color
BOLD='\033[1m'

# Project directories
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BACKEND_DIR="$SCRIPT_DIR/backend"
VENV_DIR="$SCRIPT_DIR/venv"

echo -e "${CYAN}"
echo "╔══════════════════════════════════════════════════════════════╗"
echo "║                                                              ║"
echo "║   ███╗   ██╗███████╗████████╗███████╗███████╗███╗   ██╗    ║"
echo "║   ████╗  ██║██╔════╝╚══██╔══╝██╔════╝██╔════╝████╗  ██║    ║"
echo "║   ██╔██╗ ██║█████╗     ██║   ███████╗█████╗  ██╔██╗ ██║    ║"
echo "║   ██║╚██╗██║██╔══╝     ██║   ╚════██║██╔══╝  ██║╚██╗██║    ║"
echo "║   ██║ ╚████║███████╗   ██║   ███████║███████╗██║ ╚████║    ║"
echo "║   ╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚══════╝╚══════╝╚═╝  ╚═══╝    ║"
echo "║                                                              ║"
echo "║         🛡️  Cybersecurity Learning Dashboard  🛡️             ║"
echo "║                                                              ║"
echo "╚══════════════════════════════════════════════════════════════╝"
echo -e "${NC}"

# ── Parse arguments ──
SKIP_INSTALL=false
DEV_MODE=false

for arg in "$@"; do
    case $arg in
        --run)
            SKIP_INSTALL=true
            ;;
        --dev)
            DEV_MODE=true
            ;;
        --help|-h)
            echo "Usage: ./setup.sh [OPTIONS]"
            echo ""
            echo "Options:"
            echo "  --run    Skip installation, just launch the server"
            echo "  --dev    Launch in development mode (auto-reload on code changes)"
            echo "  --help   Show this help message"
            echo ""
            echo "First run:  ./setup.sh"
            echo "After that: ./setup.sh --run"
            echo ""
            echo "The dashboard will be available at: http://localhost:8000"
            echo ""
            echo "⚠️  Some features require sudo (packet capture, ARP tools):"
            echo "    sudo ./setup.sh --run"
            exit 0
            ;;
    esac
done

# ── Check Python ──
echo -e "${BOLD}[1/4] Checking Python...${NC}"
if command -v python3 &> /dev/null; then
    PYTHON=python3
    PY_VERSION=$($PYTHON --version 2>&1)
    echo -e "  ${GREEN}✓${NC} Found $PY_VERSION"
else
    echo -e "  ${RED}✗ Python 3 not found!${NC}"
    echo "  Install Python 3.9+ from https://python.org"
    exit 1
fi

# Check Python version >= 3.9
PY_MAJOR=$($PYTHON -c "import sys; print(sys.version_info.major)")
PY_MINOR=$($PYTHON -c "import sys; print(sys.version_info.minor)")
if [ "$PY_MAJOR" -lt 3 ] || ([ "$PY_MAJOR" -eq 3 ] && [ "$PY_MINOR" -lt 9 ]); then
    echo -e "  ${RED}✗ Python 3.9+ required (found $PY_MAJOR.$PY_MINOR)${NC}"
    exit 1
fi

# ── Create virtual environment ──
echo -e "${BOLD}[2/4] Setting up virtual environment...${NC}"
if [ ! -d "$VENV_DIR" ]; then
    echo "  Creating virtual environment..."
    $PYTHON -m venv "$VENV_DIR"
    echo -e "  ${GREEN}✓${NC} Virtual environment created"
else
    echo -e "  ${GREEN}✓${NC} Virtual environment already exists"
fi

# Activate venv
source "$VENV_DIR/bin/activate"

# ── Install dependencies ──
echo -e "${BOLD}[3/4] Installing dependencies...${NC}"
if [ "$SKIP_INSTALL" = false ]; then
    echo "  Installing Python packages..."
    pip install --upgrade pip -q
    pip install -r "$BACKEND_DIR/requirements.txt" -q 2>&1 | tail -5
    echo -e "  ${GREEN}✓${NC} Dependencies installed"
else
    echo -e "  ${YELLOW}→${NC} Skipped (--run flag)"
fi

# ── Launch the server ──
echo -e "${BOLD}[4/4] Launching NetSentinel...${NC}"
echo ""
echo -e "  ${GREEN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo -e "  ${GREEN}  Dashboard: ${BOLD}http://localhost:8000${NC}"
echo -e "  ${GREEN}  API Docs:  ${BOLD}http://localhost:8000/docs${NC}"
echo -e "  ${GREEN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo ""
echo -e "  ${YELLOW}ℹ  Some features need root privileges. Restart with:${NC}"
echo -e "  ${YELLOW}   sudo ./setup.sh --run${NC}"
echo ""
echo -e "  ${CYAN}Press Ctrl+C to stop the server${NC}"
echo ""

cd "$BACKEND_DIR"

if [ "$DEV_MODE" = true ]; then
    echo -e "  ${CYAN}🔧 Development mode (auto-reload enabled)${NC}"
    $PYTHON -m uvicorn main:app --host 0.0.0.0 --port 8000 --reload
else
    $PYTHON -m uvicorn main:app --host 0.0.0.0 --port 8000
fi
