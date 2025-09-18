#!/bin/bash
#
# Install systemd service for Firewalla Security Digest
# Configures daily automated execution with proper security settings
#

set -e  # Exit on error

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
USER_NAME="$(whoami)"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

echo -e "${BLUE}🔒 Firewalla Security Digest - Service Installation${NC}"
echo "================================================="
echo ""

# Check if running as root
if [[ $EUID -eq 0 ]]; then
    echo -e "${RED}❌ Do not run this script as root!${NC}"
    echo "   Run as your regular user - sudo will be used when needed."
    exit 1
fi

# Check if configuration exists
CONFIG_FILE="$PROJECT_DIR/config/settings.local.json"
if [[ ! -f "$CONFIG_FILE" ]]; then
    echo -e "${YELLOW}⚠️  Local configuration not found: $CONFIG_FILE${NC}"
    echo "   Please run the setup wizard first: npm run setup"
    exit 1
fi

# Read schedule time from config
SCHEDULE_TIME=$(node -p "
try {
    const config = require('$CONFIG_FILE');
    config.schedule?.time || '06:00';
} catch(e) {
    '06:00';
}
")

echo "Configuration found:"
echo "  📁 Project Directory: $PROJECT_DIR"
echo "  👤 User: $USER_NAME"
echo "  ⏰ Schedule: Daily at $SCHEDULE_TIME"
echo ""

# Confirm installation
read -p "Install systemd service? [Y/n]: " -n 1 -r
echo
if [[ ! $REPLY =~ ^[Yy]$ ]] && [[ ! -z $REPLY ]]; then
    echo "Installation cancelled."
    exit 0
fi

echo -e "${BLUE}📝 Creating systemd service files...${NC}"

# Process service template
SERVICE_CONTENT=$(sed -e "s|{{USER}}|$USER_NAME|g" \
                     -e "s|{{PROJECT_DIR}}|$PROJECT_DIR|g" \
                     "$PROJECT_DIR/firewalla-security-digest.service.template")

# Process timer template
TIMER_CONTENT=$(sed -e "s|{{SCHEDULE_TIME}}|$SCHEDULE_TIME|g" \
                   "$PROJECT_DIR/firewalla-security-digest.timer.template")

# Install service files
echo "$SERVICE_CONTENT" | sudo tee /etc/systemd/system/firewalla-security-digest.service > /dev/null
echo "$TIMER_CONTENT" | sudo tee /etc/systemd/system/firewalla-security-digest.timer > /dev/null

echo -e "${GREEN}✅ Service files created${NC}"

# Set proper permissions
sudo chmod 644 /etc/systemd/system/firewalla-security-digest.service
sudo chmod 644 /etc/systemd/system/firewalla-security-digest.timer

# Reload systemd
echo -e "${BLUE}🔄 Reloading systemd...${NC}"
sudo systemctl daemon-reload

# Enable and start timer
echo -e "${BLUE}⚡ Enabling and starting timer...${NC}"
sudo systemctl enable firewalla-security-digest.timer
sudo systemctl start firewalla-security-digest.timer

# Check status
echo ""
echo -e "${GREEN}🎉 Installation completed successfully!${NC}"
echo ""
echo "Service Status:"
sudo systemctl status firewalla-security-digest.timer --no-pager --lines=5

echo ""
echo "Useful Commands:"
echo "  • Check timer status:    sudo systemctl status firewalla-security-digest.timer"
echo "  • Run service manually:  sudo systemctl start firewalla-security-digest.service"
echo "  • View service logs:     sudo journalctl -u firewalla-security-digest.service"
echo "  • View upcoming runs:    sudo systemctl list-timers firewalla-security-digest.timer"
echo "  • Disable service:       sudo systemctl disable firewalla-security-digest.timer"
echo ""

# Test run option
read -p "Run a test execution now? [Y/n]: " -n 1 -r
echo
if [[ $REPLY =~ ^[Yy]$ ]] || [[ -z $REPLY ]]; then
    echo -e "${BLUE}🧪 Running test execution...${NC}"
    echo ""
    sudo systemctl start firewalla-security-digest.service

    # Wait a moment for service to complete
    sleep 2

    # Show recent logs
    echo "Recent execution logs:"
    sudo journalctl -u firewalla-security-digest.service --no-pager --lines=10
fi

echo ""
echo -e "${GREEN}✅ Firewalla Security Digest service is now active!${NC}"
echo -e "📧 You'll receive daily security reports at ${SCHEDULE_TIME}"