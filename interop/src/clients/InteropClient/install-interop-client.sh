#!/usr/bin/env sh

# Fail on first error
set -e

SIMULATOR_UDID="$1"
# The built app; by default, where `make interop-ios-app` puts it, relative to
# this directory.
APP="${2:-Products/Applications/InteropClient.app}"
echo "Booting simulator" >&2
xcrun simctl boot "$SIMULATOR_UDID"
echo "Installing application" >&2
xcrun simctl install "$SIMULATOR_UDID" "$APP"

# Pre-approve opening URLs in InteropClient to suppress permission dialogs
echo "Pre-approving opening URLs" >&2
SIM_DATA_PATH=$(xcrun simctl get_app_container "$SIMULATOR_UDID" com.wire.InteropClient | sed 's/\(.*data\).*/\1/')
PLIST_PATH="$SIM_DATA_PATH/Library/Preferences/com.apple.launchservices.schemeapproval.plist"
/usr/libexec/PlistBuddy -c 'Add :com.apple.CoreSimulator.CoreSimulatorBridge-->interop string "com.wire.InteropClient"' "$PLIST_PATH" 1>&2;

echo "Simulator ready" >&2
echo "$SIMULATOR_UDID"
