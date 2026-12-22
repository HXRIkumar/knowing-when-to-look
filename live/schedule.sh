#!/bin/sh
# Save the vendor pages every day at 06:00.   ./schedule.sh install | status | remove
# macOS doesn't let background jobs read Downloads, so the job works in its own copy of the public repository, without an OpenAI key.
NAME=com.knowing-when-to-look.daily; DIR="$HOME/knowing-when-to-look-daily"; PLIST="$HOME/Library/LaunchAgents/$NAME.plist"; ME="$(cd "$(dirname "$0")" && pwd)"; ID="gui/$(id -u)"
case "$1" in
install)
  [ -d "$DIR" ] || { git clone -q https://github.com/HXRIkumar/knowing-when-to-look "$DIR" && cp -R "$ME/data" "$DIR/live/data"; } || exit 1
  for k in user.name user.email; do git -C "$DIR" config $k "$(git -C "$ME" config $k)"; done      # same public identity as this folder
  [ -d "$DIR/live/.venv" ] || { python3 -m venv "$DIR/live/.venv" && "$DIR/live/.venv/bin/python" -m pip install -q --disable-pip-version-check -r "$DIR/live/requirements.txt" -r "$DIR/agent/requirements.txt"; } || exit 1
  times=""; for h in 6 10 14 20; do times="$times<dict><key>Hour</key><integer>$h</integer><key>Minute</key><integer>0</integer></dict>"; done
  cat > "$PLIST" <<X
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>Label</key><string>$NAME</string>
<key>ProgramArguments</key><array><string>/bin/sh</string><string>$DIR/live/job.sh</string></array>
<key>StartCalendarInterval</key><array>$times</array><key>RunAtLoad</key><true/>
<key>StandardOutPath</key><string>$DIR/live/job.log</string><key>StandardErrorPath</key><string>$DIR/live/job.log</string></dict></plist>
X
  launchctl bootout "$ID/$NAME" 2>/dev/null; launchctl bootstrap "$ID" "$PLIST" && echo "Installed. It runs at 06:00, and again at 10:00, 14:00 and 20:00 only if the day isn't saved yet." ;;
status) launchctl print "$ID/$NAME" 2>/dev/null | grep -E "state|last exit" || echo "Not installed."; tail -5 "$DIR/live/job.log" 2>/dev/null; "$DIR/live/.venv/bin/python" "$DIR/live/missed.py" ;;
remove) launchctl bootout "$ID/$NAME" 2>/dev/null; rm -f "$PLIST"; echo "The job is removed. The saved pages stay in $DIR." ;;
*) echo "Use: ./schedule.sh install | status | remove" ;;
esac
