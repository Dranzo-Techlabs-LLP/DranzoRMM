#!/bin/bash
# Double-click (first time: right-click > Open). Shows a menu; Apply and Undo ask for your Mac password.
cd "$(dirname "$0")" || exit 1
echo ""
echo " DranzoRMM protection for macOS"
echo "   1  Status  (show settings, change nothing)"
echo "   2  Apply   (turn protection on)"
echo "   3  Undo    (restore previous settings)"
echo ""
read -r -p "Choose 1, 2 or 3: " choice
case "$choice" in
2) echo "macOS will ask for your Mac password."; sudo bash ./protect-mac.sh apply ;;
3) echo "macOS will ask for your Mac password."; sudo bash ./protect-mac.sh undo ;;
*) bash ./protect-mac.sh status ;;
esac
echo ""
read -r -p "Press Return to close." _
