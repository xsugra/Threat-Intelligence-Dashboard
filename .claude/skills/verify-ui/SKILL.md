---
name: verify-ui
description: Check interface changes in a real browser. Use after changing anything in tid/static or the shape of /api/state.
---

# Verify the interface

1. Start `tid serve --demo --no-open --port 8790` in the background.
2. Run `node .claude/skills/verify-ui/shots.cjs <output folder>`. It needs Playwright, saves
   wide, dark, medium and phone screenshots, and fails on page errors or sideways scrolling.
3. Look at every picture. Check clipped text, contrast in both colour schemes, and that only
   verdicts are red or amber.
4. By hand or script: type a note and wait 6 seconds (it must survive the refresh), record and
   clear a decision, filter, move with the arrow keys, and stop the server (the page must say so).
5. Repeat with real data: `TID_DATA=/tmp/tid tid serve --no-open`. Real names are longer.
6. If the board looks different, refresh `assets/board.png` and `assets/board-dark.png`.
