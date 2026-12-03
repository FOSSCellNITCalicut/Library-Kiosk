# Task: Redesign the NITC Library Self-Checkout Kiosk UI

## Context
I have an existing single-page RFID self-checkout kiosk interface for the NIT Calicut (NITC) library. It currently looks like a generic, minimal "AI-generated" card UI (white card, blue accents, dark terminal-style tag box). I want it redesigned to feel like a classic, institutional library interface: warm, dignified, trustworthy, and clearly readable from a distance on a kiosk screen.

## Do NOT change any functionality
- Keep ALL existing logic exactly as is: WebSocket/connection status, the "books currently on scan" count, QR code generation, the 3-second QR auto-refresh countdown, and the detected tags list.
- Only change markup structure, styling, and layout. Reuse the existing element IDs, JS hooks, and data bindings. If you must rename or wrap an element, update every reference in the JS.
- First, read the existing project files and identify where the connection status, book count, QR code, countdown, and tag list are rendered, and summarize this briefly before you start editing.

## Assets (already in the project folder, find them)
- `nit.webp`: campus photo, use as full-page background backdrop
- `nitc_logo.svg`: official NITC logo, use in the header
Locate their actual paths. Do not recreate, redraw, or substitute them. Do not invent any other logos or images.

## Design direction: "Classic Library"
- **Mood:** traditional academic library: reading room, card catalogue, wood and brass, aged paper.
- **Backdrop:** `nit.webp` as a full-viewport `background-size: cover` image, with a dark warm overlay (e.g. deep navy/walnut at ~55-65% opacity) so content stays legible. Add a subtle blur if the image is too busy.
- **Main panel:** a cream/parchment-colored panel (approx. #FAF3E3 to #F3E9D2) with a thin double border in muted brass/gold (approx. #B08D57) and a soft shadow. Slightly squared corners (4-6px), NOT pill-shaped or heavily rounded.
- **Palette:** deep navy or oxblood/maroon as primary (#1F2A44 or #5A1F1F), brass/gold accents (#B08D57), cream paper (#FAF3E3), dark brown text (#2B2118). Status green and red should be muted, not neon.
- **Typography:** serif for headings and titles (e.g. "Playfair Display", "Libre Baskerville", or "Cormorant Garamond"), and a clean readable serif or humanist sans (e.g. "Source Serif 4", "Lora") for body. Load via Google Fonts, with Georgia/serif fallbacks. Keep the tag list in a monospace font (e.g. "Courier Prime" / "IBM Plex Mono").
- **Details:** thin ornamental dividers (a line with a small diamond or ornament in the center), small-caps section labels, a library-card / index-card feel for the detected tags list (cream card with ruled lines, like a catalogue card or date-due slip).
- **Avoid:** gradients on buttons, glassmorphism, neon glows, emoji, pill badges, heavy rounded corners, purple/blue "SaaS" look, and dark terminal-style boxes.

## Layout (kiosk screen, landscape-friendly, also must not break on portrait)
**Header:** NITC logo (left or centered) + "National Institute of Technology Calicut" + "Central Library", + "Self-Checkout Station". Connection status as a small, understated indicator (muted dot + text such as "Reader connected" / "Reader disconnected") in a corner of the header.

**Body: two-column on wide screens, stacked on narrow:**
- **Left column: "How to Check Out"** with numbered instructions displayed as large, clear steps (decorative numerals in brass circles or Roman-style numbers):
  1. Place all books together on top of the scanner.
  2. Scan the QR code using the NITC Library app.
  3. Add or remove books from within the app.
  4. Complete checkout within the next 2 minutes.
  
  Optionally add a small note below: "Need help? Please ask the library staff."
- **Right column: the live scan area**
  - "Books Currently on Scanner": big count number in serif
  - QR code: large, centered, on a pure white background with a generous quiet zone (at least 16px padding) and a thin brass frame. The QR must stay crisp and high-contrast and be at least 280px on desktop. Do NOT put any color tint, overlay, or opacity on the QR itself.
  - Below the QR: the countdown ("Refreshes in 3s") in small, quiet text, styled like a caption
  - "Detected Tags" shown as a catalogue-card style list: monospace tag IDs, one per line, with ruled lines, large enough to read at arm's length. Scroll within the card if there are many tags, and add a subtle empty state ("No books detected. Place books on the scanner.") when the list is empty.

**Footer (optional, small):** "NIT Calicut Central Library" and a short line like "Please return books on or before the due date."

## Accessibility and kiosk requirements
- Minimum body text 18px, instruction text ~22-26px, headings much larger. This is a touchless kiosk viewed from ~1m.
- WCAG AA contrast on all text against its background.
- `user-select: none` on the kiosk UI, no scrollbars on the main page (the tag list may scroll internally).
- Fits in one viewport at 1920x1080 without page scrolling; also test at 1280x800 and a portrait 1080x1920.
- Subtle transitions only (e.g. fade when count changes). No flashy animation. Respect `prefers-reduced-motion`.
- Add a gentle visual change if the connection is lost: status turns muted red and a clear message appears, "Reader disconnected. Please contact library staff."

## Implementation notes
- Keep it in the existing stack/framework. Don't add new dependencies except Google Fonts. If the project is plain HTML/CSS/JS, keep it that way.
- Use CSS variables for the palette so I can tweak colors easily.
- Keep the code clean and commented where styling decisions are non-obvious.
- If `nit.webp` or `nitc_logo.svg` can't be found, stop and tell me instead of using placeholders.

## Deliverable
1. Make the changes in the codebase.
2. Run the app and visually verify at 1920x1080, 1280x800 and 1080x1920 (screenshot if you can) and fix any overflow, contrast, or legibility problems.
3. Give me a short summary: files changed, what you restyled, and anything you could not verify.