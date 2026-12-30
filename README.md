# Botnet Live Maps

A live world map of botnet command-and-control (C2) servers, plotted from the public [abuse.ch Feodo Tracker](https://feodotracker.abuse.ch/) threat feed. An educational, defensive visualization of where active malware C2 infrastructure is hosted.

**Live demo:** https://cludes.github.io/botnet-live-maps/

## Features

- World map of currently tracked C2 servers
- Data sourced from the abuse.ch Feodo Tracker public feed (Dridex, Emotet, TrickBot, QakBot, and similar families)
- Per-server detail: IP, malware family, hosting country, and status
- Fully static - runs entirely in the browser

## Structure

- `index.html`, `script.js`, `styles.css` - the app
- `config.js` - feed/configuration settings
- `data/` - fetched feed data

## Running locally

```bash
npx serve .
```

This project only consumes a public, read-only threat-intelligence feed for visualization. It does not control or interact with any botnet.

## Licence

Copyright (c) 2026 Cludes. All rights reserved. This project is not open source: you may read the code and run it privately for yourself, but you may not copy, re-host, rebrand or reuse any part of it without written permission. Third-party material stays under its owners' terms. See [LICENSE](LICENSE) for the full terms.
