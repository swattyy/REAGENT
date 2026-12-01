# Reagent dashboard

React 19 + TypeScript + Vite + Tailwind CSS front end for Reagent. Hosted copy:
[find-evil.vercel.app](https://find-evil.vercel.app).

It has two views:

- **`/report`** loads a case file from `public/cases/<case-id>.json` and shows
  its findings, IOCs, MITRE ATT&CK mapping, timeline and audit log. The three
  recorded cases (SRL-2018, nromanoff, CTU-13) ship with the repo.
- **`/live`** connects to `ws://localhost:8801`, the WebSocket server in
  `live/server.py`, and streams tool calls and findings while an investigation
  runs. With no server running it shows a recorded SRL-2018 run.

## Run locally

Requires Node.js 20.19 or newer.

```bash
npm ci
npm run dev        # http://localhost:5173
```

For live events, start the WebSocket server from the repo root in another
terminal:

```bash
python live/server.py
```

## Build and check

```bash
npm run lint
npm run build      # outputs dist/
```

## Deploy

`dist/` is a static single-page app. `vercel.json` (Vercel) and
`public/_redirects` (Netlify-style hosts) rewrite every path to `index.html`
so the client-side routes work.

To add a case, write its JSON to `public/cases/` (the CLI writes the same
format to `cases/<CASE-ID>/case.json`) and add it to `CASE_INDEX` in
`src/lib/cases.ts`.
