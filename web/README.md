# Grit web app

The Next.js part of Grit: the incident screen (`/mentor`), its API routes, and a chat page
for local models. See the [main README](../README.md) for what Grit is, how to install it, and
how to run everything with one command.

For work on the web app alone:

```bash
npm install
npm run dev          # development server on http://127.0.0.1:3000 (start Grit separately)
npm test             # node --test tests/*.test.ts
npm run lint
npm run typecheck
```

`npm run dev` does not start Grit. Use `npm run app` for the full system.
