# Legal-6 checklist — web UI slice

Standing 6, status for the local web UI (`node dist/serve.js`):

1. Self-host fonts / no Google Fonts CDN — **pass**: system font stack,
   zero external requests.
2. No session replay by default — **pass**: no analytics, no replay,
   no cookies set.
3. Age screen on public signup — **N/A**: no signup, no accounts,
   local-only server.
4. Marketing email unsubscribe + postal address — **N/A**: no email
   collection or sending.
5. Subscription renewal terms + affirmative consent — **N/A**: no
   subscriptions or payments.
6. DMCA agent before public uploads — **N/A**: no uploads; the only
   input is a URL string scanned passively.

Custom item: SSRF guard on scan targets (private/loopback blocked by
default) — added for this slice, tested in `test-harness/webui.test.mjs`.
Revisit all six before any hosted/public deployment.
