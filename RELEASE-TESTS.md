# V4.8.1 release checks

Executed with Node.js 22.16.0 in an isolated environment:
- npm run check: passed
- npm test: passed
- npm run test:security: passed (synthetic migration fixture; HTTP with simulated reverse proxy headers)
- npm run test:stability: passed (25 clients on shared IP, 400 menu reads, 200 pending polls, 52 successful orders, per-device limit, GST calculations, backup/restore, frontend startup simulation)
- Private copied legacy DB migration: preserved 107 dishes, 18 orders, 15 payments, 22 sessions; settings and audit unchanged; legacy raw token fields removed. That database is NOT packaged.
- Fresh seed: 107 dishes, zero orders, zero payments, zero sessions.
- Production policy: insecure production configuration refused; HTTP page requests denied; simulated HTTPS proxy requests receive HSTS.

Not verified: actual Mac/iPhone browser interactions, real sound and push delivery, real UPI transfers, Excel opening on user device, public DNS/TLS, online dependency audit, sustained large-scale traffic. Optional web-push not available in offline test environment. No security certification or commercial uptime guarantee. GST is limited opt-in same-state single-rate B2C; verify tax compliance before enabling.
