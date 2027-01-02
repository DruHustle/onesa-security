# Browser workflow and accessibility checks

These Playwright specs press the same buttons a member would: triage an alert, review a weakness,
propose a fix plan and approve it with a fresh multi-factor check, run an AI check, meet a role
limit, request access and sign out. They also run axe (WCAG 2.2 A/AA) on every page for each
role at 1440 px and 375 px, in light and dark mode, and fail on sideways scrolling. `layout.spec.mjs`
checks that sign-in is in the first view on small phones and that tables stay readable there.

`fixture/start.mjs` starts everything on loopback: a throwaway OpenID provider (`fixture/identity.mjs`)
with one sign-in button per fixture person, the real Security API on a temporary SQLite database
(`fixture/api.py`), and the production build of this app. Records are reported through the API's
collector endpoints, except one quiet system and its ended collectors, which are stored with past
dates. TLS material and app secrets are generated per run and deleted afterwards.

**Scope:** passing proves behaviour against these fixtures only. It is not staging or production
qualification, and it says nothing about Onesa Identity, Auth0 or PostgreSQL row-level security.

```bash
python -m pip install -e ../../services/api   # once, in the Python you pass as E2E_PYTHON
npx playwright install chromium               # once
npm run build && E2E_PYTHON=python npm run test:e2e
```
