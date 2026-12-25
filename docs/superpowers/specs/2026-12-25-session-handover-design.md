# Session handover for other browsers (v0.11.0)

Draft, and on hold. The test is done and nothing is built. See the decisions.

## Intent

Playwright and Puppeteer attach to every tab, and the browsers that Playwright downloads have no signature from their maker. Both rule out the [browser extension](2026-12-25-browser-sign-in-design.md). Instead, `secret` signs in with a verified Google Chrome in a temporary profile and hands the agent the signed-in session. The agent never gets the password or code. The user accepted that it does get the session.

## What was measured

Google Chrome 159, headless, controlled over a pipe, signed in to a local Keycloak 26.4 over HTTPS with a made-up user. It opened no port. Five test apps differed only in where they keep the sign-in. Their cookies and storage then went to browsers of an agent, without those of Keycloak. Playwright was 1.66 and Puppeteer 26.3, headless.

| The app keeps the sign-in in | Playwright, Chromium | Puppeteer, Chromium |
|---|---|---|
| A cookie | Signed in | Signed in |
| A cookie that only works with the same user agent | Signed in | Signed in |
| `localStorage` | Signed in | Signed in, with a script |
| `sessionStorage` | Signed in, with a script | Signed in, with a script |
| Memory, asking Keycloak on every load | **Asks to sign in** | **Asks to sign in** |

- With nothing handed over, every app asked to sign in.
- A persistent Playwright context gave the same results, with cookies and `localStorage` put in by a script.
- `sessionStorage` is not part of Playwright's `storageState`. Without the script, that app asked to sign in.
- Playwright's headless shell failed for the app that checks the user agent. It worked with Chrome's user agent set.
- With only one app allowed, the other four stayed closed. Adding Keycloak's cookies opened all five, so leaving them out is what limits the access.
- It also worked for a user with a password and a code.
- The password was not in what was handed over.
- Playwright needed the file only once, so it can be deleted right after.
- After ending the user's sessions in Keycloak, the app could no longer refresh its tokens, but **its own session still opened the page**. Revoking a permission in `secret` cannot end a session that was handed over.

Not tested: a real site, sites that block automated browsers, sessions tied to a device or network address, IndexedDB, and Chrome with a visible window.

## What this means for the design

- Hand over cookies, `localStorage` and `sessionStorage` of the allowed addresses only.
- Leave out the sign-in service by default. Apps that keep the sign-in in memory then do not work, which must be reported and not worked around silently.
- Give the agent the user agent of the Chrome that signed in.
- Tell the user in the prompt that the session lasts until the site ends it, also after revoking.

## Decided with the user

- Keycloak's cookies are not handed over.
- The user's own apps keep the sign-in in memory. Without those cookies the handover does not work for them, so it waits until there is an app that it helps.
- For the user's apps, agents use the browser extension with Google Chrome. The Keycloak session stays in that profile, so the apps can ask Keycloak there.

## Open question

How does the agent's tool load the file without the agent reading it? A file that is only named in the reply can still be opened by the agent.
