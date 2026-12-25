# Browser sign-in for agents (v0.9.0)

Status: approved by the user on 2026-12-25. Baseline: `ec50a0f`.

## Intent

Agents that control a browser need to sign in to sites. Today the user types the password, or the agent gets it and it ends up in a conversation. `secret` will sign in for the agent, after an approval, so that the agent gets a signed-in browser and never the password.

## Goals

- An agent asks for a login by name. The user approves, and the agent continues in its own tab.
- The password does not reach the agent's conversation, its tab or its network log.
- Work with single sign-on. Keycloak is the first case.
- Refuse instead of filling when anything is unclear.

## Non-goals

- Stopping a hostile agent or a malicious program running as the user. See [What this protects](#what-this-protects).
- Safari, Firefox, Linux and Windows. They belong to v0.11.0.
- Sign-in through another provider such as Google, passkeys, and private windows.
- Filling forms for the user, saving new passwords, or any page that is not a login.

## Decided with the user

- Preventing accidental leaks is enough for the first version, with the limits stated in the README.
- `secret` signs in with a tab of its own, a **clean tab**, even if some sites do not work at first.
- The user's own Chrome comes first, with agents that use omp.
- Codes are part of the first version. The user's Keycloak asks for a username and password, and in some cases a code.
- Winning a race against omp's debugger is not good enough. omp has to leave the tab alone.

## What was measured

A throwaway extension, a local Keycloak 26.4 with two apps, and a made-up user. "Agent" is a program that records what it can see in the browser. Everything used plain HTTP on this computer.

| Where | Case | Signed in | Password seen |
|---|---|---|---|
| Test Chromium | Filled in the agent's tab, no protection | Yes | Yes, as it was typed and in the network log |
| Test Chromium | Filled in the agent's tab, refusing if a debugger is attached | Refused | No |
| Test Chromium | Clean tab | Yes, and both apps then worked in the agent's tab | No |
| Test Chromium | Clean tab, agent attaches to every new tab | Refused | No |
| Test Chromium | Clean tab, agent attaches just before the fill | Refused | No |
| Test Chromium | App leads to a look-alike page | Refused | No |
| User's Chrome | Clean tab, omp not attaching | 4 of 4 | Not recorded |
| User's Chrome | Clean tab, omp active | Refused every time | No |
| User's Chrome | The same, pushing omp out with a frame | 1 of 10 | Not recorded |
| Test Chromium | Clean tab, unchanged omp active | 0 of 3 | No |
| Test Chromium | Clean tab, omp changed to leave it alone | 10 of 10, and both apps then worked | No |

What this shows:

- A password filled in a tab that an agent debugs must be treated as seen by the agent.
- omp attaches to every new tab of a profile, about 12 ms after it opens, and keeps doing so after its own tab is closed.
- Each Chrome profile is separate. A sign-in in one does nothing for an agent in another.
- Other extensions also act on login pages. iCloud Passwords disconnected omp, and Malwarebytes blocked the login page because it used HTTP.

### With the finished code

The real extension, helper, service and MCP server, with one service shared by the test programs and software keys instead of Touch ID. A Chromium for testing, Keycloak 26.4 over HTTPS, and small sites for other forms.

| Case | Result |
|---|---|
| Keycloak with a password, and with a password and a code | `signed_in`. Two apps then worked in the agent's tab |
| Username and password on two pages, or a form that a script sends | `signed_in` |
| Wrong password, also in a form that a script sends | `rejected` |
| Keycloak wants a new password | `unknown` |
| An existing session of another user | `already_signed_in` |
| Look-alike site, another realm on the same host, a form for another site, two forms | `refused`, without a prompt |
| A form that would put the password in an address | `refused`, nothing sent |
| A debugger on every new tab, or attached during the approval | `refused` |
| Page changed or tab closed during the approval | `refused` |
| A form in a frame of another site | `already_signed_in`, nothing filled in. The note says that there was no form |

The recorder in the agent's tab found the password only in the control, where it was typed in that tab.

Not measured yet: the changed omp and Touch ID in the user's own Chrome, and other agent tools.

## Approaches

| | Clean tab, agent tool leaves it alone (chosen) | Fill in the agent's tab | `secret` controls the browser without an extension |
|---|---|---|---|
| Agent's debugger is on the page | No | Yes | No, unless it attaches |
| Works with single sign-on | Yes | Yes | Yes |
| Needs a change in agent tools | Those that attach to every tab | They must stop reading during the fill | No |
| Main cost | Sites that keep the session in one tab do not work | Breaks the main goal | Needs an open debugging port, which other programs can use |

## Agent tools

An extension may send `{ omp: "yieldTab", tabId }` to omp's extension. omp disconnects, answers, and refuses the tab until it closes. The answer alone is not trusted: `secret` also checks that no debugger is attached.

This change is written and tested but not yet part of omp. Until it is, sign-in is refused while omp is active in the profile. Other tools that attach to every tab, as Playwright and Puppeteer do by default, are refused in the same way.

## Commands

```sh
secret browser install                     # Adds the helper that Chrome starts, and says how to add the extension
secret browser install --user-data-dir FOLDER   # The same for a Chrome that was started with its own folder
secret browser pair --name work            # Connects one Chrome profile, with an approval
secret browser list
secret browser remove work
secret browser check github --browser work # Opens the start page and says what is there

secret login edit github --start https://app.example.com/ --sign-in https://sso.example.com/realms/staff/
secret access allow claude github --sign-in --browser work --expires 7d
```

- `--start` is where the clean tab begins. `--sign-in` is the only place where the password may be filled. It is the same address if left out. More than one `--sign-in` needs one option each. `--start ""` removes them all. It is part of `login edit`, because a new `login site` could be confused with a login called `site`.
- An address must use HTTPS. Its scheme, host and port must match exactly, and the page's path must start with the given path, at a `/`. **The path matters for Keycloak**, where different realms share one host.
- Setting an address needs an approval, because it decides where a password can go.
- `--sign-in` on `access allow` is a new kind of grant, for a whole login. It gives neither the password nor a code to the agent. It names one paired profile.

## How it works

1. The agent calls `secret_sign_in` with a login name. It cannot give an address.
2. The service checks the grant and that the paired profile is connected.
3. The extension opens an empty tab in the background, asks known agent tools to leave it, and checks for a debugger. Then it opens the start address.
4. When the page has loaded, the extension reports its address and whether it has one login form. The service, not the extension, compares the address with the saved ones.
5. The service asks for approval: `let Claude Code in ~/work sign in to github at sso.example.com, in Chrome "work"`. If the login has a path for single sign-on, the prompt adds that **other sites that use this sign-in open too**.
6. After the approval, the service sends the username and password once, for that tab and page only.
7. The extension checks again that the page is the same and has no debugger. It then fills and submits in one step, so that nothing else runs in between.
8. If the site asks for a code, steps 4 to 7 run again with a separate approval.
9. The extension closes the tab. The agent gets only one of the results below.

Checking the page before asking means that the user is not asked to approve something that would be refused.

| Result | Meaning |
|---|---|
| `signed_in` | The site left the sign-in page and reached the start address's site |
| `already_signed_in` | No form was shown. **The account is not known** and may be a different one. The user may also not be signed in, if the site shows no form on that page |
| `rejected` | The site refused the username, password or code |
| `refused` | With a reason: wrong address, debugger attached, no single login form. If the user refuses, the agent sees `access_denied`, as with the other tools |
| `unknown` | The page did not finish in time, or the site wants something else, such as a new password. The sign-in may have worked, so the agent must not repeat it without asking |

### Submitting

The roadmap said to avoid submitting by default. In a clean tab nobody is there to press the button, and a filled password that waits can be read. So the fill always submits, and only a form that sends to an allowed address is used.

### Trust

- Chrome starts `secret` itself as the helper. The service already accepts only the approved program.
- The helper checks that its parent process is a supported browser with a valid signature from its maker, and the extension ID that Chrome gives it. Neither is enough alone, and neither stops a malicious program that controls the user's Chrome.
- Pairing creates a key in the extension's storage for that profile. Every connection proves that it has the key. Removing a pairing ends its grants.
- Both sides send a protocol version, and refuse a different one.

### The extension

It asks for `nativeMessaging`, `scripting`, `tabs` and `debugger`, and for access to a site only when the user adds a login for it. It uses `debugger` only to see whether a tab is being debugged, but Chrome's warning says more than that, so the install page explains it. It has no settings page and never stores a password.

### Storing addresses

The vault's record already reserves `sites` for this. Backups include them. Older versions must refuse such a backup, not drop the addresses.

### History

History records `mcp/AGENT/FOLDER/sign-in` with the login name, the profile and the result. It never records a full address, because one can contain a token.

## What this protects

| Situation | Result |
|---|---|
| The agent reads its own tab, its screenshots or its network log | It finds no password |
| A page or prompt tricks the agent into asking for a login | The user sees the login, site and agent, and can refuse. The password goes only to the saved address |
| The site redirects to a look-alike page | Refused |
| The agent asks for a login without a grant | Refused, without a prompt |

Still possible, and listed in the README:

- A hostile agent that attaches between the last check and the fill, or that prepared the site before, for example with a service worker.
- A malicious program running as the user that controls or replaces the browser or the extension.
- Another extension with access to the site, or the site itself, reading the password.
- Anything the agent does once it is signed in. Use accounts with few rights.

## Tests

- Every result above, with the local Keycloak: one page, username first, a code, a wrong password, an existing session, and a different user's session.
- Another realm on the same host, another port, HTTP, a similar host name, a redirect, a frame, two forms, and a form that sends elsewhere.
- A debugger that attaches before the tab opens, while the page loads, during the approval and just before the fill.
- The approval cancelled, the tab closed, the page changed during the approval, and the service, helper or browser restarted at each step.
- A recorder must find the password in an unprotected control, so that finding nothing means something.
- Pairing removed, the wrong profile, another extension ID, another parent program, and another protocol version.
- No message, error, history line or argument contains a password or code.
- One live check by the user, in their own Chrome with the changed omp.

## Delivery

One pull request each, each leaving `main` working:

1. Addresses on logins, with backup and restore.
2. The helper, pairing and the extension, which can only open a page and report.
3. The approval, the fill and `secret_sign_in`, for a username and password.
4. Codes, and a username and password on separate pages. **The release waits for this part**, because the user's Keycloak asks for a code in some cases.
5. Documentation, the independent review, the live check and the release.

The change to omp goes to its own project first, because part 3 is of little use to omp users without it.

## Open question

Is the extension published in the Chrome Web Store, or loaded by hand at first? The store keeps the ID and updates reliable but adds a review by Google.
