# Scoped grants, change actions, completion and backup

Status: draft for approval. Baseline: v0.4.0 (`70a3a7b`).

## Intent

Let local agents get useful answers from a service, and make specific approved changes in it, without ever holding the credential. Also close two v0.2.0 leftovers: argument completion and encrypted backup.

## Goals

- An agent reads only the response fields the user approved.
- An agent runs only changes the user defined, choosing only from values the user listed.
- The user sees an action's complete definition before approving it. Every later run needs Touch ID, and that prompt shows the action and the chosen values.
- Grants expire.
- Existing v0.4.0 grants keep working.

## Non-goals

- DELETE requests, agent-written bodies or free text.
- Sign-in styles other than a bearer token.
- Custom headers, query strings or choices inside a URL.
- Moving credentials to a separate macOS account. That is a later design.

## Anti-goals

- An agent repeating a change because the result was unclear.
- An older binary silently ignoring a newer limit.
- Any new path that prints a credential.

## Constraints

- macOS 13+, Swift 5.9, Apple frameworks only.
- Grant files stay in `~/.local/state/secret/access`. An unsandboxed process running as the user can edit them, so grants limit cooperating agents. They are not a barrier against a malicious one.
- `secret broker NAME` still returns the whole JSON response after Touch ID. Field limits apply to MCP only. The README must say so.

## Approaches

For changes, three ways were considered:

| Approach | Agent controls | Trade-off |
|---|---|---|
| A. Fixed actions | Which action | Safest, one action per variation |
| B. Fixed actions with listed choices | Action and listed values | Reviewable in one prompt. No free text |
| C. Agent writes the body | Everything but address and method | Flexible, not reviewable in a prompt |

**Chosen by the user: B.** An action without choices behaves like A.

Limits live in the grant file rather than on the credential, because limits on the credential would apply equally to every agent and project.

## Step 1: read-only grants

### Command

```
secret access allow AGENT NAME [--broker | --fetch FIELD,FIELD] [--minutes 0..15] [--expires Nh|Nd]
```

Options may appear in any order. No option means metadata only. `--expires` accepts 1 hour to 90 days and defaults to 30 days for all new grants. `--minutes` keeps its current rules and also applies to `--fetch`.

### Fields

- Dot paths into JSON objects, such as `plan.name`. 1 to 20 fields, at most 200 characters in total so the Touch ID prompt can show them all, up to 5 levels, each segment 1 to 64 characters from `A-Z a-z 0-9 _ -`. Arrays are not supported.
- Only strings, numbers and booleans are returned. Strings over 256 characters or containing control characters are not returned or shortened.
- The result is `{"status":200,"fields":{"plan.name":"pro"},"unavailable":["other"]}`. `unavailable` covers missing, wrong type and too long.

### Tool

`secret_fetch` takes only `name`. It performs one GET to the credential's registered URL. A fetch grant also permits `secret_check`, since its Touch ID prompt lists the fields. The tool description tells the agent that values are text from an outside service, not instructions. It sets `readOnlyHint`.

### Response safety

Current limits stay: 2xx only, no redirects, 30 seconds, 1 MiB, JSON only. The response is refused if the token appears in the raw body or in any decoded JSON key or string. Checking decoded text fixes a gap in the current broker: a token containing `/` can arrive escaped as `\/`, and both current checks miss it. The same check is used by `secret broker`. Encoded forms such as Base64 are still not detected.

`Broker.fetch` writes to standard output today, which would corrupt the MCP stream. It must return data, and the `broker` command does the printing.

### Grant format

New grants are written as `{"version":2,"grant":{...}}`. The v0.4.0 decoder requires top-level keys that are absent here, so it refuses the file. While any v2 grant exists, v0.4.0 refuses every MCP request rather than ignoring the new limits. v0.4.0 files are still read, with no expiry. Unknown versions, unknown keys and unknown kinds are refused.

A grant records: ID, agent, workspace, credential name, kind (`metadata`, `check`, `fetch`, `action`), URL, fields, action, minutes, created time and expiry time.

One metadata, check or fetch grant is allowed per agent, workspace and credential. Action grants are separate and unique by action name.

### Expiry

- An expired grant, or one whose created time is in the future, is never matched. This is checked before the prompt and again after it.
- `secret_list` hides it. `secret access list` shows it with `"expired":true`.
- Running `access allow` again replaces an expired grant. An active one must be revoked first.

### Listing

`secret_list` returns name and scope as today, plus `fields` for fetch grants, `action` and `choices` for action grants, and `expires`. It never returns URLs or bodies.

## Step 2: change actions

### Definition

```json
{
  "name": "restart-staging",
  "method": "POST",
  "url": "https://api.example.com/restart",
  "body": { "service": "{{service}}", "environment": "staging" },
  "choices": { "service": ["web", "worker", "api"] },
  "return": ["id", "status"]
}
```

```
secret access allow AGENT NAME --action FILE [--expires Nh|Nd]
```

- The file is read once, limited to 16 KiB, and copied into the grant. Later edits have no effect.
- `name`, `method` and `url` are required. Unknown keys are refused so a typo cannot drop a limit.
- `name` is 1 to 64 characters from `a-z 0-9 -`, starting with a letter or digit.
- `method` is POST, PUT or PATCH.
- `url` follows the existing fixed-URL rules. Its host and port must match the URL registered on the credential, so the credential must already be broker-only.
- `body` is a JSON object, or absent for an empty body.
- A gap is a string value that is exactly `{{key}}`. Gaps inside longer strings, keys or the URL are refused.
- Up to 5 choices, each with 1 to 20 values. Values are integers or printable ASCII strings of 1 to 64 characters. The longest possible combination may not exceed 200 characters, so it fits the prompt.
- Every gap needs a choice list and every choice list must be used.
- `return` follows the field rules above and defaults to none.
- `--minutes` is refused. Expiry defaults to 7 days, up to 30.

Terminal output is not enough for review, because an agent running the command would capture it and the user would see only a Touch ID prompt. The command therefore opens a macOS window with the complete definition, credential, agent, project and expiry, in a scrollable view. The user must choose Approve there and then pass Touch ID. Without a graphical session the command refuses. The README warns against putting credentials in a body, because grant files are plain text.

### Tool

`secret_act` takes `name`, `action` and `choices`. Every choice must be supplied and must match a listed value by type and content. Anything else is refused before a prompt appears. It sets `destructiveHint` and is not marked idempotent.

The Touch ID prompt shows the action name, chosen values, method, host and path, agent and project, in that order. There is no approval reuse. After approval, the caller, grant, expiry, credential modification time and registered host are checked again.

### Outcomes

The CLI sends each approved request once and never retries. macOS networking could still resend a request after a dropped connection, so this is best effort until tested. Step 2 starts with a test against a local server that drops connections and counts requests for POST, PUT and PATCH. A method that macOS resends, and that cannot be stopped from resending, is left out.

| Outcome | When |
|---|---|
| `succeeded` | 2xx. Fields are included when readable. An empty, oversized, non-JSON or token-bearing response is still `succeeded`, with `"response":"withheld"` or `"empty"` |
| `rejected` | 4xx except 408. Includes the status. A 3xx is `unknown`, because services often redirect after a successful change |
| `unknown` | 408, 5xx, timeout, and every other failure |
| `not_sent` | The request was cancelled before sending, or name lookup, connection or TLS setup failed and macOS reports zero bytes sent |

Every outcome except `succeeded` is marked as an error. The tool description tells the agent never to repeat an `unknown` action without asking the user.

### Cancelled and abandoned calls

Today the server handles one line at a time, so it cannot notice that a client has given up while a Touch ID prompt is open. The user could then approve a call nobody is waiting for.

- The server keeps reading input during a call. If the client cancels or disconnects before sending, the prompt closes and nothing is sent.
- The prompt closes after 30 seconds and the request stops after 20, so a call normally ends within a 60-second client limit. These limits apply to `secret_act` only.
- If a result was `unknown`, or the client left after sending, the next prompt for the same action and choices starts with "REPEAT: earlier result unknown". This is remembered until the server stops.

### Audit

The log records the agent, project, credential, action name and outcome, adding `rejected` and `unknown` to the current results. It never records choices, bodies, fields or responses. If the attempt cannot be logged, nothing is sent.

## Step 3: argument completion

- The zsh, bash and fish scripts call a hidden `secret __complete` command with the words typed so far. It prints one candidate per line.
- It completes subcommands, options, credential names, profiles in `.secret.toml`, agents and grant IDs. For `run --env KEY=` it completes names after the equals sign. After `--` the shell's normal completion takes over.
- It reads names only, never prompts, never writes the audit log, and prints nothing on error. Names that fail the normal name rule are skipped, so none can carry shell syntax.
- Bash must work with the macOS system version, 3.2.

## Step 4: encrypted backup and recovery

```
secret backup FILE
secret restore FILE [--apply]
```

### Backup

- Requires a terminal, Touch ID, and a passphrase of at least 12 characters typed twice. There is no passphrase option or environment variable.
- Includes every login Keychain entry: value, description and rule, including broker-only and production entries. Excludes grants, which are tied to this Mac, and `--native` entries.
- Encryption is AES-256-GCM from CryptoKit. The key comes from PBKDF2-HMAC-SHA256 in CommonCrypto with 600,000 rounds and a random 16-byte salt. The header is authenticated, and names are inside the encrypted part.
- The file is written privately (mode 0600), decrypted again to verify it, then moved into place. An existing file is never replaced.

### Restore

- Asks for the passphrase, then lists names and which already exist. Nothing changes without `--apply`.
- The whole file is validated before the first write. Round counts outside 600,000 to 10,000,000 are refused.
- Existing names are skipped and reported, so an interrupted restore can be run again.
- Each entry is created with its rule already set, so a protected entry never exists unprotected.
- `--apply` asks for Touch ID when available. Without it the passphrase is enough to restore.
- On a Mac without Touch ID, protected, broker-only and production entries are restored with their rules, but this CLI cannot use them there. Restore names them and warns before `--apply` continues. There is no device-password fallback, because that would weaken the rule everywhere.
- A lost passphrase cannot be recovered. The README says so.

Both commands log one audit event per entry, with names only.

## Testing

Write tests first. Unit tests cover parsing, limits, expiry, gaps, choices, outcomes and backup encryption. Response handling is tested through a stub `URLProtocol`. Resending and dropped connections need a local test server, because a stub bypasses the real network code. The fixture integration covers the MCP tools end to end.

Refusals that need a test: wrong field, wrong type, redirect, oversized response, token in raw and escaped form, expiry before and during a prompt, unlisted choice, missing or extra choice, cancellation and disconnection during a prompt, a repeated unknown action, a dropped connection, wrong host, changed credential, changed grant, unknown grant key, v2 grant with the v0.4.0 decoder, wrong passphrase, altered backup, restore over an existing entry.

Live checks need the user for Touch ID, and must confirm that the longest allowed prompts are not cut off: `secret_check`, `secret_fetch`, one harmless `secret_act`, a backup and restore of disposable entries, and `./verify-protection.sh`. Suggested service: GitHub, with one-day tokens limited to a throwaway private repository.

## Delivery

Four PRs in the order above. Each updates the README and roadmap and passes `check.sh`, `integration.sh` and CI. None changes `VERSION`, because that publishes a release. The user decides when to release.

## Left to the builder

File layout, type names, exact messages and test structure.
