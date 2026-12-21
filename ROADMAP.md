# Implementation and verification

| Phase | Implemented | Remaining live checks |
|---|---|---|
| 1 Core | Keychain CRUD, list, search, rename, info, copy | Run smoke.sh and check clipboard expiry on a disposable value |
| 2 Execution | Namespaces, explicit variables, profile files | Verify injection from login Keychain |
| 3 Agents | Shared skill, link installer, repo Codex link, fixture integration | Global Codex link and real sessions in Orca, Claude, OMP and Codex |
| 4 Security | Audit attempts, CLI Touch ID checks, production path policy | Check approval and cancellation with Touch ID |
| 5 Convenience | Picker, command completion, import preview and apply | Exercise interactive picker and import to Keychain |
| 6 Broker | Fixed HTTPS GET with biometric approval | Test against an authorized service with a disposable token |

A broker running under a separate OS identity remains future work.
