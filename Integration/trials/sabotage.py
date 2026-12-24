"""Switches one protection of the Windows part off. Only for a run that shows which check notices it."""
import sys

C = "Sources/WindowsCalls/WindowsCalls.c"
V = "Sources/VaultWindows/"
L = "Sources/SecretScreen/launcher.c"
S = "Sources/SecretScreen/screen.c"
CASES = {
    "empty-write": (C, "return count > 0 || WaitForSingleObject(event, 0) != WAIT_OBJECT_0 ?", "return count > 0 ?"),
    "unknown-vault": (V + "Identity.swift", "guard vaults.isSubset(of: numbers.values) else", "guard vaults.count >= 0 else"),
    "two-users-one-vault": (V + "Identity.swift", "numbers.updateValue(number, forKey: sid) == nil", "numbers.updateValue(number, forKey: sid) != 1"),
    "crash-reports": (C, " | SEM_NOGPFAULTERRORBOX", ""),
    "crash-heap": (C, "if (FAILED(WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP))) return ERROR_NOT_SUPPORTED;", ""),
    "library-folders": (C, "return SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32)\n    ? 0\n    : failed();", "return 0;"),
    "stop-waits": (V + "PipeHost.swift", "    work.stop(seconds: 25)\n", ""),
    "logged-reason": (V + "WindowsService.swift", "    win_log_error(wide(ServiceAccount.name), wide(reason))\n", "    _ = reason\n"),
    "one-chip-key": (V + "ChipKeys.swift", "\"\\(name)-\" + number.map { String(format: \"%02x\", $0) }.joined()", "\"\\(name)-one\""),
    "early-key": (C, "  if (is_starting) return ERROR_NOT_READY;\n", ""),
    "first-pipe": (C, "(first ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0)", "(first ? 0 : 0)"),
    "remote": (C, " | PIPE_REJECT_REMOTE_CLIENTS", ""),
    "more-pipes": (V + "Pipe.swift", "(A;;0x120083;;;\\(clients", "(A;;0x120087;;;\\(clients"),
    "apps": (V + "Pipe.swift", "(A;;0x120083;;;\\(clients", "(A;;0x120083;;;AC)(A;;0x120083;;;\\(clients"),
    "low-integrity": (V + "Pipe.swift", "(A;;FA;;;\\(owner))\"\n    return try Pipe", "(A;;FA;;;\\(owner))S:(ML;;NW;;;LW)\"\n    return try Pipe"),
    "pipe-owner": (C, "if (!owner || !EqualSid(owner, expected))", "if (!owner)"),
    "only-identified": (C, "| SECURITY_IDENTIFICATION,", "| SECURITY_IMPERSONATION,"),
    "same-user": (V + "PipeHost.swift", "(try? pipe.caller())?.sid == caller.sid", "(try? pipe.caller()) != nil"),
    "size": (V + "Pipe.swift", "guard 1...limit ~= count", "guard count > 0"),
    "size-zero": (V + "Pipe.swift", "guard 1...limit ~= count", "guard 0...limit ~= count"),
    "time": (V + "Pipe.swift", "Self.milliseconds(left())", "UInt32.max"),
    "silent": (V + "PipeHost.swift", "static let maximumUnknown = 64", "static let maximumUnknown = 100_000"),
    "account": (V + "Identity.swift", "guard try current() == sid else", "guard try current() != \"\" else"),
    "restricted": (V + "Identity.swift", "&isRestricted) == 0, isRestricted != 0,", "&isRestricted) == 0,"),
    "privileges": (V + "Identity.swift", "win_extra_privileges(&privileges) == 0, privileges == 0", "win_extra_privileges(&privileges) == 0"),
    "private-files": (C, "    *is_private = good;", "    *is_private = good || 1;"),
    "file-owner": (C, "int good = owner && is_trusted(owner, own) && list;", "int good = owner && list;"),
    "hard-links": (V + "WindowsFiles.swift", "info.links == 1, ", ""),
    "links": (C, "FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);", "FILE_ATTRIBUTE_NORMAL | FILE_FLAG_BACKUP_SEMANTICS, NULL);"),
    "exact-name": (V + "WindowsFiles.swift", "return name.elementsEqual(file.lastPathComponent.utf16)", "return !name.isEmpty"),
    "special-names": (V + "WindowsFiles.swift", "    guard !name.isEmpty, name.utf16.count <= 200,", "    if !name.isEmpty { return true }\n    guard !name.isEmpty, name.utf16.count <= 200,"),
    "folder-access": (V + "WindowsFiles.swift", "\"O:\\(owner)D:P(A;OICI;FA;;;SY)", "\"O:\\(owner)D:P(A;OICI;FR;;;BU)(A;OICI;FA;;;SY)"),
    "file-access": (V + "WindowsFiles.swift", "\"O:\\(owner)D:P(A;;FA;;;SY)", "\"O:\\(owner)D:P(A;;FR;;;BU)(A;;FA;;;SY)"),
    "tries-again": (V + "WindowsFiles.swift", "for _ in 1..<max(tries, 2) {", "for _ in 0..<0 {"),
    "exportable-key": (C, "NCRYPT_EXPORT_POLICY_PROPERTY, 0)", "NCRYPT_EXPORT_POLICY_PROPERTY, 3)"),
    "shell-age": (V + "WindowsComputer.swift", "shell.started <= own.started, ", ""),
    "broken-client": (V + "PipeClient.swift", "      isBroken = true\n", ""),
    "first-connection": (V + "PipeHost.swift", "var next = first.take()", "var next: Pipe? = pipe"),
    "one-program": (V + "PipeHost.swift", "var maximumSilent = 8", "var maximumSilent = 100_000"),
    "client-messages": (V + "PipeHost.swift", "default: return reply(Self.unsupported)", "default: request = nil"),
    "administrators-pipe": (V + "Pipe.swift", "case administrators = \"BA\"", "case administrators = \"WD\""),
    "administrators-both": (V + "Pipe.swift", "case administrators = \"BA\"", "case administrators = \"WD\"", V + "PipeHost.swift", "caller.isAdministrator else", "true else"),
    "hello-own-account": (V + "Setup.swift", "guard isOwn else", "guard isOwn || true else"),
    "copied-keys": (V + "Setup.swift", "& 0x08 == 0 else", "& 0x08 != 1 else"),
    "one-setup": (V + "Setup.swift", "      return !isBusy\n", "      return true\n"),
    "last-confirmation": (V + "Setup.swift", "guard answer == .confirmed else { throw Denied(\"Nothing was changed\") }", "_ = answer", V + "Setup.swift", "let answer = try shown.ask(", "let answer = try? shown.ask("),
    "persons-only": (C, "if (!error && kind != SidTypeUser) error = ERROR_NO_SUCH_USER;", ""),
    "one-question": (V + "Questions.swift", "      isBusy = true\n", ""),
    "closed-client": (V + "Questions.swift", "    its?.cancel()\n", ""),
    "hidden-signs": (V + "Screen.swift", "        return \"\\u{fffd}\"", "        return String(scalar)"),
    "administrator-warning": (V + "Setup.swift", "(isOwn ? AdministratorWarning.text + \"\\n\\n\" : \"\")", "\"\""),
    "key-window-warning": (V + "Setup.swift", 'text: start + KeyWindowWarning.text + "\\n\\n"', "text: start"),
    "more-pipes-full": (V + "Pipe.swift", "(A;;0x120083;;;\\(clients", "(A;;0x12019f;;;\\(clients"),
    "crash-both": (C, " | SEM_NOGPFAULTERRORBOX", "", C, "if (FAILED(WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP))) return ERROR_NOT_SUPPORTED;", ""),
    "small-pipe": (L, "(A;;0x120083;;;S-1-5-80-1366947917-4160540863-4181564779-3323764380-959008761)", "(A;;0x120083;;;AU)"),
    "small-rights": (L, "if (!check_rights()) return ERROR_ACCESS_DENIED;", "check_rights();"),
    "small-first": (L, "(win_text)access, 1, &next)", "(win_text)access, 0, &next)"),
    "small-digits": (L, "if (i == 0 ? text[i] != 'S' : !is_digit && text[i] != '-') return NULL;", "(void)is_digit;"),
    "small-session": (L, "&& EqualSid(((TOKEN_USER *)buffer)->User.Sid, user);", "&& user;"),
    "small-locked": (L, "return is_open ? 0 : LOCKED;", "return is_open || 1 ? 0 : LOCKED;"),
    "helper-privileges": (L, "DISABLE_MAX_PRIVILEGE, 1, &off", "0, 1, &off"),
    "helper-group": (L, "DISABLE_MAX_PRIVILEGE, 1, &off", "DISABLE_MAX_PRIVILEGE, 0, &off"),
    "helper-token": (L, "HANDLE token = token_for(session)", "HANDLE token = NULL; WTSQueryUserToken(session, &token); HANDLE none = token_for(session)"),
    "screen-access": (S, "D:P(A;;GA;;;SY)", "D:P(A;;GA;;;WD)"),
    "screen-left": (S, "if (is_shown() != 1) finish(SWITCHED_AWAY);", ""),
    "screen-time": (S, "if (now >= deadline) finish(TIME_IS_UP);", ""),
    "screen-early": (S, "usable = GetTickCount64() + 1000;", "usable = 0; for (int i = HELLO; i <= CONFIRM; i++) if (control(i)) EnableWindow(control(i), TRUE);"),
    "screen-clipboard": (S, "case WM_PASTE: case WM_COPY: case WM_CUT: case WM_CONTEXTMENU: case WM_DROPFILES: case EM_UNDO: return 0;", ""),
    "screen-twice": (S, "is_new() && wcscmp(first, second)", "0"),
    "screen-cancel-key": (S, "if (win_pipe_wait(pipe, wait->done)) win_credential_cancel(wait->cancellation);", "win_pipe_wait(pipe, wait->done);"),
    "exact-key": ("Sources/WindowsCalls/WebAuthn.c", ".pAllowCredentialList = &allowed,", ".pAllowCredentialList = NULL,"),
    "hello-verifies": ("Sources/WindowsCalls/WebAuthn.c", "WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED", "WEBAUTHN_USER_VERIFICATION_REQUIREMENT_DISCOURAGED"),
}

D = "Sources/WindowsCalls/Commands.c"
NEW = {
    "web-level": (D, "    || !SetTokenInformation(*token, TokenIntegrityLevel, &level, sizeof level)\n", ""),
    "web-process": (D, "command, &access, &access, TRUE,", "command, NULL, NULL, TRUE,"),
    "web-threads": (D, "\n    || !SetTokenInformation(*token, TokenDefaultDacl, &usual, sizeof usual)", ""),
    "web-one-process": (D, "new_job(JOB_OBJECT_LIMIT_ACTIVE_PROCESS | ", "new_job("),
    "web-memory": (D, "JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_PROCESS_MEMORY", "JOB_OBJECT_LIMIT_ACTIVE_PROCESS"),
    "web-clients": (V + "Pipe.swift", "Clients(account: ServiceAccount.sid)", "Clients(account: \"AU\")"),
    "web-first": (V + "WebHelper.swift", "listen(first: true)", "listen(first: false)"),
    "web-owner": (V + "WebHelper.swift", "owner: WebAccount.sid, seconds: 5", "owner: \"S-1-5-32-544\", seconds: 5"),
    "web-caller": (V + "WebHelper.swift", "guard try pipe.caller().sid == account else", "guard try pipe.caller().sid != \"\" else"),
    "web-maximum": (V + "WebHelper.swift", "count < maximum else", "count >= 0 else"),
    "web-rights": (V + "WindowsService.swift", "do { try ServiceAccount.check(WindowsService.account.sid) }", "do { if WindowsService.account.sid == ServiceAccount.sid { try ServiceAccount.check() } }"),
    "clip-history": (D, "for (int i = 0; i < 3; i++) {\n    UINT", "for (int i = 0; i < 0; i++) {\n    UINT"),
    "clip-other": (D, "if (same && !EmptyClipboard())", "(void)same; if (!EmptyClipboard())"),
    "one-line": (V + "Console.swift", "if oneLine, moreTextFollows()", "if oneLine, false"),
    "console-restored": (V + "Console.swift", "defer { win_keys_end(former) }", ""),
    "current-folder": (V + "Launch.swift", ".filter(UserPath.isFull)", ""),
    "batch-signs": (V + "Launch.swift", "|| \"\\\"%\".unicodeScalars.contains($0)", ""),
    "batch-quotes": (V + "Launch.swift", "word.unicodeScalars.allSatisfy(plain.contains)", "!word.contains(\" \")"),
    "batch-delayed": (V + "Launch.swift", "/v:off", "/v:on"),
    "backup-replaces": (V + "BackupFile.swift", "wide(UserPath.long(path)), 0) == 0", "wide(UserPath.long(path)), 1) == 0"),
    "backup-access": (V + "BackupFile.swift", "D:P(A;;FA;;;\\(owner))", "D:P(A;;FR;;;BU)(A;;FA;;;\\(owner))"),
    "change-lock": (D, "GENERIC_READ | GENERIC_WRITE, 0, &attributes, OPEN_ALWAYS", "GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &attributes, OPEN_ALWAYS"),
    "program-ends": (D, "if (job) AssignProcessToJobObject(job, made.hProcess);", ""),
    "program-breakaway": (D, "new_job(JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK, 0)", "new_job(0, 0)"),
    "small-threads": (L, "if (worker) CloseHandle(worker);", "if (worker) { WaitForSingleObject(worker, INFINITE); CloseHandle(worker); }"),
    "small-turn": (L, "if (WaitForMultipleObjects(2, both, FALSE, longest) == WAIT_OBJECT_0) {", "(void)both; if (1) {"),
    "small-here": (L, "    problem = find_session(user, &session);\n    if (!problem) problem = HERE;", "    problem = HERE;"),
}
CASES.update(NEW)

if sys.argv[1] == "list":
    import json
    print(json.dumps([{"name": n, "part": "screen" if c[0] in (L, S) or "WebAuthn" in c[0] else "service"} for n, c in (NEW if 'new' in sys.argv else CASES).items()] + [{"name": "nothing-service", "part": "service"}, {"name": "nothing-screen", "part": "screen"}]))
elif not sys.argv[1].startswith("nothing"):
    case = CASES[sys.argv[1]]
    for path, old, new in (case[i:i + 3] for i in range(0, len(case), 3)):
        text = open(path, encoding="utf-8", newline="").read().replace("\r\n", "\n")
        assert old in text, (sys.argv[1], old)
        if "check" not in sys.argv:
            open(path, "w", encoding="utf-8", newline="\n").write(text.replace(old, new))
