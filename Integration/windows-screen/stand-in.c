// Stands in for webauthn.dll and a security key. Only a build of the screen that is made for
// windows-screen.ps1 loads it. C:\SecretPerson\key.txt says how the key behaves.
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <bcrypt.h>
#include <ncrypt.h>
#include <stdio.h>
#include <webauthn.h>

#define FOLDER L"C:\\SecretPerson\\"
static const BYTE credential[] = "made-up credential";

static void say(const char *format, ...) {
  va_list all;
  FILE *file = _wfopen(FOLDER L"key-log.txt", L"ab");
  if (!file) return;
  va_start(all, format);
  vfprintf(file, format, all);
  va_end(all);
  fputc('\n', file);
  fclose(file);
}

static void read_mode(char mode[20]) {
  FILE *file = _wfopen(FOLDER L"key.txt", L"rb");
  mode[0] = 0;
  if (file) fscanf(file, "%19s", mode), fclose(file);
}

static void hash(const void *data, DWORD count, BYTE result[32]) {
  BCryptHash(BCRYPT_SHA256_ALG_HANDLE, NULL, 0, (PUCHAR)data, count, result, 32);
}

/// The key stays the same, also for the next program that loads this.
static BCRYPT_KEY_HANDLE key(BYTE blob[104]) {
  BCRYPT_KEY_HANDLE result = NULL;
  ULONG size = 104;
  FILE *file = _wfopen(FOLDER L"key.bin", L"rb");
  if (file) {
    fread(blob, 1, 104, file);
    fclose(file);
    BCryptImportKeyPair(BCRYPT_ECDSA_P256_ALG_HANDLE, NULL, BCRYPT_ECCPRIVATE_BLOB, &result, blob, 104, 0);
    return result;
  }
  BCryptGenerateKeyPair(BCRYPT_ECDSA_P256_ALG_HANDLE, &result, 256, 0);
  BCryptFinalizeKeyPair(result, 0);
  BCryptExportKey(result, NULL, BCRYPT_ECCPRIVATE_BLOB, blob, 104, &size, 0);
  file = _wfopen(FOLDER L"key.bin", L"wb");
  fwrite(blob, 1, 104, file);
  fclose(file);
  return result;
}

static HRESULT asked(HWND window, const char *what, const wchar_t *party, DWORD verification, const char *mode) {
  wchar_t desktop[64] = L"";
  DWORD size, process = 0;
  HDESK input = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
  if (input) GetUserObjectInformationW(input, UOI_NAME, desktop, sizeof desktop, &size);
  GetWindowThreadProcessId(window, &process);
  say("%s for %ls on %ls, verification %lu, own window %d, mode %s", what, party, desktop, verification,
    process == GetCurrentProcessId(), mode);
  if (!strcmp(mode, "cancelled")) return NTE_USER_CANCELLED;
  return S_OK;
}

HRESULT WINAPI WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable(BOOL *is) {
  *is = TRUE;
  return S_OK;
}
HRESULT WINAPI WebAuthNGetCancellationId(GUID *id) {
  memset(id, 7, sizeof *id);
  return S_OK;
}
static volatile LONG ended;
HRESULT WINAPI WebAuthNCancelCurrentOperation(const GUID *id) {
  say("cancelled %d", id->Data1 == 0x07070707);
  InterlockedExchange(&ended, 1);
  return S_OK;
}
void WINAPI WebAuthNFreeCredentialAttestation(PWEBAUTHN_CREDENTIAL_ATTESTATION made) { (void)made; }
void WINAPI WebAuthNFreeAssertion(PWEBAUTHN_ASSERTION made) { (void)made; }

HRESULT WINAPI WebAuthNAuthenticatorMakeCredential(
  HWND window, PCWEBAUTHN_RP_ENTITY_INFORMATION party, PCWEBAUTHN_USER_ENTITY_INFORMATION user,
  PCWEBAUTHN_COSE_CREDENTIAL_PARAMETERS kinds, PCWEBAUTHN_CLIENT_DATA data,
  PCWEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS how, PWEBAUTHN_CREDENTIAL_ATTESTATION *made)
{
  static WEBAUTHN_CREDENTIAL_ATTESTATION answer;
  static BYTE bytes[200], blob[104];
  char mode[20];
  (void)user, (void)data;
  read_mode(mode);
  HRESULT result = asked(window, "make", party->pwszId, how->dwUserVerificationRequirement, mode);
  if (FAILED(result)) return result;
  // Some computers offer only RS256.
  if (!strcmp(mode, "rs256")) {
    for (DWORD i = 0; i < kinds->cCredentialParameters; i++)
      if (kinds->pCredentialParameters[i].lAlg == WEBAUTHN_COSE_ALGORITHM_RSASSA_PKCS1_V1_5_WITH_SHA256)
        say("RS256 was asked for");
    return NTE_NOT_SUPPORTED;
  }
  key(blob);
  BYTE *next = bytes;
  char name[100];
  snprintf(name, sizeof name, "%ls", party->pwszId);
  hash(name, (DWORD)strlen(name), next);
  next += 32;
  *next++ = 0x41 | (how->dwAuthenticatorAttachment == WEBAUTHN_AUTHENTICATOR_ATTACHMENT_PLATFORM ? 4 : 0)
    | (!strcmp(mode, "synced") ? 0x18 : 0);
  memset(next, 0, 20);
  next += 20;
  *next++ = 0;
  *next++ = sizeof credential - 1;
  memcpy(next, credential, sizeof credential - 1);
  next += sizeof credential - 1;
  memcpy(next, "\xa5\x01\x02\x03\x26\x20\x01\x21\x58\x20", 10);
  memcpy(next + 10, blob + 8, 32);
  memcpy(next + 42, "\x22\x58\x20", 3);
  memcpy(next + 45, blob + 40, 32);
  next += 77;
  answer = (WEBAUTHN_CREDENTIAL_ATTESTATION){.dwVersion = 1, .pbAuthenticatorData = bytes,
    .cbAuthenticatorData = (DWORD)(next - bytes)};
  *made = &answer;
  return S_OK;
}

/// One number as DER wants it.
static BYTE *number(BYTE *to, const BYTE *from) {
  int skip = 0;
  while (skip < 31 && from[skip] == 0) skip++;
  int extra = from[skip] & 0x80 ? 1 : 0;
  *to++ = 2;
  *to++ = (BYTE)(32 - skip + extra);
  if (extra) *to++ = 0;
  memcpy(to, from + skip, 32 - skip);
  return to + 32 - skip;
}

HRESULT WINAPI WebAuthNAuthenticatorGetAssertion(
  HWND window, LPCWSTR party, PCWEBAUTHN_CLIENT_DATA data, PCWEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS how,
  PWEBAUTHN_ASSERTION *made)
{
  static WEBAUTHN_ASSERTION answer;
  static BYTE bytes[69], raw[64], signature[80], blob[104];
  char mode[20], name[100];
  read_mode(mode);
  HRESULT result = asked(window, "sign", party, how->dwUserVerificationRequirement, mode);
  if (FAILED(result)) return result;
  if (!how->pAllowCredentialList || how->pAllowCredentialList->cCredentials != 1
    || how->pAllowCredentialList->ppCredentials[0]->cbId != sizeof credential - 1
    || memcmp(how->pAllowCredentialList->ppCredentials[0]->pbId, credential, sizeof credential - 1))
    return NTE_NOT_FOUND;
  // As a real one waits for the finger.
  InterlockedExchange(&ended, 0);
  for (int i = 0; !strcmp(mode, "waiting") && !ended && i < 1000; i++) Sleep(50);
  if (ended) return HRESULT_FROM_WIN32(ERROR_CANCELLED);
  snprintf(name, sizeof name, "%ls", party);
  hash(name, (DWORD)strlen(name), bytes);
  bytes[32] = how->dwAuthenticatorAttachment == WEBAUTHN_AUTHENTICATOR_ATTACHMENT_PLATFORM ? 5 : 1;
  memset(bytes + 33, 0, 4);
  // What another program got from the same key for a prompt of its own.
  if (!strcmp(mode, "foreign")) hash("something else", 14, bytes + 37);
  else hash(data->pbClientDataJSON, data->cbClientDataJSON, bytes + 37);
  BYTE digest[32];
  ULONG size;
  hash(bytes, 69, digest);
  BCryptSignHash(key(blob), NULL, digest, 32, raw, 64, &size, 0);
  BYTE *end = number(number(signature + 2, raw), raw + 32);
  signature[0] = 0x30;
  signature[1] = (BYTE)(end - signature - 2);
  answer = (WEBAUTHN_ASSERTION){.dwVersion = 1, .pbAuthenticatorData = bytes, .cbAuthenticatorData = 37,
    .pbSignature = signature, .cbSignature = (DWORD)(end - signature)};
  *made = &answer;
  return S_OK;
}
