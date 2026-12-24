#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define UNICODE
#include <windows.h>
#include <stdlib.h>
#include <webauthn.h>

#include "WindowsCalls.h"

// Windows Hello and security keys. Windows shows its own window, on the normal desktop, and talks to the key.
// What comes back proves nothing by itself: the service checks the signature.

typedef HRESULT(WINAPI *Make)(
  HWND, PCWEBAUTHN_RP_ENTITY_INFORMATION, PCWEBAUTHN_USER_ENTITY_INFORMATION, PCWEBAUTHN_COSE_CREDENTIAL_PARAMETERS,
  PCWEBAUTHN_CLIENT_DATA, PCWEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS, PWEBAUTHN_CREDENTIAL_ATTESTATION *);
typedef HRESULT(WINAPI *Get)(
  HWND, LPCWSTR, PCWEBAUTHN_CLIENT_DATA, PCWEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS, PWEBAUTHN_ASSERTION *);
typedef void(WINAPI *FreeAttestation)(PWEBAUTHN_CREDENTIAL_ATTESTATION);
typedef void(WINAPI *FreeAssertion)(PWEBAUTHN_ASSERTION);
typedef HRESULT(WINAPI *Available)(BOOL *);
typedef HRESULT(WINAPI *Cancellation)(GUID *);
typedef HRESULT(WINAPI *Cancel)(const GUID *);

#ifdef SECRET_STAND_IN
// Only for Integration/windows.ps1, which has no security key. Package.swift never defines it. System32 too,
// or on ARM64 the stand-in's own imports (USER32, bcrypt) are searched only beside it and the load fails.
#define LIBRARY L"secret-stand-in.dll"
#define PLACE (LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32)
#else
#define LIBRARY L"webauthn.dll"
#define PLACE LOAD_LIBRARY_SEARCH_SYSTEM32
#endif

static FARPROC function(const char *name) {
  // Older versions of Windows do not have it.
  static HMODULE library;
  if (!library) library = LoadLibraryExW(LIBRARY, NULL, PLACE);
  return library ? GetProcAddress(library, name) : NULL;
}
#define FIND(type, name) ((type)(void *)function(name))

/// Copies one part of the answer, if there is room.
static int copy(win_bytes *to, const BYTE *from, DWORD count) {
  if (count == 0 || count > sizeof to->data) return 0;
  memcpy(to->data, from, count);
  to->count = count;
  return 1;
}

uint32_t win_hello_available(int *available) {
  Available ask = FIND(Available, "WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable");
  BOOL is = FALSE;
  *available = 0;
  if (!ask) return ERROR_NOT_SUPPORTED;
  HRESULT result = ask(&is);
  *available = is != FALSE;
  return SUCCEEDED(result) ? 0 : (uint32_t)result;
}

uint32_t win_credential_cancellation(uint8_t id[16]) {
  Cancellation get = FIND(Cancellation, "WebAuthNGetCancellationId");
  return get ? (uint32_t)get((GUID *)id) : ERROR_NOT_SUPPORTED;
}

void win_credential_cancel(const uint8_t id[16]) {
  Cancel cancel = FIND(Cancel, "WebAuthNCancelCurrentOperation");
  if (cancel) cancel((const GUID *)id);
}

uint32_t win_credential_new(
  void *window, int is_hello, win_text party, win_text user, const void *client_data, uint32_t count,
  uint32_t milliseconds, win_bytes *authenticator_data)
{
  Make make = FIND(Make, "WebAuthNAuthenticatorMakeCredential");
  FreeAttestation release = FIND(FreeAttestation, "WebAuthNFreeCredentialAttestation");
  if (!make || !release) return ERROR_NOT_SUPPORTED;
  WEBAUTHN_RP_ENTITY_INFORMATION who = {
    .dwVersion = WEBAUTHN_RP_ENTITY_INFORMATION_CURRENT_VERSION, .pwszId = (PCWSTR)party, .pwszName = L"secret"};
  BYTE id[16];
  GUID random;
  if (FAILED(CoCreateGuid(&random))) return ERROR_GEN_FAILURE;
  memcpy(id, &random, sizeof id);
  WEBAUTHN_USER_ENTITY_INFORMATION person = {
    .dwVersion = WEBAUTHN_USER_ENTITY_INFORMATION_CURRENT_VERSION, .cbId = sizeof id, .pbId = id,
    .pwszName = (PCWSTR)user, .pwszDisplayName = (PCWSTR)user};
  // Only the kind that the service can check. Windows then says so if a key has no such kind.
  WEBAUTHN_COSE_CREDENTIAL_PARAMETER one = {
    WEBAUTHN_COSE_CREDENTIAL_PARAMETER_CURRENT_VERSION, WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
    WEBAUTHN_COSE_ALGORITHM_ECDSA_P256_WITH_SHA256};
  WEBAUTHN_COSE_CREDENTIAL_PARAMETERS kinds = {1, &one};
  WEBAUTHN_CLIENT_DATA data = {
    WEBAUTHN_CLIENT_DATA_CURRENT_VERSION, count, (PBYTE)client_data, WEBAUTHN_HASH_ALGORITHM_SHA_256};
  WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS how = {
    .dwVersion = WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_3,
    .dwTimeoutMilliseconds = milliseconds,
    .dwAuthenticatorAttachment = is_hello ? WEBAUTHN_AUTHENTICATOR_ATTACHMENT_PLATFORM
                                          : WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
    .dwUserVerificationRequirement = is_hello ? WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED
                                              : WEBAUTHN_USER_VERIFICATION_REQUIREMENT_DISCOURAGED,
    .dwAttestationConveyancePreference = WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
  };
  PWEBAUTHN_CREDENTIAL_ATTESTATION made = NULL;
  HRESULT result = make(window, &who, &person, &kinds, &data, &how, &made);
  if (FAILED(result)) return (uint32_t)result;
  int good = made && copy(authenticator_data, made->pbAuthenticatorData, made->cbAuthenticatorData);
  if (made) release(made);
  return good ? 0 : ERROR_INVALID_DATA;
}

uint32_t win_credential_sign(
  void *window, int is_hello, win_text party, const void *client_data, uint32_t count, const void *credential,
  uint32_t credential_count, uint32_t milliseconds, const uint8_t cancellation[16],
  win_bytes *authenticator_data, win_bytes *signature)
{
  Get get = FIND(Get, "WebAuthNAuthenticatorGetAssertion");
  FreeAssertion release = FIND(FreeAssertion, "WebAuthNFreeAssertion");
  if (!get || !release) return ERROR_NOT_SUPPORTED;
  WEBAUTHN_CLIENT_DATA data = {
    WEBAUTHN_CLIENT_DATA_CURRENT_VERSION, count, (PBYTE)client_data, WEBAUTHN_HASH_ALGORITHM_SHA_256};
  WEBAUTHN_CREDENTIAL_EX one = {
    WEBAUTHN_CREDENTIAL_EX_CURRENT_VERSION, credential_count, (PBYTE)credential,
    WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY, 0};
  PWEBAUTHN_CREDENTIAL_EX all[] = {&one};
  // Otherwise Windows would offer every key that belongs to this name.
  WEBAUTHN_CREDENTIAL_LIST allowed = {1, all};
  WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS how = {
    .dwVersion = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_4,
    .dwTimeoutMilliseconds = milliseconds,
    .dwAuthenticatorAttachment = is_hello ? WEBAUTHN_AUTHENTICATOR_ATTACHMENT_PLATFORM
                                          : WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
    .dwUserVerificationRequirement = is_hello ? WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED
                                              : WEBAUTHN_USER_VERIFICATION_REQUIREMENT_DISCOURAGED,
    .pCancellationId = (GUID *)cancellation,
    .pAllowCredentialList = &allowed,
  };
  PWEBAUTHN_ASSERTION made = NULL;
  HRESULT result = get(window, (LPCWSTR)party, &data, &how, &made);
  if (FAILED(result)) return (uint32_t)result;
  int good = made && copy(authenticator_data, made->pbAuthenticatorData, made->cbAuthenticatorData)
    && copy(signature, made->pbSignature, made->cbSignature);
  if (made) release(made);
  return good ? 0 : ERROR_INVALID_DATA;
}
