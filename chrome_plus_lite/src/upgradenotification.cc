#include "upgradenotification.h"

#include <windows.h>

#include <shlwapi.h>

#include <cstring>
#include <mutex>
#include <string>

#include "detours.h"

#include "config.h"
#include "utils.h"

namespace {

auto RawRegOpenKeyExW = RegOpenKeyExW;
auto RawRegQueryValueExW = RegQueryValueExW;

std::wstring ComputeRunningChromeVersion() {
  HMODULE chrome_dll = GetModuleHandleW(L"chrome.dll");
  if (!chrome_dll) {
    return {};
  }
  HRSRC resource =
      FindResourceW(chrome_dll, MAKEINTRESOURCEW(VS_VERSION_INFO), RT_VERSION);
  if (!resource) {
    return {};
  }
  const DWORD resource_size = SizeofResource(chrome_dll, resource);
  HGLOBAL loaded = LoadResource(chrome_dll, resource);
  const auto* data =
      loaded ? static_cast<const BYTE*>(LockResource(loaded)) : nullptr;
  if (!data || resource_size < sizeof(VS_FIXEDFILEINFO)) {
    return {};
  }

  for (DWORD offset = 0; offset + sizeof(VS_FIXEDFILEINFO) <= resource_size;
       offset += sizeof(DWORD)) {
    const auto* info = reinterpret_cast<const VS_FIXEDFILEINFO*>(data + offset);
    if (info->dwSignature != 0xFEEF04BD) {
      continue;
    }
    if (info->dwFileVersionMS == 0 && info->dwFileVersionLS == 0) {
      return {};
    }
    return std::to_wstring(HIWORD(info->dwFileVersionMS)) + L'.' +
           std::to_wstring(LOWORD(info->dwFileVersionMS)) + L'.' +
           std::to_wstring(HIWORD(info->dwFileVersionLS)) + L'.' +
           std::to_wstring(LOWORD(info->dwFileVersionLS));
  }
  return {};
}

std::wstring RunningChromeVersion() {
  static std::mutex mutex;
  static std::wstring cached;
  std::lock_guard<std::mutex> lock(mutex);
  if (cached.empty()) {
    cached = ComputeRunningChromeVersion();
  }
  return cached;
}

LSTATUS AnswerString(const std::wstring& value,
                     LPDWORD type,
                     LPBYTE data,
                     LPDWORD data_size) {
  const DWORD size = static_cast<DWORD>((value.size() + 1) * sizeof(wchar_t));
  if (type) {
    *type = REG_SZ;
  }
  if (!data) {
    if (data_size) {
      *data_size = size;
    }
    return ERROR_SUCCESS;
  }
  if (!data_size) {
    return ERROR_INVALID_PARAMETER;
  }
  if (*data_size < size) {
    *data_size = size;
    return ERROR_MORE_DATA;
  }
  std::memcpy(data, value.c_str(), size);
  *data_size = size;
  return ERROR_SUCCESS;
}

LSTATUS APIENTRY MyRegQueryValueExW(HKEY hKey,
                                    LPCWSTR lpValueName,
                                    LPDWORD lpReserved,
                                    LPDWORD lpType,
                                    LPBYTE lpData,
                                    LPDWORD lpcbData) {
  if (lpValueName && lstrcmpiW(lpValueName, L"pv") == 0) {
    const std::wstring version = RunningChromeVersion();
    DebugLog(L"UpgradeNotification: intercepted 'pv' read, version='{}'",
             version);
    if (!version.empty()) {
      return AnswerString(version, lpType, lpData, lpcbData);
    }
  }
  return RawRegQueryValueExW(hKey, lpValueName, lpReserved, lpType, lpData,
                             lpcbData);
}

LSTATUS APIENTRY MyRegOpenKeyExW(HKEY hKey,
                                 LPCWSTR lpSubKey,
                                 DWORD ulOptions,
                                 REGSAM samDesired,
                                 PHKEY phkResult) {
  const bool clients_key =
      phkResult && lpSubKey && StrStrIW(lpSubKey, L"Google\\Update\\Clients\\");
  const LSTATUS result =
      RawRegOpenKeyExW(hKey, lpSubKey, ulOptions, samDesired, phkResult);
  if (result != ERROR_SUCCESS && clients_key) {
    if (RawRegOpenKeyExW(hKey, L"", 0, samDesired, phkResult) ==
        ERROR_SUCCESS) {
      DebugLog(
          L"UpgradeNotification: Clients key absent, substituting stand-in "
          L"handle");
      return ERROR_SUCCESS;
    }
  }
  return result;
}

}  // namespace

void UpgradeNotification() {
  if (!config.IsSuppressFalseUpgradeNotification()) {
    return;
  }

  DetourTransactionBegin();
  DetourUpdateThread(GetCurrentThread());
  DetourAttach(&RawRegOpenKeyExW, MyRegOpenKeyExW);
  DetourAttach(&RawRegQueryValueExW, MyRegQueryValueExW);
  auto status = DetourTransactionCommit();
  if (status != NO_ERROR) {
    DebugLog(L"UpgradeNotification hooks failed: {}", status);
  } else {
    DebugLog(L"UpgradeNotification: hooks installed");
  }
}