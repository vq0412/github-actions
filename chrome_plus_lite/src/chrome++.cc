#include <windows.h>

#include <psapi.h>

#include <atomic>
#include <optional>
#include <string>
#include <thread>

#include "detours.h"

#include "appid.h"
#include "config.h"
#include "green.h"
#include "hijack.h"
#include "policies.h"
#include "portable.h"
#include "upgradenotification.h"
#include "utils.h"
#include "version.h"

using Startup = int (*)();
constexpr DWORD kExitCommandsWaitMs = 3000;
constexpr DWORD kOwnershipPollMs = 50;
static std::atomic<bool> should_run_exit_cmd = false;
Startup ExeMain = nullptr;
auto RawExitProcess = ExitProcess;

void ChromePlus() {
  // Tách biệt AppID / shortcut Taskbar khỏi Chrome cài đặt thường.
  SetAppId();

  // Portable hijack patch (DPAPI, tên máy, serial ổ đĩa, sandbox).
  MakeGreen();

  // Chặn đọc chính sách doanh nghiệp từ Registry.
  IgnorePolicies();

  // Tắt cảnh báo "out of date" giả trên bản portable.
  UpgradeNotification();
}

std::wstring FindOwnedUserDataDirId() {
  constexpr wchar_t kWindowClass[] = L"Chrome_MessageWindow";
  for (HWND window =
           ::FindWindowExW(HWND_MESSAGE, nullptr, kWindowClass, nullptr);
       window;
       window = ::FindWindowExW(HWND_MESSAGE, window, kWindowClass, nullptr)) {
    DWORD process_id = 0;
    ::GetWindowThreadProcessId(window, &process_id);
    if (process_id != ::GetCurrentProcessId()) {
      continue;
    }
    wchar_t title[MAX_PATH] = {};
    ::GetWindowTextW(window, title, MAX_PATH);
    std::wstring directory_id = GetDirectoryId(title);
    if (!directory_id.empty()) {
      return directory_id;
    }
  }
  return L"";
}

void RunStartupCommands() {
  if (config.GetLaunchOnStartup().empty() && config.GetLaunchOnExit().empty()) {
    return;
  }
  std::thread([] {
    std::wstring directory_id = FindOwnedUserDataDirId();
    while (directory_id.empty()) {
      ::Sleep(kOwnershipPollMs);
      directory_id = FindOwnedUserDataDirId();
    }
    const std::wstring mutex_name = L"Local\\chrome++-launch-" + directory_id;
    const HANDLE mutex = ::CreateMutexW(nullptr, FALSE, mutex_name.c_str());
    if (!mutex || ::WaitForSingleObject(mutex, INFINITE) == WAIT_FAILED) {
      return;
    }
    should_run_exit_cmd = true;
    LaunchCommands(config.GetLaunchOnStartup());
    ::Sleep(INFINITE);
  }).detach();
}

DECLSPEC_NORETURN void WINAPI MyExitProcess(UINT exit_code) {
  if (should_run_exit_cmd.exchange(false)) {
    LaunchCommands(config.GetLaunchOnExit(), kExitCommandsWaitMs);
  }
  RawExitProcess(exit_code);
}

void InstallExitHook() {
  DetourTransactionBegin();
  DetourUpdateThread(GetCurrentThread());
  DetourAttach(&RawExitProcess, MyExitProcess);
  auto status = DetourTransactionCommit();
  if (status != NO_ERROR) {
    DebugLog(L"InstallExitHook failed: {}", status);
  }
}

void ChromePlusCommand(LPWSTR param) {
  if (!GetSwitchValue(param, L"--portable").has_value()) {
    Portable(param);
  } else {
    ChromePlus();
    InstallExitHook();
    RunStartupCommands();
  }
}

int Loader() {
  LPWSTR param = GetCommandLineW();
  const std::wstring process_type =
      GetSwitchValue(param, L"--type").value_or(L"");
  if (process_type.empty()) {
    ChromePlusCommand(param);
  }

  return ExeMain();
}

void InstallLoader() {
  MODULEINFO mi;
  GetModuleInformation(GetCurrentProcess(), GetModuleHandle(nullptr), &mi,
                       sizeof(MODULEINFO));
  ExeMain = reinterpret_cast<Startup>(mi.EntryPoint);

  DetourTransactionBegin();
  DetourUpdateThread(GetCurrentThread());
  DetourAttach(&ExeMain, Loader);
  auto status = DetourTransactionCommit();
  if (status != NO_ERROR) {
    DebugLog(L"InstallLoader failed: {}", status);
  }
}

__declspec(dllexport) void portable() {}

BOOL WINAPI DllMain(HINSTANCE hModule, DWORD dwReason, LPVOID pv) {
  if (dwReason == DLL_PROCESS_ATTACH) {
    DisableThreadLibraryCalls(hModule);
    hInstance = hModule;

    LoadSysDll(hModule);

    InstallLoader();
  }
  return TRUE;
}