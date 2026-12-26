#include "framework.h"
#include "psapi.h"
#include <filesystem>
#include <string>

#include "injector.h"
#include "util.h"

using namespace std;

static constexpr DWORD kInjectAccess =
    PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ
    | SYNCHRONIZE;
static constexpr DWORD kRemoteThreadTimeoutMs = 15000;

static void ReportInjectorError(LPCWSTR message)
{
    const DWORD error = GetLastError();
    OutputDebugStringW(message);
    SetLastError(error);
}

static bool WaitRemoteThread(HANDLE hThread)
{
    const DWORD state = WaitForSingleObject(hThread, kRemoteThreadTimeoutMs);
    if (state == WAIT_OBJECT_0) {
        return true;
    }
    if (state == WAIT_TIMEOUT) {
        OutputDebugStringW(L"SDK remote thread timed out.\n");
        SetLastError(ERROR_TIMEOUT);
    } else {
        ReportInjectorError(L"SDK remote thread wait failed.\n");
    }
    return false;
}

HMODULE GetTargetModuleBase(HANDLE process, string dll)
{
    DWORD cbNeeded;
    HMODULE moduleHandleList[512];
    BOOL ret = EnumProcessModulesEx(process, moduleHandleList, sizeof(moduleHandleList), &cbNeeded, LIST_MODULES_64BIT);
    if (!ret) {
        ReportInjectorError(L"GetTargetModuleBase failed to enumerate modules.\n");
        return NULL;
    }

    if (cbNeeded > sizeof(moduleHandleList)) {
        OutputDebugStringW(L"GetTargetModuleBase module list exceeded buffer.\n");
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return NULL;
    }
    DWORD processCount = cbNeeded / sizeof(HMODULE);

    char moduleName[32];
    for (DWORD i = 0; i < processCount; i++) {
        GetModuleBaseNameA(process, moduleHandleList[i], moduleName, 32);
        if (!strncmp(dll.c_str(), moduleName, dll.size())) {
            return moduleHandleList[i];
        }
    }
    return NULL;
}

HANDLE InjectDll(DWORD pid, LPCWSTR dllPath, HMODULE *injectedBase)
{
    HANDLE hThread;
    SIZE_T cszDLL = (wcslen(dllPath) + 1) * sizeof(WCHAR);

    // 1. 按最小必需权限打开目标进程，避免申请 PROCESS_ALL_ACCESS。
    HANDLE hProcess = OpenProcess(kInjectAccess, FALSE, pid);
    if (hProcess == NULL) {
        ReportInjectorError(L"InjectDll failed to open process.\n");
        return NULL;
    }

    // 2. 在目标进程的内存里开辟空间
    LPVOID pRemoteAddress = VirtualAllocEx(hProcess, NULL, cszDLL, MEM_COMMIT, PAGE_READWRITE);
    if (pRemoteAddress == NULL) {
        const DWORD error = GetLastError();
        CloseHandle(hProcess);
        OutputDebugStringW(L"InjectDll failed to allocate remote path buffer.\n");
        SetLastError(error);
        return NULL;
    }

    // 3. 把 dll 的路径写入到目标进程的内存空间中
    if (!WriteProcessMemory(hProcess, pRemoteAddress, dllPath, cszDLL, NULL)) {
        const DWORD error = GetLastError();
        VirtualFreeEx(hProcess, pRemoteAddress, 0, MEM_RELEASE);
        CloseHandle(hProcess);
        OutputDebugStringW(L"InjectDll failed to write remote path buffer.\n");
        SetLastError(error);
        return NULL;
    }

    // 4. 创建一个远程线程，让目标进程调用 LoadLibraryW
    HMODULE k32 = GetModuleHandle(L"kernel32.dll");
    if (k32 == NULL) {
        const DWORD error = GetLastError();
        VirtualFreeEx(hProcess, pRemoteAddress, 0, MEM_RELEASE);
        CloseHandle(hProcess);
        OutputDebugStringW(L"InjectDll failed to get kernel32.\n");
        SetLastError(error);
        return NULL;
    }

    FARPROC libAddr = GetProcAddress(k32, "LoadLibraryW");
    if (!libAddr) {
        const DWORD error = GetLastError();
        VirtualFreeEx(hProcess, pRemoteAddress, 0, MEM_RELEASE);
        CloseHandle(hProcess);
        OutputDebugStringW(L"InjectDll failed to get LoadLibraryW.\n");
        SetLastError(error);
        return NULL;
    }

    hThread = CreateRemoteThread(hProcess, NULL, 0, (LPTHREAD_START_ROUTINE)libAddr, pRemoteAddress, 0, NULL);
    if (hThread == NULL) {
        const DWORD error = GetLastError();
        VirtualFreeEx(hProcess, pRemoteAddress, 0, MEM_RELEASE);
        CloseHandle(hProcess);
        OutputDebugStringW(L"InjectDll CreateRemoteThread failed.\n");
        SetLastError(error);
        return NULL;
    }

    const bool finished = WaitRemoteThread(hThread);
    const DWORD waitError = GetLastError();
    CloseHandle(hThread);
    if (!finished) {
        // 超时线程可能仍在读取远端路径页，不释放该内存页，避免触发目标进程 UAF。
        CloseHandle(hProcess);
        SetLastError(waitError);
        return NULL;
    }

    *injectedBase = GetTargetModuleBase(hProcess, filesystem::path(Wstring2String(dllPath)).filename().string());
    VirtualFreeEx(hProcess, pRemoteAddress, 0, MEM_RELEASE);
    if (*injectedBase == NULL) {
        const DWORD error = GetLastError();
        CloseHandle(hProcess);
        OutputDebugStringW(L"InjectDll could not find loaded spy module.\n");
        SetLastError(error != 0 ? error : ERROR_MOD_NOT_FOUND);
        return NULL;
    }

    // CloseHandle(hProcess); // Close when exit
    return hProcess;
}

bool EjectDll(HANDLE process, HMODULE dllBase)
{
    HANDLE hThread = NULL;

    // 使目标进程调用 FreeLibrary，卸载 DLL
    HMODULE k32 = GetModuleHandle(L"kernel32.dll");
    if (k32 == NULL) {
        ReportInjectorError(L"EjectDll failed to get kernel32.\n");
        return false;
    }

    FARPROC libAddr = GetProcAddress(k32, "FreeLibraryAndExitThread");
    if (!libAddr) {
        ReportInjectorError(L"EjectDll failed to get FreeLibraryAndExitThread.\n");
        return false;
    }
    hThread = CreateRemoteThread(process, NULL, 0, (LPTHREAD_START_ROUTINE)libAddr, (LPVOID)dllBase, 0, NULL);
    if (hThread == NULL) {
        const DWORD error = GetLastError();
        OutputDebugStringW(L"SDK unload failed; caller receives the error status.\n");
        SetLastError(error);
        return false;
    }

    const bool finished = WaitRemoteThread(hThread);
    const DWORD waitError = GetLastError();
    CloseHandle(hThread);
    if (!finished) {
        SetLastError(waitError);
        return false;
    }
    // 进程句柄由 SDK 状态统一释放。
    return true;
}

static UINT64 GetFuncOffset(LPCWSTR dllPath, LPCSTR funcName)
{
    HMODULE dll = LoadLibrary(dllPath);
    if (dll == NULL) {
        ReportInjectorError(L"GetFuncOffset failed to load DLL.\n");
        return 0;
    }

    LPVOID absAddr = reinterpret_cast<LPVOID>(GetProcAddress(dll, funcName));
    if (absAddr == NULL) {
        const DWORD error = GetLastError();
        FreeLibrary(dll);
        OutputDebugStringW(L"GetFuncOffset failed to locate export.\n");
        SetLastError(error);
        return 0;
    }
    UINT64 offset = (UINT64)absAddr - (UINT64)dll;
    FreeLibrary(dll);

    return offset;
}

bool CallDllFunc(HANDLE process, LPCWSTR dllPath, HMODULE dllBase, LPCSTR funcName, LPDWORD ret)
{
    UINT64 offset = GetFuncOffset(dllPath, funcName);
    if (offset == 0) {
        return false;
    }
    UINT64 pFunc = (UINT64)dllBase + offset;
    if (pFunc <= (UINT64)dllBase) {
        return false;
    }

    HANDLE hThread = CreateRemoteThread(process, NULL, 0, (LPTHREAD_START_ROUTINE)pFunc, NULL, 0, NULL);
    if (hThread == NULL) {
        ReportInjectorError(L"CallDllFunc CreateRemoteThread failed.\n");
        return false;
    }
    const bool finished = WaitRemoteThread(hThread);
    const DWORD waitError = GetLastError();
    if (finished && ret != NULL) {
        GetExitCodeThread(hThread, ret);
    }

    CloseHandle(hThread);
    if (!finished) {
        SetLastError(waitError);
        return false;
    }
    return true;
}

bool CallDllFuncEx(HANDLE process, LPCWSTR dllPath, HMODULE dllBase, LPCSTR funcName, LPVOID parameter, size_t sz,
                   LPDWORD ret)
{
    UINT64 offset = GetFuncOffset(dllPath, funcName);
    if (offset == 0) {
        return false;
    }
    UINT64 pFunc = (UINT64)dllBase + offset;
    if (pFunc <= (UINT64)dllBase) {
        return false;
    }

    LPVOID pRemoteAddress = VirtualAllocEx(process, NULL, sz, MEM_COMMIT, PAGE_READWRITE);
    if (pRemoteAddress == NULL) {
        ReportInjectorError(L"CallDllFuncEx failed to allocate remote buffer.\n");
        return false;
    }

    if (!WriteProcessMemory(process, pRemoteAddress, parameter, sz, NULL)) {
        const DWORD error = GetLastError();
        VirtualFreeEx(process, pRemoteAddress, 0, MEM_RELEASE);
        OutputDebugStringW(L"CallDllFuncEx failed to write remote buffer.\n");
        SetLastError(error);
        return false;
    }

    HANDLE hThread = CreateRemoteThread(process, NULL, 0, (LPTHREAD_START_ROUTINE)pFunc, pRemoteAddress, 0, NULL);
    if (hThread == NULL) {
        const DWORD error = GetLastError();
        VirtualFreeEx(process, pRemoteAddress, 0, MEM_RELEASE);
        OutputDebugStringW(L"CallDllFuncEx CreateRemoteThread failed.\n");
        SetLastError(error);
        return false;
    }
    const bool finished = WaitRemoteThread(hThread);
    const DWORD waitError = GetLastError();
    if (finished) {
        VirtualFreeEx(process, pRemoteAddress, 0, MEM_RELEASE);
        if (ret != NULL) {
            GetExitCodeThread(hThread, ret);
        }
    }

    CloseHandle(hThread);
    if (!finished) {
        SetLastError(waitError);
        return false;
    }
    return true;
}
