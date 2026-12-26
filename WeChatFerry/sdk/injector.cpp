#include "injector.h"

#include <filesystem>

#include "psapi.h"

#include "util.h"

using namespace std;

static constexpr DWORD kInjectAccess =
    PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ
    | SYNCHRONIZE;
static constexpr DWORD kRemoteThreadTimeoutMs = 15000;

static void report_injector_error(const char *message)
{
    const DWORD error = GetLastError();
    OutputDebugStringA(message);
    SetLastError(error);
}

static bool wait_remote_thread(HANDLE hThread)
{
    const DWORD state = WaitForSingleObject(hThread, kRemoteThreadTimeoutMs);
    if (state == WAIT_OBJECT_0) {
        return true;
    }
    if (state == WAIT_TIMEOUT) {
        OutputDebugStringA("SDK remote thread timed out.\n");
        SetLastError(ERROR_TIMEOUT);
    } else {
        report_injector_error("SDK remote thread wait failed.\n");
    }
    return false;
}

static void handle_injection_error(HANDLE process, LPVOID remote_address, const std::string &error_msg)
{
    const DWORD error = GetLastError();
    OutputDebugStringA((error_msg + "\n").c_str());
    if (remote_address) {
        VirtualFreeEx(process, remote_address, 0, MEM_RELEASE);
    }
    if (process) {
        CloseHandle(process);
    }
    SetLastError(error);
}

HMODULE get_target_module_base(HANDLE process, const string &dll)
{
    DWORD needed;
    HMODULE modules[512];
    if (!EnumProcessModulesEx(process, modules, sizeof(modules), &needed, LIST_MODULES_64BIT)) {
        report_injector_error("get_target_module_base failed.\n");
        return NULL;
    }

    if (needed > sizeof(modules)) {
        OutputDebugStringA("get_target_module_base module list exceeded buffer.\n");
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return NULL;
    }

    DWORD count = needed / sizeof(HMODULE);
    char module_name[MAX_PATH];
    for (DWORD i = 0; i < count; i++) {
        GetModuleBaseNameA(process, modules[i], module_name, sizeof(module_name));
        if (!strncmp(dll.c_str(), module_name, dll.size())) {
            return modules[i];
        }
    }
    return NULL;
}

HANDLE inject_dll(DWORD pid, const string &dll_path, HMODULE *injected_base)
{
    SIZE_T path_size = dll_path.size() + 1;

    // 1. 按最小必需权限打开目标进程，避免申请 PROCESS_ALL_ACCESS。
    HANDLE hProcess = OpenProcess(kInjectAccess, FALSE, pid);
    if (!hProcess) {
        report_injector_error("inject_dll failed to open process.\n");
        return NULL;
    }

    // 2. 在目标进程的内存里开辟空间
    LPVOID pRemoteAddress = VirtualAllocEx(hProcess, NULL, path_size, MEM_COMMIT, PAGE_READWRITE);
    if (!pRemoteAddress) {
        handle_injection_error(hProcess, NULL, "inject_dll failed to allocate remote path buffer");
        return NULL;
    }

    // 3. 把 dll 的路径写入到目标进程的内存空间中
    if (!WriteProcessMemory(hProcess, pRemoteAddress, dll_path.c_str(), path_size, NULL)) {
        handle_injection_error(hProcess, pRemoteAddress, "inject_dll failed to write remote path buffer");
        return NULL;
    }

    // 4. 创建一个远程线程，让目标进程调用 LoadLibrary
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    if (!k32) {
        handle_injection_error(hProcess, pRemoteAddress, "inject_dll failed to get kernel32");
        return NULL;
    }

    FARPROC libAddr = GetProcAddress(k32, "LoadLibraryA");
    if (!libAddr) {
        handle_injection_error(hProcess, pRemoteAddress, "inject_dll failed to get LoadLibraryA");
        return NULL;
    }

    HANDLE hThread = CreateRemoteThread(hProcess, NULL, 0, (LPTHREAD_START_ROUTINE)libAddr, pRemoteAddress, 0, NULL);
    if (!hThread) {
        handle_injection_error(hProcess, pRemoteAddress, "inject_dll CreateRemoteThread failed");
        return NULL;
    }

    const bool finished = wait_remote_thread(hThread);
    const DWORD waitError = GetLastError();
    CloseHandle(hThread);
    if (!finished) {
        // 超时线程可能仍在读取远端路径页，不释放该内存页，避免触发目标进程 UAF。
        CloseHandle(hProcess);
        SetLastError(waitError);
        return NULL;
    }

    *injected_base = get_target_module_base(hProcess, filesystem::path(dll_path).filename().string());
    VirtualFreeEx(hProcess, pRemoteAddress, 0, MEM_RELEASE);
    if (*injected_base == NULL) {
        const DWORD error = GetLastError();
        CloseHandle(hProcess);
        OutputDebugStringA("inject_dll could not find loaded spy module.\n");
        SetLastError(error != 0 ? error : ERROR_MOD_NOT_FOUND);
        return NULL;
    }
    return hProcess;
}

bool eject_dll(HANDLE process, HMODULE dll_base)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    if (!k32) {
        report_injector_error("eject_dll failed to get kernel32.\n");
        return false;
    }

    FARPROC libAddr = GetProcAddress(k32, "FreeLibraryAndExitThread");
    if (!libAddr) {
        report_injector_error("eject_dll failed to get FreeLibraryAndExitThread.\n");
        return false;
    }

    HANDLE hThread = CreateRemoteThread(process, NULL, 0, (LPTHREAD_START_ROUTINE)libAddr, (LPVOID)dll_base, 0, NULL);
    if (!hThread) {
        const DWORD error = GetLastError();
        OutputDebugStringW(L"SDK unload failed; caller receives the error status.\n");
        SetLastError(error);
        return false;
    }

    const bool finished = wait_remote_thread(hThread);
    const DWORD waitError = GetLastError();
    CloseHandle(hThread);
    if (!finished) {
        SetLastError(waitError);
        return false;
    }
    // 进程句柄由 SDK 状态统一释放。
    return true;
}

static uint64_t get_func_offset(const string &dll_path, const string &func_name)
{
    HMODULE dll = LoadLibraryA(dll_path.c_str());
    if (!dll) {
        report_injector_error("get_func_offset failed to load DLL.\n");
        return 0;
    }

    LPVOID absAddr = reinterpret_cast<LPVOID>(GetProcAddress(dll, func_name.c_str()));
    if (!absAddr) {
        const DWORD error = GetLastError();
        FreeLibrary(dll);
        OutputDebugStringA("get_func_offset failed to locate export.\n");
        SetLastError(error);
        return 0;
    }
    uint64_t offset = reinterpret_cast<uint64_t>(absAddr) - reinterpret_cast<uint64_t>(dll);
    FreeLibrary(dll);

    return offset;
}

bool call_dll_func(HANDLE process, const string &dll_path, HMODULE dll_base, const string &func_name, DWORD *ret)
{
    uint64_t offset = get_func_offset(dll_path, func_name);
    if (offset == 0 || offset > (UINT64_MAX - reinterpret_cast<uint64_t>(dll_base))) {
        return false; // 避免溢出
    }
    uint64_t pFunc = reinterpret_cast<uint64_t>(dll_base) + offset;
    HANDLE hThread = CreateRemoteThread(process, NULL, 0, (LPTHREAD_START_ROUTINE)pFunc, NULL, 0, NULL);
    if (!hThread) {
        report_injector_error("call_dll_func CreateRemoteThread failed.\n");
        return false;
    }
    const bool finished = wait_remote_thread(hThread);
    const DWORD waitError = GetLastError();
    if (finished && ret) {
        GetExitCodeThread(hThread, ret);
    }

    CloseHandle(hThread);
    if (!finished) {
        SetLastError(waitError);
        return false;
    }
    return true;
}

bool call_dll_func_ex(HANDLE process, const string &dll_path, HMODULE dll_base, const string &func_name,
                      LPVOID parameter, size_t size, DWORD *ret)
{
    uint64_t offset = get_func_offset(dll_path, func_name);
    if (offset == 0 || offset > (UINT64_MAX - reinterpret_cast<uint64_t>(dll_base))) {
        return false; // 避免溢出
    }
    uint64_t pFunc        = reinterpret_cast<uint64_t>(dll_base) + offset;
    LPVOID pRemoteAddress = VirtualAllocEx(process, NULL, size, MEM_COMMIT, PAGE_READWRITE);
    if (!pRemoteAddress) {
        report_injector_error("call_dll_func_ex failed to allocate remote buffer.\n");
        return false;
    }

    if (!WriteProcessMemory(process, pRemoteAddress, parameter, size, NULL)) {
        const DWORD error = GetLastError();
        VirtualFreeEx(process, pRemoteAddress, 0, MEM_RELEASE);
        OutputDebugStringA("call_dll_func_ex failed to write remote buffer.\n");
        SetLastError(error);
        return false;
    }

    HANDLE hThread = CreateRemoteThread(process, NULL, 0, (LPTHREAD_START_ROUTINE)pFunc, pRemoteAddress, 0, NULL);
    if (!hThread) {
        const DWORD error = GetLastError();
        VirtualFreeEx(process, pRemoteAddress, 0, MEM_RELEASE);
        OutputDebugStringA("call_dll_func_ex CreateRemoteThread failed.\n");
        SetLastError(error);
        return false;
    }

    const bool finished = wait_remote_thread(hThread);
    const DWORD waitError = GetLastError();
    if (finished) {
        VirtualFreeEx(process, pRemoteAddress, 0, MEM_RELEASE);
        if (ret) {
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
