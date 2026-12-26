#include "Shlwapi.h"
#include "framework.h"
#include <filesystem>
#include <process.h>
#include <tlhelp32.h>

#include "injector.h"
#include "sdk.h"
#include "util.h"

static BOOL injected              = false;
static HANDLE wcProcess           = NULL;
static HMODULE spyBase            = NULL;

// 本机句柄归 SDK 所有，初始化失败或 DLL 卸载时同样必须回收。
static void ReleaseSdkState()
{
    const DWORD savedError = GetLastError();
    const HANDLE process = wcProcess;
    wcProcess = NULL;
    spyBase = NULL;
    injected = false;
    if (process != NULL) {
        CloseHandle(process);
    }
    SetLastError(savedError);
}

struct ReleaseSdkStateOnUnload
{
    ~ReleaseSdkStateOnUnload() { ReleaseSdkState(); }
};
static ReleaseSdkStateOnUnload releaseSdkStateOnUnload;


static WCHAR spyDllPath[MAX_PATH] = { 0 };

static int GetDllPath(bool debug, wchar_t *dllPath)
{
    GetModuleFileName(GetModuleHandle(WCFSDKDLL), dllPath, MAX_PATH);
    PathRemoveFileSpec(dllPath);
    if (debug) {
        PathAppend(dllPath, WCFSPYDLL_DEBUG);
    } else {
        PathAppend(dllPath, WCFSPYDLL);
    }

    if (!PathFileExists(dllPath)) {
        OutputDebugStringW(L"WxInitSDK spy DLL file does not exist.\n");
        SetLastError(ERROR_FILE_NOT_FOUND);
        return ERROR_FILE_NOT_FOUND;
    }

    return 0;
}

int WxInitSDK(bool debug, int port)
{
    if (injected || wcProcess != NULL) {
        return ERROR_BUSY;
    }

    int status  = 0;
    DWORD wcPid = 0;

    status = GetDllPath(debug, spyDllPath);
    if (status != 0) {
        return status;
    }

    status = OpenWeChat(&wcPid);
    if (status != 0) {
        OutputDebugStringW(L"WxInitSDK failed to locate or open WeChat.\n");
        return status;
    }

    if (!IsProcessX64(wcPid)) {
        OutputDebugStringW(L"WxInitSDK requires 64-bit WeChat.\n");
        return -1;
    }

    Sleep(2000); // 等待微信打开
    wcProcess = InjectDll(wcPid, spyDllPath, &spyBase);
    if (wcProcess == NULL) {
        OutputDebugStringW(L"WxInitSDK failed to inject spy DLL.\n");
        return -1;
    }

    PortPath_t pp = { 0 };
    pp.port       = port;
    sprintf_s(pp.path, MAX_PATH, "%s", std::filesystem::current_path().string().c_str());

    if (!CallDllFuncEx(wcProcess, spyDllPath, spyBase, "InitSpy", (LPVOID)&pp, sizeof(PortPath_t), NULL)) {
        const DWORD savedError = GetLastError();
        OutputDebugStringW(L"WxInitSDK InitSpy failed.\n");
        if (savedError != ERROR_TIMEOUT && spyBase != NULL) {
            EjectDll(wcProcess, spyBase);
        }
        ReleaseSdkState();
        SetLastError(savedError);
        return -1;
    }

    injected = true;
    return 0;
}

int WxDestroySDK()
{
    if (!injected || wcProcess == NULL) {
        ReleaseSdkState();
        return 0;
    }

    // 微信已结束时只回收本机句柄，不再对失效会话执行远端清理。
    const DWORD state = WaitForSingleObject(wcProcess, 0);
    if (state == WAIT_OBJECT_0) {
        ReleaseSdkState();
        return 0;
    }
    if (state != WAIT_TIMEOUT) {
        const DWORD error = GetLastError();
        ReleaseSdkState();
        return error != 0 ? static_cast<int>(error) : ERROR_INVALID_HANDLE;
    }

    int status = 0;
    if (!CallDllFunc(wcProcess, spyDllPath, spyBase, "CleanupSpy", NULL)) {
        status = -2;
    } else if (!EjectDll(wcProcess, spyBase)) {
        status = -3;
    }
    ReleaseSdkState();
    return status;
}
