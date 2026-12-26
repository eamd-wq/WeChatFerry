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
        MessageBox(NULL, dllPath, L"文件不存在", 0);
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
        MessageBox(NULL, L"打开微信失败", L"WxInitSDK", 0);
        return status;
    }

    if (!IsProcessX64(wcPid)) {
        MessageBox(NULL, L"只支持 64 位微信", L"WxInitSDK", 0);
        return -1;
    }

    Sleep(2000); // 等待微信打开
    wcProcess = InjectDll(wcPid, spyDllPath, &spyBase);
    if (wcProcess == NULL) {
        MessageBox(NULL, L"注入失败", L"WxInitSDK", 0);
        return -1;
    }

    PortPath_t pp = { 0 };
    pp.port       = port;
    sprintf_s(pp.path, MAX_PATH, "%s", std::filesystem::current_path().string().c_str());

    if (!CallDllFuncEx(wcProcess, spyDllPath, spyBase, "InitSpy", (LPVOID)&pp, sizeof(PortPath_t), NULL)) {
        MessageBox(NULL, L"初始化失败", L"WxInitSDK", 0);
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
