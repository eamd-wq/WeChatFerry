#pragma once
#include <windows.h>
#include <tlhelp32.h>
#include <algorithm>
#include <vector>

namespace webot {
struct WechatWindow {
    DWORD pid;
    bool main;
    bool visible;
};

struct WechatTarget {
    DWORD pid = 0;
    bool ambiguous = false;
};

// 先按真实窗口匹配进程，避免残留的无窗口微信占用新会话。
inline WechatTarget SelectWechatTarget(const std::vector<DWORD>& processes,
                                      const std::vector<WechatWindow>& windows)
{
    for (const auto visibility : {true, false}) {
        for (const auto main : {true, false}) {
            std::vector<DWORD> matches;
            for (const auto& window : windows) {
                if (window.visible != visibility || window.main != main ||
                    std::find(processes.begin(), processes.end(), window.pid) == processes.end()) {
                    continue;
                }
                if (std::find(matches.begin(), matches.end(), window.pid) == matches.end())
                    matches.push_back(window.pid);
            }
            if (matches.size() > 1) return {0, true};
            if (matches.size() == 1) return {matches.front(), false};
        }
    }
    return {};
}

inline BOOL CALLBACK CollectWechatWindows(HWND window, LPARAM data)
{
    wchar_t name[256] = {};
    if (!GetClassNameW(window, name, 256)) return TRUE;
    const bool main = wcscmp(name, L"WeChatMainWndForPC") == 0;
    if (!main && wcscmp(name, L"WeChatLoginWndForPC") != 0) return TRUE;
    DWORD pid = 0;
    GetWindowThreadProcessId(window, &pid);
    if (pid)
        reinterpret_cast<std::vector<WechatWindow>*>(data)->push_back(
            {pid, main, IsWindowVisible(window) != FALSE});
    return TRUE;
}

inline DWORD FindWechatTarget()
{
    std::vector<DWORD> processes;
    const auto snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W entry = {};
    entry.dwSize = sizeof(entry);
    if (Process32FirstW(snapshot, &entry)) {
        do {
            if (_wcsicmp(entry.szExeFile, L"WeChat.exe") == 0)
                processes.push_back(entry.th32ProcessID);
        } while (Process32NextW(snapshot, &entry));
    }
    CloseHandle(snapshot);
    std::vector<WechatWindow> windows;
    if (!EnumWindows(CollectWechatWindows, reinterpret_cast<LPARAM>(&windows))) return 0;
    const auto target = SelectWechatTarget(processes, windows);
    if (target.ambiguous) return 0;
    if (target.pid) return target.pid;
    // 冷启动尚未创建窗口时，仅允许唯一进程；多进程不得回退到枚举的第一项。
    return processes.size() == 1 ? processes.front() : 0;
}
} // namespace webot
