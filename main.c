// test_payload.c — Minimal Win32 GUI application for testing reflective loading.
//
// Compile with MSVC:
//   cl /O2 /LD test_payload.c /link /SUBSYSTEM:WINDOWS /ENTRY:WinMainCRTStartup
//
// Or more simply:
//   cl test_payload.c user32.lib /link /SUBSYSTEM:WINDOWS
//
// Or with MinGW:
//   x86_64-w64-mingw32-gcc -o test_payload.exe test_payload.c -mwindows
//
// This creates a classic Win32 window with no WinRT/XAML dependencies,
// making it ideal for testing reflective PE loading.

#include <windows.h>

static const wchar_t CLASS_NAME[] = L"TestPayloadClass";

LRESULT CALLBACK WindowProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam) {
    switch (uMsg) {
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC hdc = BeginPaint(hwnd, &ps);
        FillRect(hdc, &ps.rcPaint, (HBRUSH)(COLOR_WINDOW + 1));
        const wchar_t *text = L"Hello from reflectively loaded PE!";
        TextOutW(hdc, 20, 20, text, (int)wcslen(text));
        EndPaint(hwnd, &ps);
        return 0;
    }
    }
    return DefWindowProcW(hwnd, uMsg, wParam, lParam);
}

int WINAPI WinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance,
                   LPSTR lpCmdLine, int nCmdShow) {
    (void)hPrevInstance;
    (void)lpCmdLine;

    // Show a MessageBox first as proof of life
    MessageBoxW(NULL, L"Reflective PE loader works!\n\nThis MessageBox is running "
                      L"from a manually mapped PE.",
                L"go-peconv test_payload", MB_OK | MB_ICONINFORMATION);

    // Then create a window
    WNDCLASSEXW wc = {0};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = WindowProc;
    wc.hInstance = hInstance;
    wc.lpszClassName = CLASS_NAME;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);

    RegisterClassExW(&wc);

    HWND hwnd = CreateWindowExW(
        0, CLASS_NAME, L"go-peconv Test Payload",
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 400, 300,
        NULL, NULL, hInstance, NULL);

    if (!hwnd) {
        MessageBoxW(NULL, L"CreateWindowExW failed!", L"Error", MB_OK | MB_ICONERROR);
        return 1;
    }

    ShowWindow(hwnd, nCmdShow > 0 ? nCmdShow : SW_SHOWDEFAULT);
    UpdateWindow(hwnd);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return (int)msg.wParam;
}
