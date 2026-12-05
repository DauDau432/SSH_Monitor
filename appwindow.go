package main

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"github.com/jchv/go-webview2/pkg/edge"
	"golang.org/x/sys/windows"
)

// Cửa sổ app dùng Microsoft Edge WebView2 (có sẵn trên Windows 10/11) thay cho trình duyệt.
// Tự tạo cửa sổ (không dùng webview2.New) để giữ nó ẩn tới khi trang tải xong rồi mới hiện
// phóng to — tránh chớp cửa sổ trắng lúc WebView2 đang khởi động.

const (
	singleInstanceMutex = "Local\\SSHMonitor.SingleInstance"
	windowClassName     = "SSHMonitorWindow"

	dwmwaUseImmersiveDarkMode = 20
	dwmwaCaptionColor         = 35

	wmMove                 = 0x0003
	wmSize                 = 0x0005
	wmActivate             = 0x0006
	wmClose                = 0x0010
	wmDestroy              = 0x0002
	wmMoving               = 0x0216
	waInactive             = 0
	wsOverlappedWindow     = 0x00CF0000
	cwUseDefault           = 0x80000000
	imageIcon              = 1
	lrShared               = 0x8000
	smCxIcon, smCyIcon     = 11, 12
	smCxSmIcon, smCySmIcon = 49, 50
	idcArrow               = 32512
)

// Màu nền giống --bg-body của giao diện (#020817)
var bgR, bgG, bgB uint8 = 0x02, 0x08, 0x17

var (
	user32                  = windows.NewLazySystemDLL("user32.dll")
	gdi32                   = windows.NewLazySystemDLL("gdi32.dll")
	procFindWindowW         = user32.NewProc("FindWindowW")
	procShowWindow          = user32.NewProc("ShowWindow")
	procIsIconic            = user32.NewProc("IsIconic")
	procSetForegroundWindow = user32.NewProc("SetForegroundWindow")
	procRegisterClassExW    = user32.NewProc("RegisterClassExW")
	procCreateWindowExW     = user32.NewProc("CreateWindowExW")
	procDefWindowProcW      = user32.NewProc("DefWindowProcW")
	procDestroyWindow       = user32.NewProc("DestroyWindow")
	procPostQuitMessage     = user32.NewProc("PostQuitMessage")
	procPostMessageW        = user32.NewProc("PostMessageW")
	procGetMessageW         = user32.NewProc("GetMessageW")
	procTranslateMessage    = user32.NewProc("TranslateMessage")
	procDispatchMessageW    = user32.NewProc("DispatchMessageW")
	procLoadImageW          = user32.NewProc("LoadImageW")
	procLoadCursorW         = user32.NewProc("LoadCursorW")
	procGetSystemMetrics    = user32.NewProc("GetSystemMetrics")
	procCreateSolidBrush    = gdi32.NewProc("CreateSolidBrush")
	procDwmSetWindowAttrib  = windows.NewLazySystemDLL("dwmapi.dll").NewProc("DwmSetWindowAttribute")
)

type wndClassEx struct {
	Size       uint32
	Style      uint32
	WndProc    uintptr
	ClsExtra   int32
	WndExtra   int32
	Instance   windows.Handle
	Icon       uintptr
	Cursor     uintptr
	Background uintptr
	MenuName   *uint16
	ClassName  *uint16
	IconSm     uintptr
}

type winMsg struct {
	Hwnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      struct{ X, Y int32 }
	Private uint32
}

type appWindow struct {
	hwnd    uintptr
	browser *edge.Chromium
	shown   bool
}

// Chỉ có một cửa sổ chính → wndproc tra qua biến này
var mainWindow *appWindow

func windowTitle() string { return "SSH Monitor v" + AppVersion }

// acquireSingleInstance — false nếu đã có một SSH Monitor khác đang chạy.
// Handle mutex giữ tới khi tiến trình thoát.
func acquireSingleInstance() bool {
	name, _ := windows.UTF16PtrFromString(singleInstanceMutex)
	_, err := windows.CreateMutex(nil, false, name)
	return err != windows.ERROR_ALREADY_EXISTS
}

// focusExistingWindow — đưa cửa sổ của bản đang chạy lên trước; false nếu không tìm thấy
func focusExistingWindow() bool {
	class, _ := windows.UTF16PtrFromString(windowClassName)
	hwnd, _, _ := procFindWindowW.Call(uintptr(unsafe.Pointer(class)), 0)
	if hwnd == 0 {
		return false
	}
	if iconic, _, _ := procIsIconic.Call(hwnd); iconic != 0 {
		procShowWindow.Call(hwnd, windows.SW_RESTORE)
	}
	procSetForegroundWindow.Call(hwnd)
	return true
}

func messageBox(text string, flags uint32) {
	t, _ := windows.UTF16PtrFromString(text)
	c, _ := windows.UTF16PtrFromString("SSH Monitor")
	windows.MessageBox(0, t, c, flags)
}

// fatal — app không có console nên lỗi nghiêm trọng phải hiện hộp thoại rồi mới thoát
func fatal(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	log.Print(msg)
	messageBox(msg, windows.MB_OK|windows.MB_ICONERROR)
	os.Exit(1)
}

// openExternal — mở link http(s) bằng trình duyệt mặc định (link GitHub, Telegram...)
func openExternal(url string) error {
	if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
		return fmt.Errorf("chỉ mở link http/https")
	}
	verb, _ := windows.UTF16PtrFromString("open")
	file, _ := windows.UTF16PtrFromString(url)
	return windows.ShellExecute(0, verb, file, nil, nil, windows.SW_SHOWNORMAL)
}

// newAppWindow — tạo cửa sổ (ẩn) chứa WebView2 trỏ tới url; tự hiện phóng to khi trang tải xong.
// dataDir chứa profile WebView2 (cache, localStorage) cạnh data.bin. nil nếu máy thiếu WebView2 Runtime.
func newAppWindow(url, dataDir string) *appWindow {
	var hinst windows.Handle
	_ = windows.GetModuleHandleEx(0, nil, &hinst)

	// Icon nhúng trong rsrc_windows_amd64.syso có ID 1
	loadIcon := func(cx, cy uintptr) uintptr {
		w, _, _ := procGetSystemMetrics.Call(cx)
		h, _, _ := procGetSystemMetrics.Call(cy)
		icon, _, _ := procLoadImageW.Call(uintptr(hinst), 1, imageIcon, w, h, lrShared)
		return icon
	}
	cursor, _, _ := procLoadCursorW.Call(0, idcArrow)
	bgColor := uint32(bgR) | uint32(bgG)<<8 | uint32(bgB)<<16 // COLORREF 0x00BBGGRR
	brush, _, _ := procCreateSolidBrush.Call(uintptr(bgColor))
	className, _ := windows.UTF16PtrFromString(windowClassName)
	wc := wndClassEx{
		Instance:   hinst,
		WndProc:    windows.NewCallback(wndProc),
		Icon:       loadIcon(smCxIcon, smCyIcon),
		IconSm:     loadIcon(smCxSmIcon, smCySmIcon),
		Cursor:     cursor,
		Background: brush,
		ClassName:  className,
	}
	wc.Size = uint32(unsafe.Sizeof(wc))
	procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	title, _ := windows.UTF16PtrFromString(windowTitle())
	hwnd, _, _ := procCreateWindowExW.Call(0,
		uintptr(unsafe.Pointer(className)), uintptr(unsafe.Pointer(title)),
		wsOverlappedWindow, // không có WS_VISIBLE → cửa sổ ẩn
		cwUseDefault, cwUseDefault, cwUseDefault, cwUseDefault,
		0, 0, uintptr(hinst), 0)
	if hwnd == 0 {
		return nil
	}
	// Thanh tiêu đề tối: chế độ tối (Win10 20H1+), rồi tô đúng màu nền app (Win11; bản cũ bỏ qua)
	dark := uint32(1)
	procDwmSetWindowAttrib.Call(hwnd, dwmwaUseImmersiveDarkMode, uintptr(unsafe.Pointer(&dark)), 4)
	procDwmSetWindowAttrib.Call(hwnd, dwmwaCaptionColor, uintptr(unsafe.Pointer(&bgColor)), 4)

	w := &appWindow{hwnd: hwnd, browser: edge.NewChromium()}
	mainWindow = w
	w.browser.DataPath = filepath.Join(dataDir, "WebView2")
	w.browser.MessageCallback = func(msg string) {
		if link, ok := strings.CutPrefix(msg, "open:"); ok {
			if err := openExternal(link); err != nil {
				log.Printf("Mở link %s: %v", link, err)
			}
		}
	}
	w.browser.NavigationCompletedCallback = func(*edge.ICoreWebView2, *edge.ICoreWebView2NavigationCompletedEventArgs) {
		w.show()
	}
	if !w.browser.Embed(hwnd) {
		procDestroyWindow.Call(hwnd)
		return nil
	}
	w.browser.Resize()

	if settings, err := w.browser.GetSettings(); err == nil {
		_ = settings.PutAreDefaultContextMenusEnabled(false) // menu chuột phải kiểu trình duyệt (Back, Reload...)
		_ = settings.PutAreDevToolsEnabled(false)
	}
	// Nền WebView trùng màu giao diện → không chớp trắng trước khi trang vẽ xong
	if c2 := w.browser.GetController().GetICoreWebView2Controller2(); c2 != nil {
		_ = c2.PutDefaultBackgroundColor(edge.COREWEBVIEW2_COLOR{A: 255, R: bgR, G: bgG, B: bgB})
	}
	// Link ra ngoài: trang gọi window.openExternal(url) → mở bằng trình duyệt mặc định
	w.browser.Init(`window.openExternal = u => window.chrome.webview.postMessage('open:' + u);`)
	w.browser.Navigate(url)
	return w
}

// show — lần đầu trang tải xong: hiện cửa sổ phóng to toàn màn hình
func (w *appWindow) show() {
	if w.shown {
		return
	}
	w.shown = true
	procShowWindow.Call(w.hwnd, windows.SW_MAXIMIZE)
	procSetForegroundWindow.Call(w.hwnd)
	// WebView được tạo khi cửa sổ còn ẩn → phải đặt lại kích thước và bật hiển thị, không thì chỉ thấy nền
	w.browser.Resize()
	_ = w.browser.Show()
	w.browser.Focus()
}

// Run — vòng lặp message tới khi đóng cửa sổ
func (w *appWindow) Run() {
	var msg winMsg
	for {
		r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(r) <= 0 {
			return
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
	}
}

// Close — gọi được từ goroutine khác (vd. Ctrl+C khi chạy go run)
func (w *appWindow) Close() {
	procPostMessageW.Call(w.hwnd, wmClose, 0, 0)
}

func wndProc(hwnd, msg, wp, lp uintptr) uintptr {
	w := mainWindow
	if w != nil && w.hwnd == hwnd {
		switch msg {
		case wmSize:
			w.browser.Resize()
		case wmMove, wmMoving:
			_ = w.browser.NotifyParentWindowPositionChanged()
		case wmActivate:
			if wp&0xFFFF != waInactive {
				w.browser.Focus()
			}
		case wmClose:
			procDestroyWindow.Call(hwnd)
			return 0
		case wmDestroy:
			procPostQuitMessage.Call(0)
			return 0
		}
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, msg, wp, lp)
	return r
}
