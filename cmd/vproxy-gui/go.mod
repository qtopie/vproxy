module github.com/qtopie/vproxy/cmd/vproxy-gui

go 1.26.0

require (
	github.com/qtopie/vproxy v0.0.0
	github.com/wailsapp/wails/v3 v3.1.0
)

require (
	github.com/coder/websocket v1.8.14 // indirect
	github.com/ebitengine/purego v0.11.1 // indirect
	github.com/go-ole/go-ole v1.3.0 // indirect
	github.com/godbus/dbus/v5 v5.2.2 // indirect
	golang.org/x/sys v0.48.0 // indirect
	golang.org/x/term v0.46.0 // indirect
)

replace github.com/qtopie/vproxy => ../..

replace gvisor.dev/gvisor => github.com/google/gvisor v0.0.0-20260519190036-266ba6c868f3

replace golang.zx2c4.com/wintun => ../../third_party/wintun

replace github.com/qtopie/cosmos-plugin-sdk => ../../../cosmos-plugin-sdk
