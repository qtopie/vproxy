package main

import (
	_ "embed"
	"flag"
	"log"
	"os"
	"time"

	"github.com/qtopie/vproxy/frontend"
	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"
)

//go:embed assets/icon.png
var appIcon []byte

func main() {
	defaultURL := os.Getenv("VPROXY_API_URL")
	if defaultURL == "" {
		defaultURL = DefaultApiURL
	}
	apiURL := flag.String("api", defaultURL, "vproxy daemon Web API URL")
	startHidden := flag.Bool("hidden", false, "start minimized to system tray")
	flag.Parse()

	svc := NewVProxyService(*apiURL)

	app := application.New(application.Options{
		Name:        "vproxy",
		Description: "vproxy Desktop Console",
		Icon:        appIcon,
		Services: []application.Service{
			application.NewService(svc),
		},
		Assets: application.AssetOptions{
			Handler: svc.APIProxyMiddleware(application.AssetFileServerFS(frontend.DistFS())),
		},
		OnShutdown: func() {
			if err := svc.CleanupIfManaged(); err != nil {
				log.Printf("vproxy-gui cleanup warning: %v", err)
			}
		},
	})

	window := app.Window.NewWithOptions(application.WebviewWindowOptions{
		Title:     "vproxy Console",
		Width:     1200,
		Height:    800,
		MinWidth:  900,
		MinHeight: 600,
		Hidden:    *startHidden,
	})

	window.RegisterHook(events.Common.WindowClosing, func(e *application.WindowEvent) {
		e.Cancel()
		window.Hide()
	})

	tray := app.SystemTray.New()
	tray.SetIcon(appIcon)
	tray.SetTooltip("vproxy Console")

	menu := application.NewMenu()
	statusItem := menu.Add("Status: Checking...")
	statusItem.SetEnabled(false)
	menu.AddSeparator()

	var updateTrayStatus func()
	menu.Add("Start Proxy").OnClick(func(_ *application.Context) {
		go func() {
			if _, err := svc.StartDaemon(); err != nil {
				log.Printf("Start Proxy failed: %v", err)
			}
			updateTrayStatus()
		}()
	})
	menu.Add("Stop & Clean").OnClick(func(_ *application.Context) {
		go func() {
			if _, err := svc.StopDaemon(); err != nil {
				log.Printf("Stop & Clean failed: %v", err)
			}
			updateTrayStatus()
		}()
	})
	menu.AddSeparator()

	menu.Add("Show Console").OnClick(func(_ *application.Context) {
		window.Show()
		window.Focus()
	})
	menu.Add("Hide Console").OnClick(func(_ *application.Context) {
		window.Hide()
	})
	menu.Add("Open in Browser").OnClick(func(_ *application.Context) {
		_ = app.Browser.OpenURL(svc.GetApiURL())
	})
	menu.AddSeparator()
	menu.Add("Quit").OnClick(func(_ *application.Context) {
		app.Quit()
	})

	tray.SetMenu(menu)
	tray.OnClick(func() {
		if window.IsVisible() {
			window.Hide()
		} else {
			window.Show()
			window.Focus()
		}
	})

	updateTrayStatus = func() {
		st := svc.GetStatus()
		if st.Connected {
			statusItem.SetLabel("Status: Connected (" + st.ApiURL + ")")
		} else {
			statusItem.SetLabel("Status: Disconnected")
		}
		menu.Update()
	}

	stopPoll := make(chan struct{})
	go func() {
		updateTrayStatus()
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				updateTrayStatus()
			case <-stopPoll:
				return
			}
		}
	}()

	if err := app.Run(); err != nil {
		close(stopPoll)
		log.Fatalf("vproxy-gui exited with error: %v", err)
	}
	close(stopPoll)
}
