//go:build linux && norain_desktop_guest

// This helper only runs inside the private Xvfb guest. It captures the
// mapped standalone binary's window and requests a standard window close.
package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"image"
	"image/png"
	"io"
	"os"
	"strings"
	"time"

	"github.com/BurntSushi/xgb"
	x "github.com/BurntSushi/xgb/xproto"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func main() {
	args, err := os.ReadFile("/proc/cmdline")
	must(err)
	if !strings.Contains(string(args), "norain.guest=desktop") || os.Getenv("DISPLAY") != ":92" {
		panic("guest only")
	}
	xgb.Logger.SetOutput(io.Discard)
	c, err := xgb.NewConn()
	must(err)
	defer c.Close()
	root := x.Setup(c).DefaultScreen(c).Root
	atom := func(name string) x.Atom {
		r, e := x.InternAtom(c, false, uint16(len(name)), name).Reply()
		must(e)
		return r.Atom
	}
	wm := atom("WM_PROTOCOLS")
	closeAtom := atom("WM_DELETE_WINDOW")
	var win x.Window
	for i := 0; i < 150 && win == 0; i++ {
		time.Sleep(100 * time.Millisecond)
		tree, err := x.QueryTree(c, root).Reply()
		must(err)
		for _, w := range tree.Children {
			a, e := x.GetWindowAttributes(c, w).Reply()
			if e != nil || a.MapState != x.MapStateViewable {
				continue
			}
			for _, k := range []x.Atom{x.AtomWmName, atom("_NET_WM_NAME")} {
				name, e := x.GetProperty(c, false, w, k, x.AtomAny, 0, 256).Reply()
				if e == nil && bytes.Contains(name.Value, []byte("Norain")) {
					win = w
					break
				}
			}
		}
	}
	if win == 0 {
		panic("standalone desktop not mapped")
	}
	time.Sleep(1800 * time.Millisecond)
	g, err := x.GetGeometry(c, x.Drawable(win)).Reply()
	must(err)
	if g.Width < 600 || g.Height < 400 || g.Depth != 24 {
		panic("unexpected window geometry")
	}
	fmt.Printf("CHECK standalone mapped=1 width=%d height=%d depth=%d\n", g.Width, g.Height, g.Depth)
	raw, err := x.GetImage(c, x.ImageFormatZPixmap, x.Drawable(win), 0, 0, g.Width, g.Height, 0xffffffff).Reply()
	must(err)
	im := image.NewRGBA(image.Rect(0, 0, int(g.Width), int(g.Height)))
	if len(raw.Data) != len(im.Pix) {
		panic("unexpected pixel layout")
	}
	for i := 0; i < len(raw.Data); i += 4 {
		im.Pix[i], im.Pix[i+1], im.Pix[i+2], im.Pix[i+3] = raw.Data[i+2], raw.Data[i+1], raw.Data[i], 255
	}
	var b bytes.Buffer
	must(png.Encode(&b, im))
	fmt.Printf("SCREEN %s\n", base64.StdEncoding.EncodeToString(b.Bytes()))
	event := x.ClientMessageEvent{Format: 32, Window: win, Type: wm, Data: x.ClientMessageDataUnionData32New([]uint32{uint32(closeAtom), x.TimeCurrentTime, 0, 0, 0})}
	must(x.SendEventChecked(c, false, win, 0, string(event.Bytes())).Check())
	fmt.Println("CHECK WM_DELETE_WINDOW sent")
}
