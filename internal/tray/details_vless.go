package tray

import (
	"errors"
	"os"
	"slices"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"splitwire/internal/config"
	"splitwire/internal/ipc"
	"splitwire/internal/stats"
)

// The Details tab of a tunnel to a VLESS server edits its [VLESS] section,
// on two pages: how to reach the server, and what goes through it. It shares
// the note, Revert and Save with the WireGuard settings.

// vlessField is an edit box and the text of the setting it holds.
type vlessField struct {
	label, c *control
	key      string
	more     bool // on the second page
	get      func(d *config.VLESSDetails) *string
}

type vlessControls struct {
	segServer, segMore, live         *control
	secLabel, secReality, secTLS     *control
	idShow, vision, quic             *control
	fields                           []*vlessField
	server, id, name, pub, short     *vlessField
	alpn, signature, dns, allowedIPs *vlessField

	orig, draft config.VLESSDetails
	errs        []config.DetailError
	more        bool
}

// vlessTunnel reports whether the selected tunnel leads to a VLESS server.
func (w *window) vlessTunnel() bool { return w.cfg != nil && w.cfg.VLESS != nil }

func (w *window) addVLESS(f *form) {
	v := &w.det.vless
	v.segServer = f.add(&control{kind: kindButton, text: "Server"})
	v.segMore = f.add(&control{kind: kindButton, text: "Traffic"})
	v.live = f.add(&control{kind: kindLabel, color: labelSubtle})
	field := func(label, key string, more bool, style uint32, cue string, get func(*config.VLESSDetails) *string) *vlessField {
		vf := &vlessField{key: key, more: more, get: get}
		vf.label = f.add(&control{kind: kindLabel, color: labelSubtle, text: label})
		vf.c = &control{wrap: style&esMultiline != 0}
		f.addEdit(vf.c, style)
		if cue != "" {
			u, _ := windows.UTF16PtrFromString(cue)
			procSendMessageW.Call(vf.c.hwnd, emSetCueBanner, 1, uintptr(unsafe.Pointer(u)))
		}
		v.fields = append(v.fields, vf)
		return vf
	}
	line := uint32(esAutoHScroll)
	v.server = field("Server", config.KeyServer, false, line, "Host and port",
		func(d *config.VLESSDetails) *string { return &d.Server })
	v.id = field("ID", config.KeyID, false, line|esPassword, "",
		func(d *config.VLESSDetails) *string { return &d.ID })
	f.setTip(v.id.label, "The UUID that lets you use the server. Keep it to yourself.")
	v.idShow = f.add(&control{kind: kindIcon, glyph: glyphView})
	f.setTip(v.idShow, "Show the ID")
	v.secLabel = f.add(&control{kind: kindLabel, color: labelSubtle, text: "Security"})
	v.secReality = f.add(&control{kind: kindButton, text: "REALITY"})
	f.setTip(v.secReality, "The connection looks like one to somebody else's website, whose certificate it shows.")
	v.secTLS = f.add(&control{kind: kindButton, text: "TLS"})
	f.setTip(v.secTLS, "The server has a domain and a certificate of its own.")
	v.vision = f.add(&control{kind: kindCheck, text: "Vision"})
	f.setTip(v.vision, "Hides the pattern of encryption inside encryption, and saves encrypting twice. The server has to use it too.")
	v.name = field("Website", config.KeyServerName, false, line, "Such as www.example.com",
		func(d *config.VLESSDetails) *string { return &d.ServerName })
	f.setTip(v.name.label, "The name that anyone watching the connection sees.")
	v.pub = field("Public key", config.KeyPublicKey, false, line, "",
		func(d *config.VLESSDetails) *string { return &d.PublicKey })
	v.short = field("Short ID", config.KeyShortID, false, line, "Optional",
		func(d *config.VLESSDetails) *string { return &d.ShortID })
	v.alpn = field("ALPN", config.KeyALPN, false, line, "h2, http/1.1",
		func(d *config.VLESSDetails) *string { return &d.ALPN })
	v.dns = field("DNS servers", config.KeyDNS, true, line, "1.1.1.1, 1.0.0.1",
		func(d *config.VLESSDetails) *string { return &d.DNS })
	v.signature = field("Signature key", config.KeySignatureKey, true, line, "Optional",
		func(d *config.VLESSDetails) *string { return &d.SignatureKey })
	f.setTip(v.signature.label, "The server's ML-DSA-65 key, which proves the server even against a quantum computer.")
	v.allowedIPs = field("Allowed IPs", config.KeyAllowedIPs, true, esMultiline|esAutoVScroll|wsVScroll, "Every address",
		func(d *config.VLESSDetails) *string { return &d.AllowedIPs })
	v.quic = f.add(&control{kind: kindCheck, text: "Let apps use QUIC"})
	f.setTip(v.quic, "Off, browsers use TCP instead, which is usually faster here: the tunnel itself is one TCP "+
		"connection for each of theirs.")
}

// layoutVLESS places the pages between y and bottom.
func (w *window) layoutVLESS(x0, x1, y, bottom int32) {
	f := w.f
	v := &w.det.vless
	s := f.px
	bh := s(32)
	row := bh + s(8)
	lblW := s(112)
	icon := s(32)

	segW := max(f.buttonWidth(v.segServer), f.buttonWidth(v.segMore))
	f.place(v.segServer, rect{x0, y, x0 + segW, y + bh})
	f.place(v.segMore, rect{x0 + segW + s(4), y, x0 + 2*segW + s(4), y + bh})
	f.place(v.live, rect{x0 + 2*segW + s(20), y, x1, y + bh})
	y += row + s(6)
	top := y

	label := func(c *control, x int32) {
		lw, _ := f.measure(c.text, f.fonts[fontNormal])
		f.place(c, rect{x, y, x + lw, y + bh})
	}
	edit := func(vf *vlessField, right int32) {
		label(vf.label, x0)
		f.place(vf.c, rect{x0 + lblW, y, right, y + bh})
	}

	edit(v.server, x1)
	y += row
	edit(v.id, x1-icon-s(4))
	f.place(v.idShow, rect{x1 - icon, y, x1, y + bh})
	y += row
	label(v.secLabel, x0)
	x := x0 + lblW
	bw := max(f.buttonWidth(v.secReality), f.buttonWidth(v.secTLS))
	f.place(v.secReality, rect{x, y, x + bw, y + bh})
	x += bw + s(4)
	f.place(v.secTLS, rect{x, y, x + bw, y + bh})
	x += bw + s(24)
	f.place(v.vision, rect{x, y, x + f.toggleWidth(v.vision), y + bh})
	y += row
	reality := v.draft.Security == config.SecurityReality
	if reality {
		shortW := s(150)
		lw, _ := f.measure(v.short.label.text, f.fonts[fontNormal])
		sx := x1 - shortW - s(12) - lw
		edit(v.name, sx-s(24))
		label(v.short.label, sx)
		f.place(v.short.c, rect{x1 - shortW, y, x1, y + bh})
		y += row
		edit(v.pub, x1)
	} else {
		edit(v.name, x1)
		y += row
		edit(v.alpn, x1)
	}

	y = top
	edit(v.dns, x1)
	y += row
	if reality {
		edit(v.signature, x1)
		y += row
	}
	check := s(28) + s(6)
	h := clamp(bottom-y-check, bh, s(120))
	label(v.allowedIPs.label, x0)
	f.place(v.allowedIPs.c, rect{x0 + lblW, y, x1, y + h})
	y += h + s(6)
	f.place(v.quic, rect{x0 + lblW, y, x0 + lblW + f.toggleWidth(v.quic), y + s(28)})
}

// showVLESS shows the controls of the page in view, or hides them all.
func (w *window) showVLESS(on bool) {
	f := w.f
	v := &w.det.vless
	reality := v.draft.Security == config.SecurityReality
	for _, vf := range v.fields {
		show := on && vf.more == v.more
		switch vf {
		case v.pub, v.short, v.signature:
			show = show && reality
		case v.alpn:
			show = show && !reality
		}
		f.show(vf.label, show)
		f.show(vf.c, show)
	}
	for _, c := range []*control{v.segServer, v.segMore, v.live} {
		f.show(c, on)
	}
	for _, c := range []*control{v.secLabel, v.secReality, v.secTLS, v.vision, v.idShow} {
		f.show(c, on && !v.more)
	}
	f.show(v.quic, on && v.more)
}

// loadVLESS takes in the settings of the tunnel's file.
func (w *window) loadVLESS() {
	v := &w.det.vless
	v.orig = config.VLESSDetails{}
	if w.vlessTunnel() {
		v.orig = config.VLESSDetailsOf(w.cfg)
	}
	v.draft = v.orig
	w.loading = true
	for _, vf := range v.fields {
		w.f.setText(vf.c, *vf.get(&v.draft))
	}
	w.loading = false
}

// updateVLESS shows the choices of the draft and the tunnel's state.
func (w *window) updateVLESS() {
	f := w.f
	v := &w.det.vless
	f.setOn(v.segServer, !v.more)
	f.setOn(v.segMore, v.more)
	f.setOn(v.secReality, v.draft.Security == config.SecurityReality)
	f.setOn(v.secTLS, v.draft.Security == config.SecurityTLS)
	f.setOn(v.vision, v.draft.Vision)
	f.setOn(v.quic, v.draft.QUIC)
	live := ""
	if t := w.tunnel(); t != nil && t.State == ipc.StateUp && len(t.Peers) > 0 {
		p := t.Peers[0]
		live = lastSeen(p) + " \u00B7 " + stats.Bytes(p.RxBytes) + " received, " + stats.Bytes(p.TxBytes) + " sent"
		live = strings.ToUpper(live[:1]) + live[1:]
	}
	f.setText(v.live, live)
}

// checkVLESS checks the draft, marks the fields with problems, and returns
// the first problem, or "".
func (w *window) checkVLESS() string {
	v := &w.det.vless
	_, v.errs = v.draft.Clean()
	onPage := func(e config.DetailError) int {
		for _, vf := range v.fields {
			if vf.key == e.Key && vf.more == v.more {
				return 0
			}
		}
		return 1
	}
	// Problems on the page in view come first.
	slices.SortStableFunc(v.errs, func(a, b config.DetailError) int { return onPage(a) - onPage(b) })
	for _, vf := range v.fields {
		warn := slices.ContainsFunc(v.errs, func(e config.DetailError) bool { return e.Key == vf.key })
		if vf.c.warn != warn {
			vf.c.warn = warn
			w.f.invalidate(vf.c)
		}
	}
	if len(v.errs) == 0 {
		return ""
	}
	return w.vlessError(v.errs[0])
}

// vlessError describes a problem with a field, by the field's label.
func (w *window) vlessError(e config.DetailError) string {
	for _, vf := range w.det.vless.fields {
		if vf.key == e.Key {
			return vf.label.text + ": " + strings.TrimPrefix(strings.TrimPrefix(e.Err.Error(), e.Key+" must be "), e.Key+" ")
		}
	}
	return e.Err.Error()
}

// saveVLESS writes the changed settings to the file, and reports success.
func (w *window) saveVLESS() bool {
	v := &w.det.vless
	clean, errs := v.draft.Clean()
	var err error
	if len(errs) > 0 {
		err = errors.New(w.vlessError(errs[0]))
	}
	var b []byte
	if err == nil {
		b, err = os.ReadFile(w.path)
	}
	if err == nil {
		text := config.ApplyVLESS(string(b), v.orig, clean)
		if _, err = config.Parse(text, w.sel); err == nil {
			err = os.WriteFile(w.path, []byte(text), 0o600)
		}
	}
	if err != nil {
		messageBox(w.f.hwnd, "Could not save "+w.sel+":\n\n"+err.Error(), windows.MB_ICONERROR)
		return false
	}
	w.load()
	w.update()
	return true
}

// vlessCommand handles the pages' controls, and reports whether c is one of
// them.
func (w *window) vlessCommand(c *control, code uint16) bool {
	v := &w.det.vless
	for _, vf := range v.fields {
		if c == vf.c {
			if code == enChange && !w.loading {
				*vf.get(&v.draft) = windowText(c.hwnd)
				w.checkDetails()
			}
			return true
		}
	}
	if code != bnClicked {
		return false
	}
	switch c {
	case v.segServer, v.segMore:
		v.more = c == v.segMore
	case v.secReality:
		v.draft.Security = config.SecurityReality
	case v.secTLS:
		v.draft.Security = config.SecurityTLS
	case v.vision:
		v.draft.Vision = !v.draft.Vision
	case v.quic:
		v.draft.QUIC = !v.draft.QUIC
	case v.idShow:
		w.toggleShown(v.idShow, v.id.c, "the ID")
		return true
	default:
		return false
	}
	w.checkDetails()
	w.update()
	w.relayout()
	return true
}
