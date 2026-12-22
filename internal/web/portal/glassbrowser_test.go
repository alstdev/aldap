//go:build browser

package portal

// This file: the style glass of the user page in a real browser (SPEC
// §40.2, TESTING.md 422–424, 426), driven by webtest.Browser. Run it with
// `make browser`.

import (
	"encoding/base64"
	"fmt"
	"image"
	"image/png"
	"math"
	"strconv"
	"strings"
	"testing"

	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// glassSite is a signed-in site whose page has the style glass.
func glassSite(t *testing.T) (e *env, base string, b *webtest.Browser) {
	t.Helper()
	e, base, spki := signedInSite(t)
	styled(e, core.PageStyleGlass)
	b = webtest.StartBrowser(t, testHost, spki)
	screen(b, 390, "light", "none")
	return e, base, b
}

func styled(e *env, style string) {
	e.setInfo(func(i *core.PortalInfo) { i.Style, i.Color, i.Background = style, "pine", "deep" })
}

// settle ends the motion of the labels.
const settle = `document.getAnimations().forEach(function(a){a.finish()});`

// labelState says where the label of a field is: "middle" and large over
// an empty field, "top" and small above the text; anything else is a
// defect and is described.
func labelState(b *webtest.Browser, name string) string {
	return b.Eval(`(function(){` + settle + `
var f=document.querySelector('[name="` + name + `"]'),l=f.labels[0],r=f.getBoundingClientRect(),a=l.getBoundingClientRect(),s=getComputedStyle(l),c=getComputedStyle(f);
var size=parseFloat(s.fontSize),middle=(a.top+a.bottom)/2-(r.top+r.bottom)/2;
if(s.visibility!=='visible'||s.opacity!=='1'||a.height<8||a.width<8)return 'not seen';
if(a.left<r.left+15||a.right>r.right-15||a.top<r.top||a.bottom>r.bottom)return 'outside the field';
if(size>16.5&&Math.abs(middle)<=1)return 'middle';
var text=r.top+parseFloat(c.borderTopWidth)+parseFloat(c.paddingTop);
if(f.tagName!=='TEXTAREA')text+=(r.bottom-text-parseFloat(c.fontSize))/2;
if(size<13.5&&a.bottom<=text+1)return 'top';
return 'size '+size+', '+middle+' from the middle, '+(text-a.bottom)+' above the text'})()`)
}

func wantLabel(t *testing.T, b *webtest.Browser, what, name, want string) {
	t.Helper()
	if got := labelState(b, name); got != want {
		t.Errorf("%s: the label of %s: %s, want %s", what, name, got, want)
	}
}

// focusOn puts the focus on the field named name, "" takes it away.
func focusOn(b *webtest.Browser, name string) {
	if name == "" {
		b.Eval(`(function(){document.activeElement.blur();return ''})()`)
		return
	}
	b.Eval(`(function(){document.querySelector('[name="` + name + `"]').focus();return ''})()`)
}

// autofilled makes the browser treat the field as one its password
// manager filled.
func autofilled(b *webtest.Browser, name string) {
	var doc struct {
		Root struct {
			NodeID int `json:"nodeId"`
		} `json:"root"`
	}
	var node struct {
		NodeID int `json:"nodeId"`
	}
	b.Call(b.Session(), "DOM.enable", nil, nil)
	b.Call(b.Session(), "CSS.enable", nil, nil)
	b.Call(b.Session(), "DOM.getDocument", nil, &doc)
	b.Call(b.Session(), "DOM.querySelector", map[string]any{"nodeId": doc.Root.NodeID, "selector": `[name="` + name + `"]`}, &node)
	b.Call(b.Session(), "CSS.forcePseudoState", map[string]any{"nodeId": node.NodeID, "forcedPseudoClasses": []string{"autofill"}}, nil)
}

// TestBrowser_GlassLabels is TESTING.md 422.
func TestBrowser_GlassLabels(t *testing.T) {
	e, base, b := glassSite(t)
	b.Open(base + pathSignIn)
	focusOn(b, "")
	for _, name := range []string{"username", "password"} {
		wantLabel(t, b, "empty", name, "middle")
		focusOn(b, name)
		wantLabel(t, b, "in focus", name, "top")
		focusOn(b, "")
		wantLabel(t, b, "left empty", name, "middle")
	}
	b.Fill("username", testUser)
	wantLabel(t, b, "filled", "username", "top")
	wantLabel(t, b, "next to a filled one", "password", "middle")
	autofilled(b, "password")
	if got := b.Eval(`String(document.querySelector('[name="password"]').matches(':autofill'))`); got != "true" {
		t.Fatalf("the browser does not take the field for a filled one: %s", got)
	}
	wantLabel(t, b, "filled by a password manager", "password", "top")

	// After a refusal the name is still in the field.
	b.Open(base + pathSignIn)
	b.Fill("username", testUser)
	b.Fill("password", "wrong "+testPassword)
	b.Submit("password")
	focusOn(b, "")
	if got := b.Field("username"); got != testUser {
		t.Fatalf("after a refusal the name is %q", got)
	}
	wantLabel(t, b, "after a refusal", "username", "top")
	wantLabel(t, b, "after a refusal", "password", "middle")

	// A field of several lines keeps the small label.
	signInPageOf(b, base)
	ownEntry(e)
	b.Open(base + pathKeyNew)
	focusOn(b, "")
	wantLabel(t, b, "empty, of several lines", "key", "top")
}

// solid says how the first surface of glass is drawn.
const solid = `(function(){var s=getComputedStyle(document.querySelector('.column-card')||document.querySelector('.rows'));
var c=s.backgroundColor.match(/[\d.]+/g).map(Number);
return [s.backdropFilter==='none'?'no blur':'blur',s.backgroundImage==='none'?'one color':'glass',c.length<4||c[3]===1?'opaque':'clear'].join(', ')})()`

// edges is the least contrast of the lines around the fields, the rows
// and the secondary buttons with the opaque card.
const edges = `(function(){
function rgb(s){var m=s.match(/rgba?\([^)]*\)/);return m?m[0].match(/[\d.]+/g).map(Number):[0,0,0,0]}
function lum(c){var v=[0,1,2].map(function(i){var x=c[i]/255;return x<=0.04045?x/12.92:Math.pow((x+0.055)/1.055,2.4)});return 0.2126*v[0]+0.7152*v[1]+0.0722*v[2]}
var least=99,n=0;
document.querySelectorAll('.input,.btn-plain,.btn-outline,.rows').forEach(function(e){
if(!e.getClientRects().length)return;n++;
var card=e.parentElement.closest('.column-card,.rows,.panel')||document.body;
var a=lum(rgb(getComputedStyle(e).boxShadow)),b=lum(rgb(getComputedStyle(card).backgroundColor));
least=Math.min(least,(Math.max(a,b)+0.05)/(Math.min(a,b)+0.05))});
return n?least.toFixed(2):'none'})()`

func prefer(b *webtest.Browser, scheme, name, value string) {
	features := []map[string]string{{"name": "prefers-color-scheme", "value": scheme}}
	if name != "" {
		features = append(features, map[string]string{"name": name, "value": value})
	}
	b.Call(b.Session(), "Emulation.setEmulatedMedia", map[string]any{"features": features}, nil)
}

// TestBrowser_GlassSolid is TESTING.md 423.
func TestBrowser_GlassSolid(t *testing.T) {
	_, base, b := glassSite(t)
	signInPageOf(b, base)
	const card = "no blur, one color, opaque"
	for _, path := range []string{pathChange, pathHome} {
		for _, scheme := range []string{"light", "dark"} {
			prefer(b, scheme, "", "")
			b.Open(base + path)
			what := path + " " + scheme
			if got := b.Eval(solid); got != "blur, glass, clear" {
				t.Fatalf("%s: %s", what, got)
			}
			prefer(b, scheme, "prefers-reduced-transparency", "reduce")
			if got := b.Eval(solid); got != card {
				t.Errorf("%s, less transparency: %s", what, got)
			}
			prefer(b, scheme, "prefers-contrast", "more")
			if got := b.Eval(solid); got != card {
				t.Errorf("%s, more contrast: %s", what, got)
			}
			if got, err := strconv.ParseFloat(b.Eval(edges), 64); err != nil || got < 3 {
				t.Errorf("%s, more contrast: the lines have %.2f:1 (%v)", what, got, err)
			}
			prefer(b, scheme, "forced-colors", "active")
			if got := b.Eval(solid); got != card {
				t.Errorf("%s, forced colors: %s", what, got)
			}
			if got := b.Eval(`getComputedStyle(document.body,'::before').display+' '+getComputedStyle(document.body).backgroundImage`); got != "none none" {
				t.Errorf("%s, forced colors: the wall is %s", what, got)
			}
			// A browser that cannot blur skips the rules in @supports.
			prefer(b, scheme, "", "")
			if got := b.Eval(`(function(){var s=document.styleSheets[0],n=0;for(var i=s.cssRules.length-1;i>=0;i--)if(s.cssRules[i] instanceof CSSSupportsRule){s.deleteRule(i);n++}return String(n)})()`); got == "0" {
				t.Fatal("the style sheet has no rule in @supports")
			}
			if got := b.Eval(solid); got != card {
				t.Errorf("%s, without backdrop-filter: %s", what, got)
			}
		}
	}
}

func shot(t *testing.T, b *webtest.Browser) image.Image {
	t.Helper()
	var r struct {
		Data string `json:"data"`
	}
	b.Call(b.Session(), "Page.captureScreenshot", map[string]any{"format": "png"}, &r)
	img, err := png.Decode(base64.NewDecoder(base64.StdEncoding, strings.NewReader(r.Data)))
	if err != nil {
		t.Fatal(err)
	}
	return img
}

// column are the colors of the window from the top to the bottom, at its
// left edge.
func column(img image.Image) [][3]float64 {
	var out [][3]float64
	for y := img.Bounds().Min.Y; y < img.Bounds().Max.Y; y++ {
		r, g, b, _ := img.At(2, y).RGBA()
		out = append(out, [3]float64{float64(r >> 8), float64(g >> 8), float64(b >> 8)})
	}
	return out
}

func apart(a, b [3]float64) float64 {
	return max(math.Abs(a[0]-b[0]), math.Abs(a[1]-b[1]), math.Abs(a[2]-b[2]))
}

// TestBrowser_GlassWall is TESTING.md 424: under a long page the wall
// stands still and fills the window, and nothing is wider than a phone.
func TestBrowser_GlassWall(t *testing.T) {
	e, base, b := glassSite(t)
	signInPageOf(b, base)
	e.core.set(func(f *fakeCore) {
		f.account.AppPasswords = nil
		for i := range 10 {
			f.account.AppPasswords = append(f.account.AppPasswords, core.PortalAppPassword{Profile: "app" + strconv.Itoa(i),
				Title: "Application " + strconv.Itoa(i), Mode: core.AppGenerated, Only: true, Set: ptr(testNow.AddDate(0, -1, 0))})
		}
	})
	for _, scheme := range []string{"light", "dark"} {
		screen(b, 390, scheme, "none")
		b.Open(base + pathHome)
		if got := b.Eval(`String(document.querySelectorAll('.rows').length>2&&document.documentElement.scrollHeight>2*window.innerHeight)`); got != "true" {
			t.Fatal("the page is not a long one")
		}
		readable(t, b, "the account, "+scheme)
		// The text and the shadows of the cards are hidden: what is left is
		// the wall.
		b.Eval(`(function(){document.querySelectorAll('header,main,footer').forEach(function(e){e.style.visibility='hidden'});return ''})()`)
		top := column(shot(t, b))
		b.Eval(`(function(){window.scrollTo(0,document.documentElement.scrollHeight);return ''})()`)
		if got := b.Eval(`String(window.scrollY>400)`); got != "true" {
			t.Fatal("the page did not scroll")
		}
		end := column(shot(t, b))
		if len(top) != 844 || len(end) != 844 {
			t.Fatalf("%d and %d lines", len(top), len(end))
		}
		moved, most := 0.0, 0.0
		for y := range top {
			moved = max(moved, apart(top[y], end[y]))
			most = max(most, apart(top[y], top[0]))
		}
		if moved > 2 {
			t.Errorf("%s: the wall moved with the page: %.0f", scheme, moved)
		}
		if most < 8 {
			t.Errorf("%s: the wall has one color", scheme)
		}
		// What shows past the ends of the page is its own color, the one the
		// wall ends with.
		if got := b.Eval(`(function(){var h=getComputedStyle(document.documentElement).backgroundColor,c=getComputedStyle(document.body).backgroundColor.match(/[\d.]+/g);
return (h==='rgba(0, 0, 0, 0)'?'own':h)+' '+c.join(' ')})()`); !strings.HasPrefix(got, "own ") {
			t.Errorf("%s: the page is under another color: %s", scheme, got)
		} else {
			var c [3]float64
			if _, err := fmt.Sscanf(got, "own %f %f %f", &c[0], &c[1], &c[2]); err != nil {
				t.Fatal(err)
			}
			if d := apart(c, end[len(end)-1]); d > 48 {
				t.Errorf("%s: a stripe of another color under the wall: %.0f", scheme, d)
			}
		}
		b.Open(base + pathHome)
		if got := b.Eval(`(function(){document.querySelector('.menu').open=true;var p=document.querySelector('.menu-panel'),s=getComputedStyle(p),c=s.backgroundColor.match(/[\d.]+/g),r=p.getBoundingClientRect();
return [c.length<4||c[3]==='1',s.backgroundImage,r.right<=window.innerWidth&&r.left>=0].join(' ')})()`); got != "true none true" {
			t.Errorf("%s: the open menu: %s", scheme, got)
		}
	}
	// The background is kept but not drawn in this style.
	b.Open(base + pathChange)
	deep := b.Eval(palette)
	e.setInfo(func(i *core.PortalInfo) { i.Background = "flat" })
	b.Open(base + pathChange)
	if got := b.Eval(palette); got != deep || b.Eval(`document.body.dataset.background`) != "flat" {
		t.Errorf("the background changes the glass:\n%s\n%s", deep, got)
	}
}

// walk presses Tab until the focus comes back and lists what a screen
// reader says of each stop: its kind, name and description.
func walk(t *testing.T, b *webtest.Browser) []string {
	t.Helper()
	b.Eval(`(function(){document.activeElement.blur();window.scrollTo(0,0);return ''})()`)
	var out []string
	for range 60 {
		for _, kind := range []string{"rawKeyDown", "keyUp"} {
			b.Call(b.Session(), "Input.dispatchKeyEvent", map[string]any{"type": kind, "key": "Tab", "code": "Tab", "windowsVirtualKeyCode": 9}, nil)
		}
		stop := b.Eval(`(function(){var e=document.activeElement;if(!e||e===document.body)return '';
var name=(e.labels&&e.labels.length?e.labels[0].textContent:e.getAttribute('aria-label')||e.textContent).trim();
var said=(e.getAttribute('aria-describedby')||'').split(' ').filter(Boolean).map(function(i){var d=document.getElementById(i);return d?i+'='+d.textContent.trim():i+' is missing'}).join('; ');
return [e.tagName,e.name||'',name,said].join(' | ')})()`)
		if stop == "" || len(out) > 0 && stop == out[0] {
			return out
		}
		out = append(out, stop)
	}
	t.Fatalf("the focus does not come back: %v", out)
	return nil
}

// TestBrowser_GlassKeyboard is TESTING.md 426.
func TestBrowser_GlassKeyboard(t *testing.T) {
	e, base, b := glassSite(t)
	compare := func(path string) {
		t.Helper()
		var stops [2][]string
		for i, style := range core.PageStyles {
			styled(e, style)
			b.Open(base + path)
			if got := b.Eval(`document.body.dataset.style`); got != style {
				t.Fatalf("%s: the style %s", path, got)
			}
			stops[i] = walk(t, b)
		}
		if len(stops[0]) < 3 || strings.Join(stops[0], "\n") != strings.Join(stops[1], "\n") {
			t.Errorf("%s:\n%s\n\n%s", path, strings.Join(stops[0], "\n"), strings.Join(stops[1], "\n"))
		}
		for _, s := range stops[1] {
			if strings.Contains(s, "is missing") {
				t.Errorf("%s: %s", path, s)
			}
		}
	}
	compare(pathSignIn)
	compare(pathLink)
	styled(e, core.PageStyleGlass)
	signInPageOf(b, base)
	ownEntry(e)
	for _, path := range []string{pathHome, pathChange, pathDetails, pathKeyNew} {
		compare(path)
	}
	// Every field shows its label with a text in it and in focus, and in
	// the low window a keyboard leaves it comes into sight with its hint.
	b.Call(b.Session(), "Emulation.setFocusEmulationEnabled", map[string]any{"enabled": true}, nil)
	b.Call(b.Session(), "Emulation.setDeviceMetricsOverride", map[string]any{"width": 390, "height": 400, "deviceScaleFactor": 1, "mobile": false}, nil)
	for _, path := range []string{pathChange, pathDetails, pathKeyNew} {
		styled(e, core.PageStyleGlass)
		b.Open(base + path)
		readable(t, b, path)
		for name := range strings.SplitSeq(b.Eval(`Array.from(document.querySelectorAll('.input')).map(function(f){return f.name}).join(' ')`), " ") {
			focusOn(b, name)
			b.Wait(path+": "+name+" in sight", `(function(){var f=document.activeElement,h=document.getElementById((f.getAttribute('aria-describedby')||f.id).split(' ')[0]);
return String(f.name==='`+name+`'&&f.getBoundingClientRect().top>=0&&h.getBoundingClientRect().bottom<=window.innerHeight)})()`)
			wantLabel(t, b, path+", in focus", name, "top")
			b.Fill(name, "1")
			focusOn(b, "")
			wantLabel(t, b, path+", filled", name, "top")
		}
	}
}
