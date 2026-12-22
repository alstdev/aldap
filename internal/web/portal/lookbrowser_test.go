//go:build browser

package portal

// This file: the look of the user page in a real browser (SPEC §40.2,
// TESTING.md 408, 410), driven by webtest.Browser. Run it with
// `make browser`.

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// lookProbe lists what a person cannot read or reach on the page: a text
// inside a card or on a button that is too pale for the color under it, a
// button that is too small, a page wider than the window. A text on the
// background of the page itself is checked from the style sheet
// (TestLook_Contrast): a gradient has no one color.
const lookProbe = `(function(){
var out=[];
function rgb(s){var m=s.match(/[\d.]+/g);return m?m.map(Number):[0,0,0,0]}
function lum(c){var v=[0,1,2].map(function(i){var x=c[i]/255;return x<=0.04045?x/12.92:Math.pow((x+0.055)/1.055,2.4)});return 0.2126*v[0]+0.7152*v[1]+0.0722*v[2]}
function under(e){for(;e&&e!==document.body;e=e.parentElement){var c=rgb(getComputedStyle(e).backgroundColor);if(c.length<4||c[3]===1)return c}return null}
document.querySelectorAll('body *').forEach(function(e){
if(e.closest('.menu-panel')||!e.getClientRects().length)return;
var own=Array.prototype.some.call(e.childNodes,function(n){return n.nodeType===3&&n.data.trim()});
var name=e.tagName+'.'+e.className+' «'+e.textContent.trim().slice(0,40)+'»';
if(own){var bg=under(e);if(bg){var a=lum(rgb(getComputedStyle(e).color)),b=lum(bg),r=(Math.max(a,b)+0.05)/(Math.min(a,b)+0.05);if(r<4.5)out.push('contrast '+r.toFixed(2)+': '+name)}}
if(e.matches('button,a.btn,a.btn-plain,.input,summary')&&e.getBoundingClientRect().height<43.9)out.push('height: '+name);
});
if(document.documentElement.scrollWidth>window.innerWidth)out.push('wider than the window: '+document.documentElement.scrollWidth);
return JSON.stringify(out)})()`

// screen sets the size of the window and what the system prefers.
func screen(b *webtest.Browser, width int, scheme, forced string) {
	b.Call(b.Session(), "Emulation.setDeviceMetricsOverride", map[string]any{"width": width, "height": 844, "deviceScaleFactor": 1, "mobile": false}, nil)
	b.Call(b.Session(), "Emulation.setEmulatedMedia", map[string]any{"features": []map[string]string{
		{"name": "prefers-color-scheme", "value": scheme}, {"name": "forced-colors", "value": forced}}}, nil)
}

func readable(t *testing.T, b *webtest.Browser, what string) {
	t.Helper()
	var problems []string
	if err := json.Unmarshal([]byte(b.Eval(lookProbe)), &problems); err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	for _, p := range problems {
		t.Errorf("%s: %s", what, p)
	}
}

const (
	strapShown = `(function(){var s=getComputedStyle(document.querySelector('.column'),'::after');return String(s.content==='""'&&s.display!=='none')})()`
	// palette is everything the theme decides on.
	palette = `(function(){var s=getComputedStyle(document.body);return [s.backgroundImage,s.backgroundColor,s.color,getComputedStyle(document.querySelector('.column-card')).backgroundColor,getComputedStyle(document.querySelector('.btn')).backgroundColor].join('|')})()`
)

// TestBrowser_Look is TESTING.md 410 for the style plain: every page is
// legible on a phone and on a desktop in both themes, a long name of the
// organization keeps clear of the menu, the strap hangs on both steps of
// the sign-in only, and with the forced colors of the system nothing is
// drawn behind the text.
func TestBrowser_Look(t *testing.T) {
	e, base, spki := signedInSite(t)
	b := webtest.StartBrowser(t, testHost, spki)
	long := strings.Repeat("Департамент ", 10) + strings.Repeat("w", 8)
	if n := len([]rune(long)); n != 128 {
		t.Fatalf("the long name has %d characters", n)
	}

	for _, width := range []int{320, 390, 1440} {
		screen(b, width, "light", "none")
		for _, name := range []string{"Example Org", long, strings.Repeat("w", 128)} {
			e.setInfo(func(i *core.PortalInfo) { i.OrgName = name })
			b.Open(base + pathSignIn)
			what := strconv.Itoa(width) + " px, a name of " + strconv.Itoa(len([]rune(name)))
			if got := b.Eval(`document.querySelector('.org').textContent.trim()`); got != strings.TrimSpace(name) {
				t.Fatalf("the page still has the name %q", got)
			}
			readable(t, b, "sign-in, "+what)
			if got := b.Eval(`(function(){var o=document.querySelector('.org').getBoundingClientRect(),m=document.querySelector('.menu').getBoundingClientRect(),w=document.documentElement.clientWidth;
return (o.right<=m.left?'clear':'under the menu')+' '+(Math.abs((o.left+o.right)/2-w/2)<=1?'middle':'aside')})()`); got != "clear middle" {
				t.Errorf("%s: the name is %s", what, got)
			}
		}
	}
	e.setInfo(func(i *core.PortalInfo) { i.OrgName = "Example Org" })

	// Both steps of the sign-in have the strap, the pages after it do not.
	screen(b, 390, "light", "none")
	b.Open(base + pathSignIn)
	if got := b.Eval(strapShown); got != "true" {
		t.Error("the sign-in has no strap")
	}
	b.Fill("username", testUser)
	b.Fill("password", testPassword)
	b.Submit("password")
	readable(t, b, "the code")
	if got := b.Eval(strapShown); got != "true" {
		t.Error("the step of the code has no strap")
	}
	b.Fill("otp", testCode)
	b.Submit("otp")
	withRequests(e, requestOne)
	ownEntry(e)
	pages := []string{pathHome, pathChange, pathApprove, pathDetails, pathKeyNew, pathAppPasswordNew + "?profile=chat", pathAppPasswordNew + "?profile=mail", pathAppPasswordRevoke + "?profile=chat", pathLink, pathAppLink}
	for i, look := range []core.PortalInfo{
		{}, {Color: "grass", Background: "dawn"}, {Color: "copper", Background: "deep"}, {Color: "graphite", Background: "pearl"}, {Color: "nothing", Background: "url(x)"},
	} {
		e.setInfo(func(i *core.PortalInfo) { i.Color, i.Background = look.Color, look.Background })
		for _, scheme := range []string{"light", "dark"} {
			for _, width := range []int{390, 1440} {
				screen(b, width, scheme, "none")
				for _, path := range pages {
					if i > 1 && path != pathHome && path != pathApprove && path != pathChange {
						continue // the cards are the same; the values are checked from the style sheet
					}
					b.Open(base + path)
					if got := b.Eval(`location.pathname`); !strings.HasPrefix(path, got) {
						t.Fatalf("%s led to %s", path, got)
					}
					what := path + " " + scheme + " " + strconv.Itoa(width) + " " + look.Color
					if got, want := b.Eval(`document.body.dataset.color`), lookOf(look).Color; got != want {
						t.Fatalf("%s: the page has the color %q, want %q", what, got, want)
					}
					readable(t, b, what)
					if b.Eval(strapShown) != "false" {
						t.Errorf("%s: a strap", what)
					}
				}
			}
		}
	}

	// The dark theme of the system and the one the person chose are the
	// same colors.
	e.setInfo(func(i *core.PortalInfo) { i.Color, i.Background = "ocean", "aurora" })
	screen(b, 390, "dark", "none")
	b.Open(base + pathChange)
	bySystem := b.Eval(palette)
	screen(b, 390, "light", "none")
	light := b.Eval(palette)
	b.Loaded(func() {
		b.Eval(`(function(){document.querySelector('button[name="theme"][value="dark"]').click();return ''})()`)
	})
	if byPerson := b.Eval(palette); byPerson != bySystem || byPerson == light {
		t.Errorf("dark by the person %s\ndark by the system %s\nlight %s", byPerson, bySystem, light)
	}

	// Forced colors: no background, no strap, visible borders.
	screen(b, 390, "light", "active")
	b.Open(base + pathChange)
	if got := b.Eval(`(function(){var s=getComputedStyle(document.body).backgroundImage,f=getComputedStyle(document.querySelector('.input')),n=getComputedStyle(document.querySelector('.btn'));
return s+' '+(parseFloat(f.borderTopWidth)>0)+' '+(parseFloat(n.borderTopWidth)>0)})()`); got != "none true true" {
		t.Errorf("forced colors: %s", got)
	}
	b.Other()
}
