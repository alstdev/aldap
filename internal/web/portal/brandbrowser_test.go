//go:build browser

package portal

// This file: the mark and the lettering of the user page in a real browser
// (SPEC §41.2, §41.3, TESTING.md 435, 441). Run it with `make browser`.

import (
	"strconv"
	"strings"
	"testing"

	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

const (
	// markColors compares the mark with the main button of the same page.
	markColors = `(function(){var s=function(q){return getComputedStyle(document.querySelector(q))},b=s('main .btn'),t=s('.mark rect').fill,f=s('.mark path').fill;
return t===b.backgroundColor&&f===b.color&&s('.mark circle').fill===t&&t!==f?'':'tile '+t+', figure '+f+', button '+b.backgroundColor+' '+b.color})()`
	// cardMiddle lists what of the first lines of the card is not in its
	// middle: the drawing of the lettering and every line of the text under
	// it have the same distance to both edges of the card. The names of the
	// fields and the hints under them begin at the left.
	cardMiddle = `(function(){var out=[],c=document.querySelector('.column-card').getBoundingClientRect(),
gaps=function(n,r){var l=r.left-c.left,e=c.right-r.right;if(!r.width||l<0||e<0||Math.abs(l-e)>0.5)out.push(n+' '+l.toFixed(1)+' and '+e.toFixed(1)+' px from the edges')};
gaps('the lettering',document.querySelector('.card-name .logo path').getBoundingClientRect());
var t=document.createRange();t.selectNodeContents(document.querySelector('.card-sub'));
[].forEach.call(t.getClientRects(),function(r,i){gaps('line '+(i+1)+' under it',r)});
[].forEach.call(document.querySelectorAll('.column-card label,.column-card .hint'),function(e){if(getComputedStyle(e).textAlign!=='start')out.push('"'+e.textContent.trim()+'" is '+getComputedStyle(e).textAlign)});
return out.join('; ')})()`
	// headerBoxes lists what overlaps or leaves the window in the header.
	headerBoxes = `(function(){var out=[],box=function(q){var e=document.querySelector(q);return e&&e.getBoundingClientRect()},
all={mark:box('.top .mark'),lettering:box('.top .logo'),organization:box('.top .org'),menu:box('.top .menu>summary')},names=Object.keys(all).filter(function(n){return all[n]});
names.forEach(function(n,i){var a=all[n];if(a.left<0||a.right>document.documentElement.clientWidth+0.5||!a.width||!a.height)out.push(n+' leaves the window');
names.slice(i+1).forEach(function(m){var b=all[m];if(a.left<b.right-0.5&&b.left<a.right-0.5&&a.top<b.bottom-0.5&&b.top<a.bottom-0.5)out.push(n+' over '+m)})});
var o=document.querySelector('.top .org');if(o&&o.scrollWidth>o.clientWidth+1)out.push('the organization is cut');return out.join(', ')})()`
)

// TestBrowser_Brand is TESTING.md 435.
func TestBrowser_Brand(t *testing.T) {
	e, base, spki := signedInSite(t)
	b := webtest.StartBrowser(t, testHost, spki)
	long := strings.Repeat("Департамент ", 10) + strings.Repeat("w", 8)

	screen(b, 390, "light", "none")
	b.Open(base + pathSignIn)
	if got := b.Eval(`(function(){var l=document.querySelector('h1 .logo').getBoundingClientRect();return l.width.toFixed(1)+' '+l.height.toFixed(1)})()`); got != "157.2 36.8" {
		t.Errorf("the lettering of the card is %s", got)
	}
	for _, name := range []string{"Example Org", long, strings.Repeat("w", 128), ""} {
		e.setInfo(func(i *core.PortalInfo) { i.OrgName = name })
		b.Open(base + pathLink)
		if got := b.Eval(headerBoxes); got != "" {
			t.Errorf("before the sign-in, a name of %d: %s", len([]rune(name)), got)
		}
	}
	e.setInfo(func(i *core.PortalInfo) { i.OrgName = "Example Org" })
	b.Open(base + pathSignIn)
	b.Fill("username", testUser)
	b.Fill("password", testPassword)
	b.Submit("password")
	b.Fill("otp", testCode)
	b.Submit("otp")

	for _, style := range core.PageStyles {
		for _, scheme := range []string{"light", "dark"} {
			screen(b, 390, scheme, "none")
			for _, color := range core.PageColors {
				e.setInfo(func(i *core.PortalInfo) { i.Style, i.Color = style, color })
				b.Open(base + pathChange)
				if got := b.Eval(`document.body.dataset.style+' '+document.body.dataset.color`); got != style+" "+color {
					t.Fatalf("the page has the look %q, want %s %s", got, style, color)
				}
				if got := b.Eval(markColors); got != "" {
					t.Errorf("%s, %s, %s: %s", style, scheme, color, got)
				}
			}
		}
		screen(b, 390, "light", "active")
		b.Open(base + pathChange)
		if got := b.Eval(`(function(){var d=document.createElement('i');d.style.cssText='color:CanvasText;background:Canvas;forced-color-adjust:none';document.body.append(d);
var c=getComputedStyle(d),s=function(q){return getComputedStyle(document.querySelector(q))};
return [s('.top .logo path').fill===c.color,s('.mark rect').fill===c.color,s('.mark path').fill===c.backgroundColor,c.color!==c.backgroundColor].join(' ')})()`); got != "true true true true" {
			t.Errorf("%s, forced colors: %s", style, got)
		}
		for _, width := range []int{320, 390, 1440} {
			screen(b, width, "light", "none")
			for _, name := range []string{"Example Org", long, strings.Repeat("w", 128), ""} {
				e.setInfo(func(i *core.PortalInfo) { i.OrgName = name })
				b.Open(base + pathHome)
				if got := b.Eval(headerBoxes); got != "" {
					t.Errorf("%s, %s px, a name of %d: %s", style, strconv.Itoa(width), len([]rune(name)), got)
				}
				if got := b.Eval(`(function(){var m=document.querySelector('.top .mark').getBoundingClientRect(),l=document.querySelector('.top .logo').getBoundingClientRect();
return [m.width,m.height,l.width.toFixed(1),l.height.toFixed(1)].join(' ')})()`); got != "40 40 75.8 17.8" {
					t.Errorf("%s, %d px: the sizes are %s", style, width, got)
				}
			}
		}
	}
	b.Other()
}

// TestBrowser_SignInMiddle is TESTING.md 441: on both steps of the sign-in
// the lettering and the text under it stand in the middle of the card, in
// both styles, on a phone and on a wide screen, also when the text takes
// several lines.
func TestBrowser_SignInMiddle(t *testing.T) {
	e, base, spki := signedInSite(t)
	b := webtest.StartBrowser(t, testHost, spki)
	b.Open(base + pathSignIn)
	b.Fill("username", testUser)
	b.Fill("password", testPassword)
	b.Submit("password")
	for _, path := range []string{pathCode, pathSignIn} {
		if path == pathSignIn {
			b = b.Other() // a browser that waits for no code
		}
		for _, style := range core.PageStyles {
			for _, text := range []string{"", strings.Repeat("Вхід до робочих застосунків ", 4), strings.Repeat("w", 100)} {
				e.setInfo(func(i *core.PortalInfo) {
					i.Style, i.Subtitle = style, map[string]string{"en": text, "uk": text}
				})
				for _, width := range []int{320, 390, 1440} {
					screen(b, width, "light", "none")
					b.Open(base + path)
					if got, want := b.Eval(`location.pathname+' '+document.body.dataset.style`), path+" "+style; got != want {
						t.Fatalf("the page is %q, want %q", got, want)
					}
					if got := b.Eval(cardMiddle); got != "" {
						t.Errorf("%s, %s, %d px, a text of %d: %s", path, style, width, len([]rune(text)), got)
					}
				}
			}
		}
	}
}
