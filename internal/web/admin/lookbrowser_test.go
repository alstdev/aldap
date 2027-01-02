//go:build browser

package admin

// This file: what of the look of the console can be measured (SPEC §20.6;
// TESTING 442), in a real browser on a phone and on a wide screen. Run it
// with `make browser`.

import (
	"slices"
	"testing"
	"time"

	"aldap/internal/web/core"
	"aldap/internal/web/ui"
	"aldap/internal/web/webtest"
)

// lookFaults lists what of the page is placed badly:
//   - the text of a button closer than 5 px to its upper or lower edge;
//   - a round or square mark of a choice that is not as high as wide;
//   - a name of a value outside a pair, so the values go to wrong names;
//   - two buttons one under the other closer than 6 px;
//   - a card alone in its row with an empty place under its content;
//   - inputs of one row of a form at different heights;
//   - an address or a value of a table broken in its middle;
//   - a time of a table in several lines;
//   - a button that left the end of a row with a text for its beginning;
//   - a text past the edge of its card.
const lookFaults = `(function(){var out=[],T=function(e){return '"'+e.textContent.trim().replace(/\s+/g,' ').slice(0,40)+'"'},R=function(e){return e.getBoundingClientRect()},
all=function(s,root){return [].filter.call((root||document).querySelectorAll(s),function(e){return e.getClientRects().length})},
lines=function(e){var r=document.createRange();r.selectNodeContents(e);return [].filter.call(r.getClientRects(),function(q){return q.width>1})};
var buttons=all('.btn,.btn-plain');
buttons.forEach(function(e,i){var r=R(e),l=lines(e);
 var gap=Math.min(Math.min.apply(null,l.map(function(q){return q.top}))-r.top,r.bottom-Math.max.apply(null,l.map(function(q){return q.bottom})));
 if(gap<5)out.push('the text of '+T(e)+' '+gap.toFixed(1)+' px from the edge');
 buttons.slice(i+1).forEach(function(o){var q=R(o);if(Math.min(r.right,q.right)-Math.max(r.left,q.left)>2){var v=Math.max(r.top,q.top)-Math.min(r.bottom,q.bottom);if(v<6)out.push(T(e)+' and '+T(o)+' '+v.toFixed(1)+' px apart')}})});
all('input[type=radio],input[type=checkbox]').forEach(function(e){var r=R(e);if(Math.abs(r.width-r.height)>0.5)out.push('the mark '+e.name+' '+r.width.toFixed(1)+' x '+r.height.toFixed(1))});
all('.values>dt').forEach(function(e){out.push(T(e)+' outside a pair')});
all('.section>.card').forEach(function(e){var k=all(':scope>*',e),v=R(e).bottom-parseFloat(getComputedStyle(e).paddingBottom)-Math.max.apply(null,k.map(function(x){return R(x).bottom}));if(v>4)out.push(v.toFixed(1)+' px empty under '+T(e))});
all('.form-grid').forEach(function(g){var f=all(':scope>.field>.input',g);f.forEach(function(e,i){f.slice(i+1).forEach(function(o){if(Math.abs(R(e.parentElement).top-R(o.parentElement).top)<1&&Math.abs(R(e).top-R(o).top)>1)out.push('the inputs '+e.name+' and '+o.name+' at different heights')})})});
all('td>.code-cell').forEach(function(e){if(!/\s/.test(e.textContent)&&lines(e).length>1&&R(e).width<399)out.push(T(e)+' broken in its middle')});
all('.cell-name~span').forEach(function(e){if(!/\s/.test(e.textContent.trim())&&lines(e).length>1&&R(e).width<239)out.push(T(e)+' broken in its middle')});
all('td time').forEach(function(e){if(lines(e).length>1)out.push('the time '+T(e)+' in '+lines(e).length+' lines')});
all('.head-row').forEach(function(e){var k=all(':scope>*',e);if(k.length===2&&k[0].matches('.muted')&&innerWidth>1000&&R(k[1]).top>=R(k[0]).bottom)out.push(T(k[1])+' under its text')});
all('.card').forEach(function(c){all('li,p,dd,dt,code,h2,h3',c).forEach(function(e){var o=Math.max.apply(null,[0].concat(lines(e).map(function(q){return q.right-R(c).right})));if(o>0.5&&!e.closest('.table-box,.code-block'))out.push(T(e)+' '+o.toFixed(1)+' px past the edge of its card')})});
all('.banner').forEach(function(c){all('h2,span,a,button',c).forEach(function(e){var o=Math.max.apply(null,[0].concat(lines(e).map(function(q){return q.right-R(c).right})));if(o>0.5)out.push(T(e)+' '+o.toFixed(1)+' px past the edge of its banner')})});
return out.join('; ')})()`

// recordAlerts are the ones about records of accounts with a page of their own;
// the name of a group is as long as directories make it.
var recordAlerts = []core.Alert{
	{Cause: core.AlertRecords, Since: testNow.Add(-time.Hour), Reason: recordsNameHeld, Object: "corp", Names: []string{"o.koval", "m.bondar"}, Accounts: 3},
	{Cause: core.AlertRecords, Since: testNow.Add(-time.Hour), Reason: recordsAdmins, Object: "CN=insigno-administrators-of-the-head-office,OU=Groups,DC=example,DC=org", Accounts: 1},
	{Cause: core.AlertRecords, Since: testNow.Add(-time.Hour), Reason: recordsCopyLoss, Object: "chat", Accounts: 312},
}

// TestBrowser_ConsoleLook is TESTING.md 442.
func TestBrowser_ConsoleLook(t *testing.T) {
	vault := []string{pathHome, pathLocks, pathAdmins, pathSettings, editHref("ratelimit.ip.window"), pathDraft, pathUsers, pathHeld, appHref("chat"), pathAccount}
	directory := []string{pathLocks, pathUsers, pathDir, pathDirUserNew, pathGroupNew, pathFieldList, pathFieldNew, pathRequests, pathBreaches}
	people := []string{pathHome, pathUsers, pathLocks, pathEvents, pathAccount}
	for _, tc := range []struct {
		mode, role string
		pages      []string
	}{{core.ModeVault, core.RoleAdmin, vault}, {core.ModeStandalone, core.RoleAdmin, directory}, {core.ModeVault, core.RoleOperator, people}} {
		t.Run(tc.mode+" "+tc.role, func(t *testing.T) {
			e, base, spki := consoleSite(t)
			e.core.realKeys(60)
			if tc.mode == core.ModeStandalone {
				e.core.standalone()
				e.core.confirmed(252 * time.Second)
				e.now = dirNow
			}
			e.core.set(func(f *fakeCore) {
				f.role, f.apps[0].Cache, f.sessions = tc.role, "replica", openSessions()
				f.guard.Lockdown, f.alerts = true, append(slices.Clone(everyAlert), recordAlerts...)
				f.overview.Warnings = []core.SettingWarning{{Key: "events.syslog.allow_plaintext"}, {Key: "notify.channel[0].allow_plaintext"}}
				f.drafts.keys, f.heldNames = sampleDraftKeys(), sampleNames()
			})
			b := webtest.StartBrowser(t, testHost, spki)
			b.Open(base + pathSignIn)
			fillSignIn(b)
			b.Submit("otp")
			for _, lang := range ui.Langs {
				b.Call(b.Session(), "Network.enable", map[string]any{}, nil)
				b.Call(b.Session(), "Network.setExtraHTTPHeaders", map[string]any{"headers": map[string]string{"Accept-Language": lang}}, nil)
				for _, width := range []int{390, 1440} {
					b.Call(b.Session(), "Emulation.setDeviceMetricsOverride", map[string]any{"width": width, "height": 844, "deviceScaleFactor": 1, "mobile": false}, nil)
					for _, path := range tc.pages {
						b.Open(base + path)
						if got := b.Eval(`location.pathname+location.search+' '+document.documentElement.lang`); got != path+" "+lang {
							t.Fatalf("the page is %s, want %s %s\n%s", got, path, lang, b.Eval(`document.body.innerText`))
						}
						if got := b.Eval(lookFaults); got != "" {
							t.Errorf("%s, %s, %d px: %s", path, lang, width, got)
						}
					}
				}
			}
		})
	}
}
