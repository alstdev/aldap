// The one script of the web containers (SPEC §20.3). The user page works
// without it but for the actions that act as a second factor (SPEC §36.6).
// The admin console needs it for the key that keeps its session (SPEC
// §33.7); everything else only adds comfort.
(function () {
  'use strict';

  // The language and theme menu closes on a click outside it and on Escape.
  var menus = document.querySelectorAll('details.menu');
  function closeMenus(except) {
    for (var i = 0; i < menus.length; i++) {
      if (menus[i] !== except) {
        menus[i].removeAttribute('open');
      }
    }
  }
  document.addEventListener('click', function (event) {
    var inside = event.target instanceof Element ? event.target.closest('details.menu') : null;
    closeMenus(inside);
  });
  document.addEventListener('keydown', function (event) {
    if (event.key !== 'Escape') {
      return;
    }
    for (var i = 0; i < menus.length; i++) {
      if (menus[i].hasAttribute('open')) {
        menus[i].removeAttribute('open');
        var summary = menus[i].querySelector('summary');
        if (summary) {
          summary.focus();
        }
      }
    }
  });

  // A created code is copied with one click where the browser allows it.
  var copies = document.querySelectorAll('[data-copy]');
  function copy(event) {
    var button = event.currentTarget;
    var source = document.getElementById(button.getAttribute('data-copy'));
    if (!source) {
      return;
    }
    navigator.clipboard.writeText(source.textContent).then(function () {
      button.textContent = button.getAttribute('data-copied');
    });
  }
  if (navigator.clipboard && navigator.clipboard.writeText) {
    for (var j = 0; j < copies.length; j++) {
      copies[j].hidden = false;
      copies[j].addEventListener('click', copy);
    }
  }

  // A page to print has a button for it where a script can print.
  var prints = document.querySelectorAll('[data-print]');
  for (var pr = 0; pr < prints.length; pr++) {
    prints[pr].hidden = false;
    prints[pr].addEventListener('click', function () { window.print(); });
  }

  // A form marked data-once is sent once: a second press while the
  // answer is on its way does nothing.
  function once(event) {
    var form = event.currentTarget;
    if (form.hasAttribute('data-sent')) {
      event.preventDefault();
      return;
    }
    form.setAttribute('data-sent', '');
  }
  var onceForms = document.querySelectorAll('form[data-once]');
  for (var k = 0; k < onceForms.length; k++) {
    onceForms[k].addEventListener('submit', once);
  }
  // A page taken from the history of the browser can be sent again.
  window.addEventListener('pageshow', function () {
    for (var i = 0; i < onceForms.length; i++) {
      onceForms[i].removeAttribute('data-sent');
    }
  });

  // A list marked data-picks chooses the option it belongs to: choosing
  // a unit chooses «All entries into one unit».
  var picks = document.querySelectorAll('select[data-picks]');
  for (var m = 0; m < picks.length; m++) {
    picks[m].addEventListener('change', function (event) {
      var choice = document.getElementById(event.currentTarget.getAttribute('data-picks'));
      if (choice) {
        choice.checked = true;
      }
    });
  }

  // The countdowns of the header: how long a deletion or a mass action
  // needs no 2FA code and how long the server permission lasts. At zero
  // a countdown disappears; the core checks either way.
  function countDown(timer) {
    var timerText = timer.querySelector('.timer-time');
    var timerEnd = Date.now() + parseInt(timer.getAttribute('data-left'), 10) * 1000;
    var timerID = 0;
    var timerTick = function () {
      var left = Math.ceil((timerEnd - Date.now()) / 1000);
      if (!(left > 0) || !timerText) {
        timer.hidden = true;
        window.clearInterval(timerID);
        return;
      }
      var seconds = left % 60;
      timerText.textContent = Math.floor(left / 60) + ':' + (seconds < 10 ? '0' : '') + seconds;
    };
    timerID = window.setInterval(timerTick, 1000);
    timerTick();
  }
  var timers = document.querySelectorAll('[role="timer"][data-left]');
  for (var t = 0; t < timers.length; t++) {
    countDown(timers[t]);
  }

  // The code of a password link comes after # in the address. It is put
  // into the field and taken out of the address; it is never sent before
  // the person sends the form.
  var linkField = document.querySelector('[data-link-code]');
  if (linkField) {
    var linkMark = document.getElementById(linkField.getAttribute('data-link-code'));
    var linkCode = window.location.hash.slice(1);
    if (/^[A-Za-z0-9-]{1,64}$/.test(linkCode)) {
      if (linkField.value === '') {
        linkField.value = linkCode;
        if (linkMark) {
          linkMark.hidden = false;
        }
      }
      if (window.history && window.history.replaceState) {
        window.history.replaceState(null, '', window.location.pathname + window.location.search);
      }
    }
    linkField.addEventListener('input', function () {
      if (linkMark) {
        linkMark.hidden = true;
      }
    });
  }

  // A link to «Change password» may carry the name of the account after
  // # as login=<name>. Only that key is read, and never a password or a
  // code: the name is checked (at most 256 bytes, no control characters)
  // and put into the name field of the sign-in page as its value, and
  // what follows # leaves the address. A name the person has typed is
  // kept.
  var loginParts = window.location.hash.slice(1).split('&');
  var loginName = null;
  for (var loginIndex = 0; loginIndex < loginParts.length && loginName === null; loginIndex++) {
    if (loginParts[loginIndex].indexOf('login=') === 0) {
      loginName = loginParts[loginIndex].slice('login='.length);
    }
  }
  if (loginName !== null) {
    try {
      loginName = decodeURIComponent(loginName);
    } catch (e) {
      loginName = '';
    }
    if (loginName === '' || new TextEncoder().encode(loginName).length > 256 || /[\u0000-\u001f\u007f-\u009f]/.test(loginName)) {
      loginName = '';
    }
    var loginForm = document.querySelector('form[data-login-hash]');
    var loginField = loginForm && loginForm.querySelector('[name="username"]');
    if (loginField && loginName !== '' && loginField.value === '') {
      loginField.value = loginName;
      var loginNext = loginForm.querySelector('[name="password"]');
      if (loginNext) {
        loginNext.focus();
      }
    }
    if (window.history && window.history.replaceState) {
      window.history.replaceState(null, '', window.location.pathname + window.location.search);
    }
  }

  // The button with an eye shows and hides what is typed in a password
  // field. A shown password is hidden again before its form is sent, so
  // the browser does not keep it as ordinary text.
  function showPassword(button, shown) {
    var field = document.getElementById(button.getAttribute('data-eye'));
    var label = button.getAttribute(shown ? 'data-hide' : 'data-show');
    if (!field) {
      return;
    }
    field.type = shown ? 'text' : 'password';
    button.setAttribute('aria-pressed', shown ? 'true' : 'false');
    button.setAttribute('aria-label', label);
    button.setAttribute('title', label);
  }
  var eyes = document.querySelectorAll('[data-eye]');
  function hideAll() {
    for (var i = 0; i < eyes.length; i++) {
      showPassword(eyes[i], false);
    }
  }
  for (var e = 0; e < eyes.length; e++) {
    eyes[e].hidden = false;
    eyes[e].addEventListener('click', function (event) {
      var button = event.currentTarget;
      showPassword(button, button.getAttribute('aria-pressed') !== 'true');
    });
    var eyeField = document.getElementById(eyes[e].getAttribute('data-eye'));
    if (eyeField && eyeField.form) {
      eyeField.form.addEventListener('submit', hideAll);
    }
  }

  // The rules of a new password are checked while it is typed. The check
  // repeats the one of the server, which has the last word.
  var ruleChecks = {
    'min_length': function (chars, limit) { return chars.length >= limit; },
    'require_upper': function (chars, limit, text) { return /\p{Lu}/u.test(text); },
    'require_lower': function (chars, limit, text) { return /\p{Ll}/u.test(text); },
    'require_digit': function (chars, limit, text) { return /\p{Nd}/u.test(text); },
    'require_symbol': function (chars) {
      var symbols = rules.getAttribute('data-symbols') || '';
      for (var i = 0; i < chars.length; i++) {
        if (symbols.indexOf(chars[i]) >= 0) {
          return true;
        }
      }
      return false;
    },
    'ascii_only': function (chars) {
      for (var i = 0; i < chars.length; i++) {
        var code = chars[i].codePointAt(0);
        if (code < 0x20 || code > 0x7e) {
          return false;
        }
      }
      return true;
    },
    'org_words': function (chars, limit, text) { return deniedIn(text).length === 0; }
  };
  var rules = document.querySelector('[data-rules]');
  // The words of the organization a password must not contain (SPEC
  // 42.13), in lower case; deniedIn lists those a text has.
  var denied = ((rules && rules.getAttribute('data-denied')) || '').split(' ').filter(Boolean);
  function deniedIn(text) {
    var low = text.toLowerCase();
    return denied.filter(function (word) { return low.indexOf(word) >= 0; });
  }
  var ruleField = rules ? document.getElementById(rules.getAttribute('data-rules')) : null;
  function checkRules() {
    var text = ruleField.value;
    var chars = Array.from(text);
    var items = rules.querySelectorAll('[data-rule]');
    for (var i = 0; i < items.length; i++) {
      var check = ruleChecks[items[i].getAttribute('data-rule')];
      if (!check) {
        continue;
      }
      var limit = parseInt(items[i].getAttribute('data-limit'), 10) || 0;
      var ok = text !== '' && check(chars, limit, text);
      if (ok) {
        items[i].setAttribute('data-state', 'ok');
      } else {
        items[i].removeAttribute('data-state');
      }
      var icon = items[i].querySelector('svg');
      if (icon) {
        icon.setAttribute('aria-label', rules.getAttribute(ok ? 'data-ok' : 'data-todo'));
      }
      var count = items[i].querySelector('.rule-count');
      if (count) {
        count.hidden = text === '';
        count.textContent = ' ' + rules.getAttribute('data-count').replace('{n}', String(chars.length));
      }
      var found = items[i].querySelector('.rule-found');
      if (found) {
        var words = deniedIn(text);
        found.hidden = words.length === 0;
        found.textContent = words.length === 0 ? '' : rules.getAttribute('data-found').replace('{words}', words.join(', '));
      }
    }
  }
  if (rules && ruleField) {
    ruleField.addEventListener('input', checkRules);
    if (ruleField.value !== '') {
      checkRules();
    }
  }

  // The generator of passwords (SPEC 18.6). It works in the browser only:
  // a generated password reaches the server with the form and no earlier.
  var gen = document.querySelector('[data-generator]');
  var random = window.crypto && window.crypto.getRandomValues ? window.crypto : null;
  // below returns a whole number from 0 to n-1, each equally likely:
  // values of the last, incomplete run of n are thrown away.
  function below(n) {
    var buffer = new Uint16Array(1);
    var limit = 65536 - (65536 % n);
    do {
      random.getRandomValues(buffer);
    } while (buffer[0] >= limit);
    return buffer[0] % n;
  }
  function pick(text) {
    return text.charAt(below(text.length));
  }
  // The characters of a chars password: no l, I, O, 0 and 1, which look
  // alike.
  var genUpper = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
  var genLower = 'abcdefghijkmnopqrstuvwxyz';
  var genDigits = '23456789';
  var genSymbols = '!#$%&*+-.=?@_';
  var genSeparators = '-._+=';
  function hasOneOf(text, set) {
    for (var i = 0; i < text.length; i++) {
      if (set.indexOf(text.charAt(i)) >= 0) {
        return true;
      }
    }
    return false;
  }
  // chars returns length characters with every class among them. A draw
  // that lacks a class or ends with @, the separator of a password and a
  // 2FA code, is thrown away as a whole.
  function generateChars(length) {
    var all = genUpper + genLower + genDigits + genSymbols;
    for (;;) {
      var out = '';
      for (var i = 0; i < length; i++) {
        out += pick(all);
      }
      if (hasOneOf(out, genUpper) && hasOneOf(out, genLower) && hasOneOf(out, genDigits) && hasOneOf(out, genSymbols) && out.charAt(out.length - 1) !== '@') {
        return out;
      }
    }
  }
  // words returns count words of the list, each with a capital first
  // letter, one separator chosen for the whole password between them and
  // two digits at the end. Words are added until the password is as long
  // as min; a password longer than max is drawn again.
  function generateWords(list, count, min, max) {
    for (var attempt = 0; attempt < 200; attempt++) {
      var separator = pick(genSeparators);
      var digits = String(below(10)) + String(below(10));
      var out = '';
      var used = 0;
      while (used < count || (out.length + digits.length < min && used < 64)) {
        var word = list[below(list.length)];
        out += word.charAt(0).toUpperCase() + word.slice(1) + separator;
        used++;
      }
      out += digits;
      if (out.length >= min && out.length <= max) {
        return out;
      }
    }
    return '';
  }
  // hasName repeats the rule «no user name in the password» for the name
  // the page knows.
  function hasName(password, name) {
    var low = password.toLowerCase();
    var parts = [name.toLowerCase().trim()];
    parts.push(parts[0].split('@')[0]);
    for (var i = 0; i < parts.length; i++) {
      if (Array.from(parts[i]).length >= 3 && low.indexOf(parts[i]) >= 0) {
        return true;
      }
    }
    return false;
  }
  function setUpGenerator() {
    var listHolder = document.getElementById(gen.getAttribute('data-list'));
    var list = listHolder ? listHolder.getAttribute('data-words').split(' ') : [];
    // A word that has a denied one makes no password. Enough words stay
    // whatever is denied (TestWordList_Denied).
    list = list.filter(function (word) { return deniedIn(word).length === 0; });
    var field = document.getElementById(gen.getAttribute('data-field'));
    var repeat = document.getElementById(gen.getAttribute('data-repeat'));
    var kinds = gen.querySelectorAll('[data-kind]');
    var button = gen.querySelector('[data-generate]');
    var result = gen.querySelector('.generated');
    var value = document.getElementById('generated');
    var min = parseInt(gen.getAttribute('data-min'), 10) || 0;
    var max = parseInt(gen.getAttribute('data-max'), 10) || 0;
    var count = parseInt(gen.getAttribute('data-count'), 10) || 0;
    var length = Math.min(Math.max(parseInt(gen.getAttribute('data-length'), 10) || 0, min), max);
    var name = gen.getAttribute('data-name') || '';
    if (!field || !repeat || !button || !result || !value || min < 1 || max < min || length < 4) {
      return;
    }
    // Words are offered where a words password fits the bounds of the
    // length: one is drawn to find out.
    var wordsFit = list.length > 1 && count > 0 && generateWords(list, count, min, max) !== '';
    var kind = gen.getAttribute('data-generator');
    if (!wordsFit) {
      kind = 'chars';
    }
    function showKind() {
      for (var i = 0; i < kinds.length; i++) {
        var own = kinds[i].getAttribute('data-kind');
        kinds[i].setAttribute('aria-pressed', own === kind ? 'true' : 'false');
        if (own === 'words' && !wordsFit) {
          kinds[i].hidden = true;
        }
      }
    }
    function draw() {
      for (var attempt = 0; attempt < 200; attempt++) {
        var password = kind === 'words' ? generateWords(list, count, min, max) : generateChars(length);
        if (password !== '' && !hasName(password, name) && deniedIn(password).length === 0) {
          return password;
        }
      }
      return '';
    }
    function generate() {
      var password = draw();
      if (password === '' && kind === 'words') {
        // No words password came out within the bounds: characters do.
        kind = 'chars';
        showKind();
        password = draw();
      }
      if (password === '') {
        return;
      }
      value.textContent = password;
      result.hidden = false;
      field.value = password;
      repeat.value = password;
      for (var i = 0; i < eyes.length; i++) {
        if (eyes[i].getAttribute('data-eye') === field.id) {
          showPassword(eyes[i], true);
        }
      }
      var label = button.querySelector('span');
      if (label) {
        label.textContent = button.getAttribute('data-generate');
      }
      if (rules && ruleField === field) {
        checkRules();
      }
    }
    for (var i = 0; i < kinds.length; i++) {
      kinds[i].addEventListener('click', function (event) {
        kind = event.currentTarget.getAttribute('data-kind');
        showKind();
        if (!result.hidden) {
          generate();
        }
      });
    }
    button.addEventListener('click', generate);
    showKind();
    gen.hidden = false;
  }
  if (gen && random) {
    setUpGenerator();
  }

  // The session of the admin console is kept with a key of this browser
  // (SPEC §33.7). The sign-in page creates an ECDSA P-256 key whose
  // private half cannot be exported, keeps it in IndexedDB and sends the
  // public half with the form; without the key the sign-in does not
  // finish. The pages after sign-in sign a one-time challenge of the
  // core with it before the session needs a new signature. The user page
  // creates such a key too, where the browser can: it signs the actions
  // that act as a second factor (SPEC §36.6). A key goes with its session,
  // except the key of a browser the core keeps as a trusted one: the
  // pages after the sign-in name it and until when it is kept, and the
  // next sign-in sends it again (SPEC §39.2).
  var keyLife = 25 * 60 * 60 * 1000;
  var keyForm = document.querySelector('form[data-session-key]');
  var pageForms = document.querySelectorAll('form[data-page-sign]');
  var keyOptional = keyForm !== null && keyForm.getAttribute('data-session-key') === 'optional';
  var keyDays = keyForm === null ? 0 : Number(keyForm.getAttribute('data-browser-days'));
  var trusted = document.querySelector('[data-browser-key]');
  var trustedPage = trusted !== null && trusted.getAttribute('data-browser-place') === 'portal';
  var keyBase = keyOptional || trustedPage || pageForms.length > 0 ? 'aldap-page' : 'aldap-console';

  function base64url(buffer) {
    var bytes = new Uint8Array(buffer);
    var text = '';
    for (var i = 0; i < bytes.length; i++) {
      text += String.fromCharCode(bytes[i]);
    }
    return window.btoa(text).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  // keyStore runs work on the store of the keys in one transaction and
  // gives the result of the request work returns.
  function keyStore(mode, work) {
    return new Promise(function (resolve, reject) {
      var open = window.indexedDB.open(keyBase, 1);
      open.onupgradeneeded = function () {
        open.result.createObjectStore('keys', { keyPath: 'id' });
      };
      open.onerror = function () {
        reject(open.error);
      };
      open.onsuccess = function () {
        var db = open.result;
        var done = false;
        var tx = db.transaction('keys', mode);
        var request = work(tx.objectStore('keys'));
        tx.oncomplete = function () {
          db.close();
          resolve(request ? request.result : null);
        };
        tx.onerror = tx.onabort = function () {
          if (!done) {
            done = true;
            db.close();
            reject(tx.error);
          }
        };
      };
    });
  }

  // signInKey gives the public half of the key a sign-in sends: that of a
  // trusted browser, or of a new key. Keys nothing needs any more go: those
  // of sessions that are over and, once the browser is forgotten or no
  // browser is kept, those of a trusted one.
  function signInKey() {
    if (!window.crypto || !window.crypto.subtle || !window.indexedDB) {
      return Promise.reject(new Error('no Web Crypto or IndexedDB'));
    }
    var now = Date.now();
    var kept = null;
    return keyStore('readwrite', function (store) {
      var all = store.openCursor();
      all.onsuccess = function () {
        var cursor = all.result;
        if (!cursor) {
          return;
        }
        var saved = cursor.value;
        var known = keyDays > 0 && saved.until > now;
        if (known && saved.pub && usable(saved)) {
          kept = kept && kept.until >= saved.until ? kept : saved;
        } else if (!known && !(now - (saved.used || saved.created) < keyLife)) {
          cursor['delete']();
        }
        cursor['continue']();
      };
      return null;
    }).then(function () {
      if (!kept) {
        return createKey();
      }
      kept.used = now;
      return keyStore('readwrite', function (store) {
        store.put(kept);
        return null;
      }).then(function () {
        return kept.pub;
      });
    });
  }

  // usable reports a kept private key that cannot leave the browser.
  function usable(saved) {
    return !!saved && !!saved.key && !saved.key.extractable && saved.key.type === 'private';
  }

  // createKey creates the key of a new session, keeps it, reads it back
  // and gives the public half.
  function createKey() {
    var subtle = window.crypto.subtle;
    var pair, raw, id;
    return subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']).then(function (p) {
      pair = p;
      return subtle.exportKey('raw', pair.publicKey);
    }).then(function (r) {
      raw = r;
      return subtle.digest('SHA-256', raw);
    }).then(function (hash) {
      id = base64url(hash);
      return keyStore('readwrite', function (store) {
        store.put({ id: id, key: pair.privateKey, pub: base64url(raw), created: Date.now() });
        return null;
      });
    }).then(function () {
      return keyStore('readonly', function (store) {
        return store.get(id);
      });
    }).then(function (saved) {
      if (!usable(saved)) {
        throw new Error('the key was not kept');
      }
      return base64url(raw);
    });
  }

  // The key of a trusted browser stays until the browser is forgotten; the
  // longest of its accounts counts. A browser that cannot note it goes on
  // with a new key at the next sign-in.
  if (trusted && window.indexedDB) {
    var trustedUntil = Number(trusted.getAttribute('data-browser-until'));
    keyStore('readwrite', function (store) {
      var read = store.get(trusted.getAttribute('data-browser-key'));
      read.onsuccess = function () {
        var saved = read.result;
        if (saved && saved.pub && !(saved.until >= trustedUntil)) {
          saved.until = trustedUntil;
          store.put(saved);
        }
      };
      return null;
    }).then(null, function () {});
  }

  // keySoon is signInKey for a page that goes on without a key: a browser
  // that cannot keep one, or does not answer, holds nobody up.
  function keySoon() {
    return new Promise(function (resolve) {
      window.setTimeout(function () {
        resolve('');
      }, 3000);
      signInKey().then(resolve, function () {
        resolve('');
      });
    });
  }

  var keyField = keyForm && keyForm.querySelector('[name="key"]');
  if (keyField) {
    var keyError = document.querySelector('[data-key-error]');
    keyField.value = '';
    keyForm.addEventListener('submit', function (event) {
      event.preventDefault();
      if (keyForm.hasAttribute('data-sent')) {
        return;
      }
      keyForm.setAttribute('data-sent', '');
      if (keyError) {
        keyError.hidden = true;
      }
      (keyOptional ? keySoon() : signInKey()).then(function (key) {
        keyField.value = key;
        keyForm.submit();
      }, function () {
        keyForm.removeAttribute('data-sent');
        if (keyError) {
          keyError.hidden = false;
          keyError.scrollIntoView({ block: 'nearest' });
        }
      });
    });
    // A page taken from the history of the browser asks for the key again.
    window.addEventListener('pageshow', function () {
      keyField.value = '';
      keyForm.removeAttribute('data-sent');
    });
  }

  // A form of the user page with data-page-sign confirms its action with
  // the key the browser created at sign-in. The challenge came with the
  // page, so nothing is asked from the server; a form the browser cannot
  // sign is not sent, and the page says what to do. A signature is never
  // sent twice: the form goes once until the page is shown again.
  function pageSign(event) {
    var form = event.currentTarget;
    var challenge = form.querySelector('[name="challenge"]');
    var signature = form.querySelector('[name="signature"]');
    if (!challenge || !signature) {
      return;
    }
    event.preventDefault();
    if (form.hasAttribute('data-sent')) {
      return;
    }
    form.setAttribute('data-sent', '');
    var help = document.querySelector('[data-sign-error]');
    if (help) {
      help.hidden = true;
    }
    var message = 'aldap page action\n' + challenge.value + '\n' + form.getAttribute('data-page-sign') + '\n' + form.getAttribute('data-sign-digest');
    Promise.resolve().then(function () {
      return keyStore('readonly', function (store) {
        return store.get(form.getAttribute('data-sign-key'));
      });
    }).then(function (saved) {
      if (!saved || !saved.key) {
        throw new Error('no key of the session');
      }
      return window.crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, saved.key, new TextEncoder().encode(message));
    }).then(function (signed) {
      signature.value = base64url(signed);
      form.submit();
    }, function () {
      form.removeAttribute('data-sent');
      if (help) {
        help.hidden = false;
        help.scrollIntoView({ block: 'nearest' });
      }
    });
  }
  for (var q = 0; q < pageForms.length; q++) {
    pageForms[q].addEventListener('submit', pageSign);
  }
  window.addEventListener('pageshow', function () {
    for (var i = 0; i < pageForms.length; i++) {
      pageForms[i].removeAttribute('data-sent');
    }
  });

  // «Sign-in requests» of the user page follows what waits while it is
  // open (SPEC §36.3). It asks for a picture that loads only when the list
  // is another one than the page shows, and then opens the page again: the
  // page needs no other request of a script. A press right after such a
  // change answers nothing, so a list that moved under the pointer is not
  // answered by mistake.
  var asked = /^#[0-9a-f]{32}$/;
  var requests = document.querySelector('[data-approvals]');
  if (keyForm && asked.test(window.location.hash) && keyForm.querySelector('[name="next"][value="approvals"]')) {
    // A link to a request led to the sign-in: the page shows it after.
    window.sessionStorage.setItem('aldap-request', window.location.hash);
  }
  function setUpRequests() {
    var path = window.location.pathname;
    var fresh = window.location.search === '?refresh';
    var shown = window.performance.now();
    var busy = 0;
    if (window.location.search) {
      // The page opened again tells no old answer.
      window.history.replaceState(null, '', path + window.location.hash);
    }
    var linked = window.sessionStorage.getItem('aldap-request');
    window.sessionStorage.removeItem('aldap-request');
    if (linked && asked.test(linked) && !window.location.hash) {
      window.location.replace(linked);
    }
    if (fresh) {
      requests.addEventListener('submit', function (event) {
        if (window.performance.now() - shown < 700) {
          event.preventDefault();
          event.stopPropagation();
        }
      }, true);
    }
    // A page that is on its way elsewhere is not opened again.
    function leave() {
      busy = window.performance.now() + 10000;
    }
    document.addEventListener('submit', leave);
    document.addEventListener('click', function (event) {
      if (event.target instanceof Element && event.target.closest('a[href]')) {
        leave();
      }
    });
    window.setInterval(function () {
      if (window.performance.now() < busy) {
        return;
      }
      var look = new Image();
      look.onload = function () {
        if (window.performance.now() >= busy) {
          window.location.replace(path + '?refresh' + window.location.hash);
        }
      };
      look.src = path + '/changed?seen=' + requests.getAttribute('data-approvals') + '&at=' + Date.now();
    }, Number(requests.getAttribute('data-refresh')));

    // The browser tells about a request it did not tell about yet, while
    // the person looks at another page.
    var turnOn = document.querySelector('[data-notify]');
    var on = document.querySelector('[data-notify-on]');
    var off = document.querySelector('[data-notify-off]');
    if (!window.Notification || !turnOn || !on || !off) {
      return;
    }
    function state() {
      turnOn.hidden = window.Notification.permission !== 'default';
      on.hidden = window.Notification.permission !== 'granted';
      off.hidden = window.Notification.permission !== 'denied';
    }
    state();
    turnOn.addEventListener('click', function () {
      var answer = window.Notification.requestPermission(state);
      if (answer && answer.then) {
        answer.then(state);
      }
    });
    var told = (window.sessionStorage.getItem('aldap-told') || '').split(' ');
    var now = [];
    var waiting = requests.querySelectorAll('[data-request]');
    for (var i = 0; i < waiting.length; i++) {
      now.push(waiting[i].id);
      if (told.indexOf(waiting[i].id) < 0 && window.Notification.permission === 'granted' && !document.hasFocus()) {
        tell(waiting[i]);
      }
    }
    window.sessionStorage.setItem('aldap-told', now.join(' '));
    function tell(request) {
      try {
        var note = new window.Notification(requests.getAttribute('data-notice'), { body: request.getAttribute('data-request'), tag: request.id });
        note.onclick = function () {
          window.focus();
          note.close();
        };
      } catch (refused) {
        // A phone tells only through a service, which the page has not.
        turnOn.hidden = on.hidden = true;
      }
    }
  }
  if (requests) {
    setUpRequests();
  }

  // The row that installs the page as an application (SPEC §41.5). The
  // browser says when it is ready to install and asks the person itself;
  // the page keeps it from asking on its own, on every page. Safari of a
  // phone or a tablet never says it, so there the row tells what to tap.
  var install = document.querySelector('[data-install]');
  var installNow = install && install.querySelector('[data-install-now]');
  var installShare = install && install.querySelector('[data-install-share]');
  var installReady = null;
  var inApplication = navigator.standalone === true ||
    !!window.matchMedia && window.matchMedia('(display-mode: standalone), (display-mode: minimal-ui)').matches;
  function hideInstall() {
    installReady = null;
    if (install) {
      install.hidden = installNow.hidden = true;
    }
  }
  window.addEventListener('beforeinstallprompt', function (event) {
    event.preventDefault();
    if (install && !inApplication) {
      installReady = event;
      install.hidden = installNow.hidden = false;
    }
  });
  window.addEventListener('appinstalled', hideInstall);
  if (installNow) {
    installNow.addEventListener('click', function () {
      // The browser takes one question for one readiness, and says again
      // when it is ready for the next.
      var ready = installReady;
      hideInstall();
      if (ready) {
        ready.prompt();
      }
    });
    // A tablet of Apple calls itself a Mac, which has no touch screen.
    if (!inApplication && (/iPhone|iPad|iPod/.test(navigator.userAgent) ||
        navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1)) {
      install.hidden = installShare.hidden = false;
    }
  }

  // The proof of the session: the sign-out form of the header carries
  // the seconds until the next one and the token of the session. One tab
  // proves at a time; the others learn from the core that the session is
  // fresh.
  var proofForm = document.querySelector('form[data-proof]');
  var proofToken = proofForm && proofForm.querySelector('[name="csrf"]');
  if (proofToken && window.fetch) {
    var proofTimer = 0;
    var proofStopped = false;
    var proofRefused = 0;

    var proofCall = function (path, body) {
      body.csrf = proofToken.value;
      return window.fetch(path, {
        method: 'POST',
        credentials: 'same-origin',
        cache: 'no-store',
        redirect: 'error',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body)
      }).then(function (answer) {
        return answer.json().then(function (data) {
          data.status = answer.status;
          return data;
        }, function () {
          return { status: answer.status };
        });
      });
    };

    var proofSign = function (keyID, challenge) {
      return keyStore('readonly', function (store) {
        return store.get(keyID);
      }).then(function (saved) {
        if (!saved || !saved.key) {
          throw new Error('no key of the session');
        }
        var message = new TextEncoder().encode('aldap console proof\n' + challenge);
        return window.crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, saved.key, message);
      });
    };

    var proofSchedule = function (seconds) {
      window.clearTimeout(proofTimer);
      if (!proofStopped) {
        proofTimer = window.setTimeout(proofRun, Math.max(1, seconds) * 1000);
      }
    };

    // proofAnswer acts on an answer: the sign-in page for an ended
    // session, a new try soon for a replaced cookie or a used challenge,
    // a stop for a session that this page no longer belongs to.
    var proofAnswer = function (data) {
      if (data.status === 200) {
        proofRefused = 0;
        return true;
      }
      if (data.status === 401) {
        proofStopped = true;
        window.location.assign(typeof data.signin === 'string' && data.signin.charAt(0) === '/' && data.signin.charAt(1) !== '/' ? data.signin : '/sign-in?notice=ended');
        return false;
      }
      if (data.status === 403 || data.status === 415) {
        proofStopped = true;
        return false;
      }
      proofRefused++;
      proofSchedule(data.status === 409 && proofRefused < 4 ? 2 : 15);
      return false;
    };

    var proofOnce = function () {
      return proofCall('/session/challenge', {}).then(function (data) {
        if (!proofAnswer(data)) {
          return null;
        }
        if (data.proof_in > 0) {
          proofSchedule(data.proof_in);
          return null;
        }
        return proofSign(data.key, data.challenge).then(function (signature) {
          return proofCall('/session/proof', { challenge: data.challenge, signature: base64url(signature) });
        }).then(function (proof) {
          if (proofAnswer(proof)) {
            proofSchedule(proof.proof_in);
          }
        });
      });
    };

    var proofRun = function () {
      window.clearTimeout(proofTimer);
      if (proofStopped) {
        return;
      }
      var work = function () {
        return proofOnce().then(null, function () {
          proofSchedule(15);
        });
      };
      if (navigator.locks && navigator.locks.request) {
        navigator.locks.request('aldap-console-proof', work);
      } else {
        work();
      }
    };

    // A form with data-sign confirms its action with the key of the
    // session: the page asks the core for a challenge that names the
    // action and the digest of its object, signs it and sends the form
    // with the signature. A form the browser cannot sign goes without
    // one, and the core refuses it with a reason the page shows.
    var signForms = document.querySelectorAll('form[data-sign]');
    var signSubmit = function (event) {
      var form = event.currentTarget;
      var challenge = form.querySelector('[name="challenge"]');
      var signature = form.querySelector('[name="signature"]');
      if (!challenge || !signature || signature.value !== '') {
        return;
      }
      event.preventDefault();
      if (form.hasAttribute('data-sent')) {
        return;
      }
      form.setAttribute('data-sent', '');
      var action = form.getAttribute('data-sign');
      var digest = form.getAttribute('data-sign-digest');
      proofCall('/session/challenge', { action: action, digest: digest }).then(function (data) {
        if (data.status === 401) {
          proofAnswer(data);
          return;
        }
        if (data.status !== 200 || typeof data.challenge !== 'string') {
          throw new Error('no challenge');
        }
        return keyStore('readonly', function (store) {
          return store.get(data.key);
        }).then(function (saved) {
          if (!saved || !saved.key) {
            throw new Error('no key of the session');
          }
          var message = new TextEncoder().encode('aldap console action\n' + data.challenge + '\n' + action + '\n' + digest);
          return window.crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, saved.key, message);
        }).then(function (signed) {
          challenge.value = data.challenge;
          signature.value = base64url(signed);
          form.submit();
        });
      }).then(null, function () {
        form.submit();
      });
    };
    for (var f = 0; f < signForms.length; f++) {
      signForms[f].addEventListener('submit', signSubmit);
    }
    // A page taken from the history of the browser signs anew.
    window.addEventListener('pageshow', function () {
      for (var g = 0; g < signForms.length; g++) {
        signForms[g].removeAttribute('data-sent');
        var used = signForms[g].querySelectorAll('[name="challenge"], [name="signature"]');
        for (var u = 0; u < used.length; u++) {
          used[u].value = '';
        }
      }
    });

    proofSchedule(parseInt(proofForm.getAttribute('data-proof'), 10) || 1);
    // A tab that was asleep checks at once when it is shown again.
    document.addEventListener('visibilitychange', function () {
      if (document.visibilityState === 'visible') {
        proofRun();
      }
    });
  }
  // A warning about some values of a field shows while the field has one of
  // them; the server writes the page with the state of the value in force.
  var warnBoxes = document.querySelectorAll('[data-warn-field]');
  var warnSetUp = function (box) {
    var field = document.getElementById(box.getAttribute('data-warn-field'));
    if (!field) {
      return;
    }
    var values = box.getAttribute('data-warn-values').split(' ');
    var show = function () {
      box.hidden = values.indexOf(field.value.trim()) === -1;
    };
    field.addEventListener('input', show);
    field.addEventListener('change', show);
    // Going back can bring another choice into the field than the page has.
    window.addEventListener('pageshow', show);
    show();
  };
  for (var w = 0; w < warnBoxes.length; w++) {
    warnSetUp(warnBoxes[w]);
  }
  // A form with data-autosave keeps what is typed in the draft of the
  // console while the administrator types (SPEC §33.6): the form goes to
  // the panel a moment after the last change, and the line under the
  // field says whether the draft took it. A page that is left with a
  // change not sent yet sends it on its way out.
  var autoForms = window.fetch && window.URLSearchParams ? document.querySelectorAll('form[data-autosave]') : [];
  var autoSetUp = function (form) {
    var status = form.querySelector('[data-autosave-status]');
    var timer = 0;
    var body = function () {
      var data = new URLSearchParams(new FormData(form));
      data.set('autosave', '1');
      return data;
    };
    var sent = body().toString();
    var say = function (attr) {
      if (status) {
        status.textContent = form.getAttribute(attr) || '';
      }
    };
    var save = function () {
      window.clearTimeout(timer);
      timer = 0;
      var data = body();
      var text = data.toString();
      if (text === sent) {
        return;
      }
      window.fetch(form.action, {
        method: 'POST',
        credentials: 'same-origin',
        cache: 'no-store',
        redirect: 'error',
        body: data
      }).then(function (answer) {
        if (answer.status === 204) {
          sent = text;
          say('data-saved');
        } else {
          say('data-failed');
        }
      }, function () {
        say('data-failed');
      });
    };
    var changed = function () {
      window.clearTimeout(timer);
      timer = window.setTimeout(save, 1500);
    };
    form.addEventListener('input', changed);
    form.addEventListener('change', changed);
    form.addEventListener('submit', function () {
      window.clearTimeout(timer);
      timer = 0;
    });
    window.addEventListener('pagehide', function () {
      if (timer && navigator.sendBeacon) {
        window.clearTimeout(timer);
        timer = 0;
        var data = body();
        if (data.toString() !== sent && navigator.sendBeacon(form.action, data)) {
          sent = data.toString();
        }
      }
    });
  };
  for (var a = 0; a < autoForms.length; a++) {
    autoSetUp(autoForms[a]);
  }
})();
