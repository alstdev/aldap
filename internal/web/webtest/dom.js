// A small stand-in for a browser, enough to run the script of the web
// containers against a page the server has written (webtest.RunScript).
// It is test code: it is not part of any program.
//
// Input (stdin, JSON): {script: <path>, cases: [{html, url, noCrypto,
// clipboard, steps}]}. Output (stdout, JSON): per case {values, error}.
'use strict';

const fs = require('fs');
const vm = require('vm');
const nodeCrypto = require('crypto');

const VOID = new Set(['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'source', 'track', 'wbr']);

function decode(text) {
  return text.replace(/&(#x[0-9a-fA-F]+|#[0-9]+|amp|lt|gt|quot|apos);/g, function (all, name) {
    if (name[0] === '#') {
      const code = name[1] === 'x' ? parseInt(name.slice(2), 16) : parseInt(name.slice(1), 10);
      return String.fromCodePoint(code);
    }
    return { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" }[name];
  });
}

class Node {
  constructor() {
    this.parent = null;
  }
}

class Text extends Node {
  constructor(text) {
    super();
    this.text = text;
  }
}

class Element extends Node {
  constructor(tag) {
    super();
    this.tagName = tag;
    this.attrs = new Map();
    this.children = [];
    this.listeners = {};
    this.typed = null;
  }

  getAttribute(name) {
    return this.attrs.has(name) ? this.attrs.get(name) : null;
  }

  setAttribute(name, value) {
    this.attrs.set(name, String(value));
  }

  hasAttribute(name) {
    return this.attrs.has(name);
  }

  removeAttribute(name) {
    this.attrs.delete(name);
  }

  get id() {
    return this.getAttribute('id') || '';
  }

  get hidden() {
    return this.attrs.has('hidden');
  }

  set hidden(on) {
    if (on) {
      this.attrs.set('hidden', '');
    } else {
      this.attrs.delete('hidden');
    }
  }

  get type() {
    return this.getAttribute('type') || '';
  }

  set type(value) {
    this.setAttribute('type', value);
  }

  get value() {
    return this.typed !== null ? this.typed : (this.getAttribute('value') || '');
  }

  set value(text) {
    this.typed = String(text);
  }

  get form() {
    return this.closest('form');
  }

  get textContent() {
    return this.children.map(function (c) {
      return c instanceof Text ? c.text : c.textContent;
    }).join('');
  }

  set textContent(text) {
    const node = new Text(String(text));
    node.parent = this;
    this.children = [node];
  }

  matches(selector) {
    const m = /^([a-zA-Z][a-zA-Z0-9]*)?((?:[.#][\w-]+|\[[\w-]+(?:="[^"]*")?\])*)$/.exec(selector);
    if (!m) {
      throw new Error('selector not supported by the stand-in: ' + selector);
    }
    if (m[1] && m[1].toLowerCase() !== this.tagName) {
      return false;
    }
    const parts = m[2].match(/[.#][\w-]+|\[[\w-]+(?:="[^"]*")?\]/g) || [];
    for (const part of parts) {
      if (part[0] === '.') {
        if ((this.getAttribute('class') || '').split(/\s+/).indexOf(part.slice(1)) < 0) {
          return false;
        }
      } else if (part[0] === '#') {
        if (this.id !== part.slice(1)) {
          return false;
        }
      } else {
        const a = /^\[([\w-]+)(?:="([^"]*)")?\]$/.exec(part);
        if (!this.attrs.has(a[1]) || (a[2] !== undefined && this.attrs.get(a[1]) !== a[2])) {
          return false;
        }
      }
    }
    return true;
  }

  closest(selector) {
    for (let e = this; e instanceof Element; e = e.parent) {
      if (e.matches(selector)) {
        return e;
      }
    }
    return null;
  }

  querySelectorAll(selector) {
    const out = [];
    const walk = function (e) {
      for (const c of e.children) {
        if (c instanceof Element) {
          if (c.matches(selector)) {
            out.push(c);
          }
          walk(c);
        }
      }
    };
    walk(this);
    return out;
  }

  querySelector(selector) {
    return this.querySelectorAll(selector)[0] || null;
  }

  addEventListener(type, fn) {
    (this.listeners[type] = this.listeners[type] || []).push(fn);
  }

  focus() {}

  // shown reports whether a person sees the element: neither it nor an
  // element around it is hidden.
  get shown() {
    for (let e = this; e instanceof Element; e = e.parent) {
      if (e.hidden) {
        return false;
      }
    }
    return true;
  }
}

function encode(text, quote) {
  text = text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  return quote ? text.replace(/"/g, '&quot;') : text;
}

// serialize writes a node back as HTML, as the page stands after the
// script ran.
function serialize(node) {
  if (node instanceof Text) {
    return encode(node.text, false);
  }
  let out = '<' + node.tagName;
  for (const [name, value] of node.attrs) {
    out += ' ' + name + '="' + encode(value, true) + '"';
  }
  out += '>';
  if (VOID.has(node.tagName)) {
    return out;
  }
  return out + node.children.map(serialize).join('') + '</' + node.tagName + '>';
}

function parse(html) {
  const root = new Element('#document');
  let at = root;
  const re = /<!--[\s\S]*?-->|<!doctype[^>]*>|<(\/?)([a-zA-Z][a-zA-Z0-9]*)((?:"[^"]*"|[^>"])*)>|[^<]+/gi;
  let m;
  while ((m = re.exec(html)) !== null) {
    const token = m[0];
    if (token.startsWith('<!')) {
      continue;
    }
    if (m[2] === undefined) {
      const text = new Text(decode(token));
      text.parent = at;
      at.children.push(text);
      continue;
    }
    const tag = m[2].toLowerCase();
    if (m[1] === '/') {
      for (let e = at; e !== root; e = e.parent) {
        if (e.tagName === tag) {
          at = e.parent;
          break;
        }
      }
      continue;
    }
    const el = new Element(tag);
    const attrs = /([^\s=\/"]+)(?:="([^"]*)")?/g;
    let a;
    while ((a = attrs.exec(m[3])) !== null) {
      el.attrs.set(a[1].toLowerCase(), a[2] === undefined ? '' : decode(a[2]));
    }
    el.parent = at;
    at.children.push(el);
    if (!VOID.has(tag) && !/\/\s*$/.test(m[3])) {
      at = el;
    }
  }
  return root;
}

function run(source, c) {
  const root = parse(c.html);
  const values = [];
  const windowListeners = {};
  const url = new URL(c.url || '/', 'https://page.example.org');
  const location = { pathname: url.pathname, search: url.search, hash: url.hash };
  const copied = [];
  const document = {
    querySelector: function (s) { return root.querySelector(s); },
    querySelectorAll: function (s) { return root.querySelectorAll(s); },
    getElementById: function (id) {
      return id ? root.querySelectorAll('[id]').filter(function (e) { return e.id === id; })[0] || null : null;
    },
    listeners: {},
    addEventListener: function (type, fn) {
      (this.listeners[type] = this.listeners[type] || []).push(fn);
    },
  };
  const window = {
    location: location,
    history: {
      replaceState: function (state, title, to) {
        const next = new URL(to, 'https://page.example.org' + location.pathname);
        location.pathname = next.pathname;
        location.search = next.search;
        location.hash = next.hash;
      },
    },
    addEventListener: function (type, fn) {
      (windowListeners[type] = windowListeners[type] || []).push(fn);
    },
  };
  if (c.display) {
    window.matchMedia = function (query) { return { matches: query.indexOf('(display-mode: ' + c.display + ')') >= 0 }; };
  }
  const prompts = [];
  if (!c.noCrypto) {
    window.crypto = {
      getRandomValues: function (buffer) { return nodeCrypto.webcrypto.getRandomValues(buffer); },
    };
  }
  const navigator = Object.assign({}, c.navigator);
  if (c.clipboard) {
    navigator.clipboard = {
      writeText: function (text) {
        copied.push(text);
        return { then: function (fn) { fn(); } };
      },
    };
  }
  vm.runInNewContext(source, { window: window, document: document, navigator: navigator, Element: Element, TextEncoder: TextEncoder });

  // dispatch calls the listeners of the element, then of the elements
  // around it, then of the document, as a browser does for an event that
  // bubbles.
  const dispatch = function (el, type, more) {
    const event = Object.assign({
      type: type,
      target: el,
      currentTarget: el,
      defaultPrevented: false,
      preventDefault: function () { this.defaultPrevented = true; },
    }, more || {});
    for (let e = el; e instanceof Element; e = e.parent) {
      event.currentTarget = e;
      for (const fn of e.listeners[type] || []) {
        fn(event);
      }
    }
    event.currentTarget = document;
    for (const fn of document.listeners[type] || []) {
      fn(event);
    }
    return event;
  };
  const one = function (selector) {
    const el = root.querySelector(selector);
    if (!el) {
      throw new Error('no element for ' + selector);
    }
    return el;
  };
  const read = function (el, what) {
    switch (what) {
      case 'value': return el.value;
      case 'type': return el.type;
      case 'text': return el.textContent;
      case 'shown': return el.shown;
      default:
        if (what[0] === '@') {
          return el.getAttribute(what.slice(1));
        }
        throw new Error('unknown property ' + what);
    }
  };
  for (const step of c.steps || []) {
    switch (step[0]) {
      case 'click': {
        const el = one(step[1]);
        if (!el.shown) {
          throw new Error('click on a hidden element: ' + step[1]);
        }
        dispatch(el, 'click');
        break;
      }
      case 'type': {
        const el = one(step[1]);
        el.value = step[2];
        dispatch(el, 'input');
        break;
      }
      case 'submit':
        values.push(!dispatch(one(step[1]), 'submit').defaultPrevented);
        break;
      case 'pageshow':
        for (const fn of windowListeners.pageshow || []) {
          fn({ type: 'pageshow' });
        }
        break;
      case 'window': {
        const told = prompts.push(0) - 1;
        let kept = false;
        for (const fn of windowListeners[step[1]] || []) {
          fn({ type: step[1], preventDefault: function () { kept = true; }, prompt: function () { prompts[told]++; } });
        }
        values.push(kept);
        break;
      }
      case 'prompts':
        values.push(prompts.slice());
        break;
      case 'get':
        values.push(read(one(step[1]), step[2]));
        break;
      case 'all':
        values.push(root.querySelectorAll(step[1]).map(function (el) { return read(el, step[2]); }));
        break;
      case 'location':
        values.push(location.pathname + location.search + location.hash);
        break;
      case 'html':
        values.push(root.children.map(serialize).join(''));
        break;
      case 'copied':
        values.push(copied.slice());
        break;
      default:
        throw new Error('unknown step ' + step[0]);
    }
  }
  return values;
}

const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const source = fs.readFileSync(input.script, 'utf8');
const out = input.cases.map(function (c) {
  try {
    return { values: run(source, c) };
  } catch (err) {
    return { values: [], error: String(err && err.stack || err) };
  }
});
process.stdout.write(JSON.stringify(out));
