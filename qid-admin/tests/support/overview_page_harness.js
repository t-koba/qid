// Browser-environment harness for the delivered admin overview page.
//
// The Rust driver (overview_page.rs) provides three host functions:
//   __http(method, path, headersJson, body) -> JSON response string
//   __signAssertion(challengeB64u, allowIdB64u, pageOrigin) -> JSON assertion fields
//   __createRegistration(challengeB64u, pageOrigin) -> JSON registration fields
//   atob / btoa
// This file builds the smallest DOM the page script touches, a cookie-aware
// fetch, and navigator.credentials methods backed by the host authenticator.
// The page script itself runs unmodified against this environment.
'use strict';

var __byId = {};
var __cookies = [];
var __requests = [];

function __El(tag) {
  this.tagName = String(tag).toUpperCase();
  this.childNodes = [];
  this._text = '';
  this._listeners = {};
  this.value = '';
  this.hidden = false;
}
Object.defineProperty(__El.prototype, 'firstChild', {
  get: function () { return this.childNodes.length ? this.childNodes[0] : null; }
});
Object.defineProperty(__El.prototype, 'textContent', {
  get: function () {
    var out = this._text;
    for (var i = 0; i < this.childNodes.length; i++) {
      out += this.childNodes[i].textContent;
    }
    return out;
  },
  set: function (value) {
    this.childNodes = [];
    this._text = String(value);
  }
});
__El.prototype.appendChild = function (child) {
  this.childNodes.push(child);
  return child;
};
__El.prototype.removeChild = function (child) {
  var index = this.childNodes.indexOf(child);
  if (index >= 0) this.childNodes.splice(index, 1);
  return child;
};
__El.prototype.addEventListener = function (type, handler) {
  var handlers = this._listeners[type] || (this._listeners[type] = []);
  handlers.push(handler);
};

function __TextNode(text) {
  this.nodeType = 3;
  this._text = String(text);
  this.childNodes = [];
}
Object.defineProperty(__TextNode.prototype, 'textContent', {
  get: function () { return this._text; },
  set: function (value) { this._text = String(value); }
});

function __initDom(html) {
  var tagPattern = /<([a-zA-Z][a-zA-Z0-9]*)[^>]*>/g;
  var match;
  while ((match = tagPattern.exec(html)) !== null) {
    var idMatch = /\bid="([^"]+)"/.exec(match[0]);
    if (!idMatch) continue;
    var element = new __El(match[1]);
    element.hidden = /\bhidden\b/.test(match[0]);
    __byId[idMatch[1]] = element;
  }
}

function __dispatch(id, type) {
  var element = __byId[id];
  if (!element) throw new Error('harness: no element with id ' + id);
  var event = { type: type, preventDefault: function () {} };
  var handlers = (element._listeners[type] || []).slice();
  for (var i = 0; i < handlers.length; i++) handlers[i](event);
}

function __setValue(id, value) {
  var element = __byId[id];
  if (!element) throw new Error('harness: no element with id ' + id);
  element.value = value;
}

function __text(id) {
  var element = __byId[id];
  return element ? element.textContent : '';
}

function __requestsJson() {
  return JSON.stringify(__requests);
}

function __cookiesJson() {
  return JSON.stringify(__cookies);
}

function __captureCookies(headers) {
  for (var i = 0; i < headers.length; i++) {
    if (String(headers[i][0]).toLowerCase() !== 'set-cookie') continue;
    var pair = String(headers[i][1]).split(';')[0];
    var eq = pair.indexOf('=');
    if (eq < 0) continue;
    var name = pair.slice(0, eq).trim();
    var value = pair.slice(eq + 1).trim();
    __cookies = __cookies.filter(function (cookie) { return cookie.name !== name; });
    if (value) __cookies.push({ name: name, value: value });
  }
}

async function fetch(path, options) {
  var opts = options || {};
  var method = String(opts.method || 'GET').toUpperCase();
  var headers = {};
  if (opts.headers) {
    for (var key in opts.headers) headers[key] = opts.headers[key];
  }
  var cookie = __cookies.map(function (entry) {
    return entry.name + '=' + entry.value;
  }).join('; ');
  if (cookie) headers.cookie = cookie;
  var body = opts.body === undefined || opts.body === null ? null : String(opts.body);
  var raw = __http(method, String(path), JSON.stringify(headers), body);
  var response = JSON.parse(raw);
  __captureCookies(response.headers || []);
  __requests.push({ method: method, path: String(path), status: response.status });
  return {
    ok: response.status >= 200 && response.status < 300,
    status: response.status,
    statusText: response.statusText || '',
    text: async function () { return response.body; }
  };
}

function __bufferToBase64Url(buffer) {
  var bytes = new Uint8Array(buffer);
  var binary = '';
  for (var i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function __bufferFromBase64Url(value) {
  var base64 = String(value).replace(/-/g, '+').replace(/_/g, '/');
  while (base64.length % 4) base64 += '=';
  var binary = atob(base64);
  var bytes = new Uint8Array(binary.length);
  for (var i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes.buffer;
}

globalThis.document = {
  getElementById: function (id) { return __byId[id] || null; },
  createElement: function (tag) { return new __El(tag); },
  createTextNode: function (text) { return new __TextNode(text); }
};
globalThis.window = globalThis;
globalThis.location = { origin: String(__pageOrigin) };
globalThis.PublicKeyCredential = function PublicKeyCredential() {};
globalThis.navigator = {
  credentials: {
    create: async function (argument) {
      var publicKey = argument.publicKey;
      if (!publicKey.challenge || typeof publicKey.challenge.byteLength !== 'number'
          || !publicKey.user || typeof publicKey.user.id.byteLength !== 'number') {
        throw new Error('passkey creation options must use browser buffers');
      }
      var fields = JSON.parse(
        __createRegistration(
          __bufferToBase64Url(publicKey.challenge),
          String(globalThis.location.origin)
        )
      );
      return {
        id: fields.id,
        rawId: __bufferFromBase64Url(fields.rawId),
        type: 'public-key',
        response: {
          clientDataJSON: __bufferFromBase64Url(fields.response.clientDataJSON),
          attestationObject: __bufferFromBase64Url(fields.response.attestationObject)
        }
      };
    },
    get: async function (argument) {
      var publicKey = argument.publicKey;
      var allowId = '';
      if (publicKey.allowCredentials && publicKey.allowCredentials.length) {
        allowId = __bufferToBase64Url(publicKey.allowCredentials[0].id);
      }
      var fields = JSON.parse(
        __signAssertion(
          __bufferToBase64Url(publicKey.challenge),
          allowId,
          String(globalThis.location.origin)
        )
      );
      return {
        id: fields.id,
        rawId: __bufferFromBase64Url(fields.rawId),
        type: 'public-key',
        response: {
          clientDataJSON: __bufferFromBase64Url(fields.clientDataJSON),
          authenticatorData: __bufferFromBase64Url(fields.authenticatorData),
          signature: __bufferFromBase64Url(fields.signature),
          userHandle: __bufferFromBase64Url(fields.userHandle)
        }
      };
    }
  }
};
