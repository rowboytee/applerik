const http = require('http');
const net = require('net');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const DATA_FILE = path.join(__dirname, 'servers.json');
const GITHUB_TOKEN = (process.env.GITHUB_TOKEN || '').trim();
const GITHUB_REPO = (process.env.GITHUB_REPO || 'rowboytee/applerik').trim();
const GITHUB_BRANCH = 'data';

let cachedServers = null;
let lastGithubSha = null;
let lastSubTxtSha = null;

async function githubApi(endpoint, options = {}) {
  const url = `https://api.github.com/repos/${GITHUB_REPO}${endpoint}`;
  const resp = await fetch(url, {
    ...options,
    headers: {
      'Authorization': `Bearer ${GITHUB_TOKEN}`,
      'Accept': 'application/vnd.github+json',
      'User-Agent': 'NetGuardPanel/1.0',
      'Content-Type': 'application/json',
      ...(options.headers || {})
    }
  });
  return resp;
}

async function ensureDataBranch() {
  const check = await githubApi(`/git/ref/heads/${GITHUB_BRANCH}`);
  if (check.ok) return true;
  const mainRef = await githubApi('/git/ref/heads/main');
  if (!mainRef.ok) return false;
  const mainJson = await mainRef.json();
  const sha = mainJson.object && mainJson.object.sha;
  if (!sha) return false;
  const create = await githubApi('/git/refs', {
    method: 'POST',
    body: JSON.stringify({ ref: `refs/heads/${GITHUB_BRANCH}`, sha })
  });
  return create.ok;
}

async function loadServersAsync() {
  if (cachedServers !== null) return cachedServers;

  if (GITHUB_TOKEN) {
    try {
      const resp = await githubApi(`/contents/servers.json?ref=${GITHUB_BRANCH}`);
      if (resp.ok) {
        const json = await resp.json();
        lastGithubSha = json.sha;
        const content = Buffer.from(json.content, 'base64').toString('utf8');
        cachedServers = JSON.parse(content);
        return cachedServers;
      }
    } catch (e) {
      console.error('GitHub load error:', e.message);
    }
  }

  try {
    if (fs.existsSync(DATA_FILE)) {
      cachedServers = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
      return cachedServers;
    }
  } catch {}
  cachedServers = [];
  return cachedServers;
}

async function saveServersAsync(list) {
  cachedServers = list;
  try {
    fs.writeFileSync(DATA_FILE, JSON.stringify(list, null, 2), 'utf8');
  } catch {}

  if (!GITHUB_TOKEN) return;
  try {
    await ensureDataBranch();
    if (!lastGithubSha) {
      const cur = await githubApi(`/contents/servers.json?ref=${GITHUB_BRANCH}`);
      if (cur.ok) {
        const curJson = await cur.json();
        lastGithubSha = curJson.sha;
      }
    }
    const body = {
      message: `Update servers (${list.length})`,
      content: Buffer.from(JSON.stringify(list, null, 2), 'utf8').toString('base64'),
      branch: GITHUB_BRANCH
    };
    if (lastGithubSha) body.sha = lastGithubSha;
    const put = await githubApi('/contents/servers.json', {
      method: 'PUT',
      body: JSON.stringify(body)
    });
    if (put.ok) {
      const resJson = await put.json();
      lastGithubSha = resJson.content && resJson.content.sha;
    } else {
      console.error('GitHub save failed:', put.status, await put.text());
      lastGithubSha = null;
    }

    // Also write instant never-sleeping sub.txt (Base64 subscription) to branch 'data'
    if (!lastSubTxtSha) {
      const curSub = await githubApi(`/contents/sub.txt?ref=${GITHUB_BRANCH}`);
      if (curSub.ok) {
        const curSubJson = await curSub.json();
        lastSubTxtSha = curSubJson.sha;
      }
    }
    const plainUris = list.map((s) => s.rawUri).join('\n');
    const subB64 = Buffer.from(plainUris, 'utf8').toString('base64');
    const subBody = {
      message: `Update sub.txt (${list.length})`,
      content: Buffer.from(subB64, 'utf8').toString('base64'),
      branch: GITHUB_BRANCH
    };
    if (lastSubTxtSha) subBody.sha = lastSubTxtSha;
    const putSub = await githubApi('/contents/sub.txt', {
      method: 'PUT',
      body: JSON.stringify(subBody)
    });
    if (putSub.ok) {
      const subRes = await putSub.json();
      lastSubTxtSha = subRes.content && subRes.content.sha;
    } else {
      lastSubTxtSha = null;
    }
  } catch (e) {
    console.error('GitHub save error:', e.message);
  }
}
const HTML_CANDIDATES = [
  path.join(__dirname, 'public', 'index.html'),
  path.join(__dirname, 'index.html')
];

function readIndexHtml() {
  for (const p of HTML_CANDIDATES) {
    if (fs.existsSync(p)) return fs.readFileSync(p, 'utf8');
  }
  return '<h1>NetGuard Panel: index.html not found</h1>';
}

function decodeBase64Safe(str) {
  let cleaned = str.replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
  while (cleaned.length % 4 !== 0) cleaned += '=';
  try {
    const decoded = Buffer.from(cleaned, 'base64').toString('utf8');
    if (decoded.includes('://')) return decoded;
  } catch {}
  return str;
}

function parseSingleUri(rawUri) {
  const uri = rawUri.trim();
  if (!uri) return null;

  try {
    if (uri.startsWith('vmess://')) {
      const b64 = uri.slice('vmess://'.length);
      const json = JSON.parse(Buffer.from(b64, 'base64').toString('utf8'));
      if (!json.add) return null;
      return {
        id: crypto.randomUUID(),
        protocol: 'vmess',
        name: json.ps || `${json.add}:${json.port || 443}`,
        host: json.add,
        port: Number(json.port) || 443,
        rawUri: uri,
        status: 'unknown',
        latencyMs: null,
        lastChecked: null,
        addedAt: new Date().toISOString()
      };
    }

    if (
      uri.startsWith('vless://') ||
      uri.startsWith('trojan://') ||
      uri.startsWith('ss://')
    ) {
      const u = new URL(uri);
      const protocol = u.protocol.replace(':', '');
      const host = u.hostname;
      const port = Number(u.port) || (protocol === 'ss' ? 8388 : 443);
      const name = u.hash ? decodeURIComponent(u.hash.slice(1)) : `${host}:${port}`;
      return {
        id: crypto.randomUUID(),
        protocol,
        name: name || `${host}:${port}`,
        host,
        port,
        rawUri: uri,
        status: 'unknown',
        latencyMs: null,
        lastChecked: null,
        addedAt: new Date().toISOString()
      };
    }
  } catch {
    return null;
  }
  return null;
}

function parseTextToNodes(text) {
  const decoded =
    text.includes('vless://') ||
    text.includes('vmess://') ||
    text.includes('trojan://') ||
    text.includes('ss://')
      ? text
      : decodeBase64Safe(text);

  return decoded
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean)
    .map(parseSingleUri)
    .filter(Boolean);
}

function testTcp(host, port, timeoutMs = 3000) {
  return new Promise((resolve) => {
    const start = Date.now();
    const socket = new net.Socket();
    let done = false;

    const finish = (ok) => {
      if (done) return;
      done = true;
      socket.destroy();
      resolve(ok ? { status: 'online', latencyMs: Date.now() - start } : { status: 'offline', latencyMs: null });
    };

    socket.setTimeout(timeoutMs);
    socket.once('connect', () => finish(true));
    socket.once('timeout', () => finish(false));
    socket.once('error', () => finish(false));
    socket.connect(port, host);
  });
}

async function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', (chunk) => (data += chunk));
    req.on('end', () => resolve(data));
    req.on('error', reject);
  });
}

function sendJson(res, status, obj) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*'
  });
  res.end(JSON.stringify(obj));
}

const server = http.createServer(async (req, res) => {
  const parsedUrl = new URL(req.url, `http://${req.headers.host}`);
  const pathname = parsedUrl.pathname;

  if (req.method === 'OPTIONS') {
    res.writeHead(204, {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET,POST,DELETE,OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type'
    });
    return res.end();
  }

  // Serve UI
  if (req.method === 'GET' && pathname === '/') {
    const html = readIndexHtml();
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(html);
  }

  // Subscription endpoint for the Android app (Happ/Inci/v2rayNG compatible)
  // Always returns ALL servers in the panel because whitelist-bypass relays may block US/Render IPs
  // while working great from her mobile carrier — the phone itself pings & picks the fastest!
  if (req.method === 'GET' && pathname === '/sub') {
    const servers = await loadServersAsync();
    const plain = servers.map((s) => s.rawUri).join('\n');
    const isRaw = parsedUrl.searchParams.get('raw') === '1';
    const payload = isRaw ? plain : Buffer.from(plain, 'utf8').toString('base64');
    res.writeHead(200, {
      'Content-Type': 'text/plain; charset=utf-8',
      'Profile-Title': 'NetGuard Panel',
      'Profile-Update-Interval': '1'
    });
    return res.end(payload);
  }

  // List servers
  if (req.method === 'GET' && pathname === '/api/servers') {
    return sendJson(res, 200, { servers: await loadServersAsync() });
  }

  // Add server(s) or subscription URL
  if (req.method === 'POST' && pathname === '/api/servers/add') {
    try {
      const body = JSON.parse(await readBody(req));
      const input = (body.input || '').trim();
      if (!input) return sendJson(res, 400, { error: 'Пустой ввод' });

      let newNodes = [];
      let lastPreview = '';
      if (input.startsWith('http://') || input.startsWith('https://')) {
        const userAgents = ['Happ/2.0', 'v2rayNG/1.8.5', 'HiddifyNext/2.0.5', 'ClashMeta'];
        const stableHwid = crypto.createHash('sha256').update(GITHUB_REPO).digest('hex').slice(0, 32);
        for (const ua of userAgents) {
          const resp = await fetch(input, {
            headers: {
              'User-Agent': ua,
              'Accept': '*/*',
              'x-hwid': stableHwid,
              'x-device-os': 'Android',
              'x-ver-os': '15',
              'x-device-model': 'SM-S938B'
            },
            redirect: 'follow'
          });
          if (!resp.ok) {
            lastPreview = `HTTP ${resp.status}`;
            continue;
          }
          const text = (await resp.text()).trim();
          lastPreview = text.slice(0, 80).replace(/\s+/g, ' ');
          const parsed = parseTextToNodes(text).filter((n) => n.host !== '0.0.0.0');
          if (parsed.length > 0) {
            newNodes = parsed;
            break;
          }
        }
      } else {
        newNodes = parseTextToNodes(input);
      }

      if (newNodes.length === 0) {
        return sendJson(res, 400, {
          error: `Не найдено ссылок (ответ: ${lastPreview || 'пусто'})`
        });
      }

      const existing = await loadServersAsync();
      const existingUris = new Set(existing.map((s) => s.rawUri));
      const uniqueNew = newNodes.filter((n) => !existingUris.has(n.rawUri));
      const merged = [...uniqueNew, ...existing];
      await saveServersAsync(merged);

      return sendJson(res, 200, { added: uniqueNew.length, total: merged.length, servers: merged });
    } catch (e) {
      return sendJson(res, 500, { error: e.message });
    }
  }

  // Check all servers (TCP ping)
  if (req.method === 'POST' && pathname === '/api/servers/check') {
    const servers = await loadServersAsync();
    const now = new Date().toISOString();
    const checked = await Promise.all(
      servers.map(async (s) => {
        const result = await testTcp(s.host, s.port);
        return { ...s, ...result, lastChecked: now };
      })
    );
    // Sort: online first (fastest to slowest), then offline
    checked.sort((a, b) => {
      if (a.status === 'online' && b.status !== 'online') return -1;
      if (a.status !== 'online' && b.status === 'online') return 1;
      return (a.latencyMs ?? 99999) - (b.latencyMs ?? 99999);
    });
    await saveServersAsync(checked);
    return sendJson(res, 200, { servers: checked });
  }

  // Delete all offline servers
  if (req.method === 'POST' && pathname === '/api/servers/delete-offline') {
    const servers = await loadServersAsync();
    const kept = servers.filter((s) => s.status !== 'offline');
    const removed = servers.length - kept.length;
    await saveServersAsync(kept);
    return sendJson(res, 200, { removed, servers: kept });
  }

  // Delete single server
  if (req.method === 'DELETE' && pathname.startsWith('/api/servers/')) {
    const id = pathname.slice('/api/servers/'.length);
    const servers = await loadServersAsync();
    const kept = servers.filter((s) => s.id !== id);
    await saveServersAsync(kept);
    return sendJson(res, 200, { servers: kept });
  }

  res.writeHead(404);
  res.end('Not found');
});

server.listen(PORT, '0.0.0.0', async () => {
  console.log(`NetGuard Admin Panel running at http://localhost:${PORT}`);
  console.log(`Subscription URL for app: http://localhost:${PORT}/sub`);
  if (GITHUB_TOKEN) {
    try {
      const existing = await loadServersAsync();
      if (existing.length > 0) {
        const checkSub = await githubApi(`/contents/sub.txt?ref=${GITHUB_BRANCH}`);
        if (!checkSub.ok) {
          await saveServersAsync(existing);
        }
      }
    } catch {}
  }
});
