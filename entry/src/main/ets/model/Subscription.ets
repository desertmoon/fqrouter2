/**
 * Subscription parsing: Clash YAML, base64-wrapped YAML, and share links.
 *
 * ArkTS ships no YAML library, so the Clash parser is a small indentation-aware
 * reader specialised for the `proxies:` list. It handles the shapes real
 * providers emit (nested `ws-opts` / `reality-opts` / `grpc-opts`, inline and
 * block scalars, quoted and unquoted values) and ignores everything else in the
 * document.
 */
import { util } from '@kit.ArkTS';
import { ProxyNode, ProxyType } from './Types';

const CLASH_TYPE: Record<string, ProxyType> = {
  'vless': 'VLESS',
  'hysteria2': 'Hysteria2',
  'hy2': 'Hysteria2',
  'ss': 'Shadowsocks',
  'http': 'HTTP'
};

const SCHEME_TYPE: Record<string, ProxyType> = {
  'vless': 'VLESS',
  'hysteria2': 'Hysteria2',
  'hy2': 'Hysteria2',
  'ss': 'Shadowsocks',
  'vmess': 'VMess'
};

/**
 * Account notices ("traffic left: 98 GB") are published as fake nodes pointing at
 * a dead address. They must be dropped, otherwise the list shows a node that can
 * never connect.
 *
 * Keywords that mark a notice wherever they appear. These phrases are specific
 * enough that a real node name never contains them.
 */
const INFO_KEYWORDS_ANY: string[] = [
  '剩余流量', '距离下次', '套餐到期', '到期时间', '过期时间', '流量重置', '重置剩余',
  '订阅地址'
];

/**
 * Keywords that only mark a notice when the label *starts* with them.
 *
 * Providers routinely append advertising to a working node ("HK香港-1-国内官网：
 * ktm01.com"), so matching these anywhere would delete usable nodes. Notices, on
 * the other hand, always open with the keyword.
 */
const INFO_KEYWORDS_PREFIX: string[] = ['官网', '客服', '购买', '续费', '流量', '到期'];

const INFO_KEYWORDS_EN_ANY: string[] = ['traffic left', 'expire', 'expires', 'expiry', 'subscription'];

const INFO_KEYWORDS_EN_PREFIX: string[] = ['traffic', 'reset', 'website', 'support', 'purchase', 'renew'];

/**
 * Drop the leading decoration a provider puts in front of every label: flags,
 * emoji and separators. "🇭🇰 HK香港-1" starts with "HK香港-1" for our purposes.
 *
 * Emoji are surrogate pairs, and a lone surrogate is not a letter, so both
 * halves are skipped. The stop condition is "the first character that could
 * begin a word": an ASCII letter or digit, or any CJK / full-width character.
 */
function noticePrefix(name: string): string {
  let start = 0;
  while (start < name.length) {
    const code = name.charCodeAt(start);
    const isDigit = code >= 48 && code <= 57;
    const isUpper = code >= 65 && code <= 90;
    const isLower = code >= 97 && code <= 122;
    const isCjk = code >= 0x2E80 && code <= 0x9FFF;
    const isFullWidth = code >= 0xFF01 && code <= 0xFF5E;
    if (isDigit || isUpper || isLower || isCjk || isFullWidth) {
      break;
    }
    start++;
  }
  return name.substring(start).toLowerCase();
}

export function looksLikeInfo(name: string): boolean {
  if (!name) {
    return false;
  }
  const lower = name.toLowerCase();
  for (const keyword of INFO_KEYWORDS_ANY) {
    if (name.includes(keyword)) {
      return true;
    }
  }
  for (const keyword of INFO_KEYWORDS_EN_ANY) {
    if (lower.includes(keyword)) {
      return true;
    }
  }
  // Prefix-only keywords, matched after the flag/emoji decoration is removed so
  // that "🇭🇰 官网公告" still reads as a notice while "HK香港-1-国内官网：ktm01.com"
  // does not.
  const prefix = noticePrefix(name);
  for (const keyword of INFO_KEYWORDS_PREFIX) {
    if (prefix.startsWith(keyword)) {
      return true;
    }
  }
  for (const keyword of INFO_KEYWORDS_EN_PREFIX) {
    if (prefix.startsWith(keyword)) {
      return true;
    }
  }
  return false;
}

export interface ParseResult {
  nodes: ProxyNode[];
  problems: string[];
}

/** Parse whatever the subscription URL returned. */
export function parseSubscription(content: string): ParseResult {
  const problems: string[] = [];
  let body = content.trim();
  if (body.length === 0) {
    problems.push('empty subscription');
    return { nodes: [], problems };
  }

  // A whole-document base64 wrapper is common; unwrap before trying anything else.
  const decoded = tryBase64(body);
  if (decoded !== undefined && decoded.length > 0) {
    const inner = parsePlain(decoded, problems);
    if (inner.length > 0) {
      return { nodes: dedupe(inner), problems };
    }
  }

  const nodes = parsePlain(body, problems);
  if (nodes.length === 0 && decoded !== undefined) {
    const fallback = parsePlain(decoded, problems);
    return { nodes: dedupe(fallback), problems };
  }
  return { nodes: dedupe(nodes), problems };
}

function parsePlain(content: string, problems: string[]): ProxyNode[] {
  const trimmed = content.trim();
  if (trimmed.length === 0) {
    return [];
  }
  if (trimmed.startsWith('{') || trimmed.startsWith('<')) {
    problems.push('unrecognised subscription format');
    return [];
  }
  const fromClash = parseClash(trimmed, problems);
  if (fromClash.length > 0) {
    return fromClash;
  }
  const fromLinks = parseShareLinks(trimmed, problems);
  if (fromLinks.length > 0) {
    return fromLinks;
  }
  if (problems.length === 0) {
    problems.push('unrecognised subscription format');
  }
  return [];
}

/**
 * Drop duplicates and account notices.
 *
 * Identity is every field except the display name, so a provider that lists the
 * same endpoint twice under different labels yields one node. When two entries
 * share an identity the first wins.
 */
export function dedupe(nodes: ProxyNode[]): ProxyNode[] {
  const result: ProxyNode[] = [];
  const seen: Set<string> = new Set<string>();
  for (const node of nodes) {
    if (looksLikeInfo(node.name)) {
      continue;
    }
    const key = identity(node);
    if (seen.has(key)) {
      continue;
    }
    seen.add(key);
    result.push(node);
  }
  return result;
}

function identity(node: ProxyNode): string {
  const parts: string[] = [
    node.type, node.host, String(node.port),
    node.uuid ?? '', node.password ?? '', node.network ?? '',
    node.security ?? '', node.publicKey ?? '', node.shortId ?? '',
    node.wsPath ?? '', node.grpcService ?? '', node.obfs ?? '',
    // SNI is part of the endpoint, not decoration: providers hand out one host
    // and port with several SNIs and route on it, so two entries that differ
    // only here are two different nodes (ktm's KR韩国-1/-2 are exactly that).
    node.sni ?? ''
  ];
  return parts.join('\u0001');
}

// ---------------------------------------------------------------- Clash YAML

interface YamlLine {
  indent: number;
  text: string;
}

/** Strip comments and trailing whitespace, keeping quoted '#' intact. */
function stripComment(line: string): string {
  let quote = '';
  for (let i = 0; i < line.length; i++) {
    const ch = line.charAt(i);
    if (quote.length > 0) {
      if (ch === quote) {
        quote = '';
      }
      continue;
    }
    if (ch === '"' || ch === '\'') {
      quote = ch;
      continue;
    }
    if (ch === '#' && (i === 0 || line.charAt(i - 1) === ' ')) {
      return line.substring(0, i);
    }
  }
  return line;
}

function parseClash(content: string, problems: string[]): ProxyNode[] {
  const lines: YamlLine[] = [];
  for (const raw of content.split('\n')) {
    const stripped = stripComment(raw).replace(/\r$/, '');
    if (stripped.trim().length === 0) {
      continue;
    }
    const indent = stripped.length - stripped.trimStart().length;
    lines.push({ indent, text: stripped.trim() });
  }

  // Locate "proxies:" and take every list item at its child indentation.
  let start = -1;
  let itemIndent = -1;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.text === 'proxies:' || line.text.startsWith('proxies:')) {
      start = i + 1;
      break;
    }
  }
  if (start < 0) {
    return [];
  }
  for (let i = start; i < lines.length; i++) {
    if (lines[i].text.startsWith('- ')) {
      itemIndent = lines[i].indent;
      break;
    }
    if (lines[i].indent === 0) {
      break;
    }
  }
  if (itemIndent < 0) {
    return [];
  }

  const nodes: ProxyNode[] = [];
  let block: YamlLine[] = [];
  const flush = (): void => {
    if (block.length > 0) {
      const node = clashEntry(block, problems);
      if (node !== undefined) {
        nodes.push(node);
      }
      block = [];
    }
  };

  for (let i = start; i < lines.length; i++) {
    const line = lines[i];
    if (line.indent < itemIndent) {
      break;
    }
    if (line.indent === itemIndent && line.text.startsWith('- ')) {
      flush();
      block.push({ indent: itemIndent + 2, text: line.text.substring(2) });
      continue;
    }
    if (line.indent === itemIndent && !line.text.startsWith('- ')) {
      break;
    }
    if (block.length > 0) {
      block.push(line);
    }
  }
  flush();
  return nodes;
}

/**
 * Collapse a node's YAML block into a flat path -> scalar map, e.g.
 * `ws-opts.path` or `reality-opts.public-key`.
 */
function flatten(block: YamlLine[]): Map<string, string> {
  const flat: Map<string, string> = new Map<string, string>();
  const stack: string[] = [];
  let baseIndent = block.length > 0 ? block[0].indent : 0;
  for (const line of block) {
    if (line.indent < baseIndent) {
      baseIndent = line.indent;
    }
    const depth = Math.max(0, Math.floor((line.indent - baseIndent) / 2));
    while (stack.length > depth) {
      stack.pop();
    }
    const text = line.text;
    if (text.startsWith('- ')) {
      // Nested list item (e.g. alpn). Record as an indexed path.
      const parent = stack.join('.');
      let index = 0;
      while (flat.has(`${parent}.${index}`)) {
        index++;
      }
      flat.set(`${parent}.${index}`, unquote(text.substring(2)));
      continue;
    }
    const colon = text.indexOf(':');
    if (colon < 0) {
      continue;
    }
    const key = unquote(text.substring(0, colon).trim());
    const rest = text.substring(colon + 1).trim();
    while (stack.length > depth) {
      stack.pop();
    }
    stack.push(key);
    if (rest.length > 0) {
      flat.set(stack.join('.'), unquote(rest));
    }
  }
  return flat;
}

function unquote(value: string): string {
  let text = value.trim();
  if (text.length >= 2) {
    const first = text.charAt(0);
    const last = text.charAt(text.length - 1);
    if ((first === '"' && last === '"') || (first === '\'' && last === '\'')) {
      text = text.substring(1, text.length - 1);
    }
  }
  return text;
}

function get(flat: Map<string, string>, key: string): string {
  return flat.get(key) ?? '';
}

function getBool(flat: Map<string, string>, key: string): boolean {
  const value = get(flat, key).toLowerCase();
  return value === 'true' || value === '1' || value === 'yes';
}

/** Collect `alpn.0`, `alpn.1`, ... back into a comma separated list. */
function getList(flat: Map<string, string>, prefix: string): string {
  const items: string[] = [];
  for (let i = 0; ; i++) {
    const value = flat.get(`${prefix}.${i}`);
    if (value === undefined) {
      break;
    }
    items.push(value);
  }
  return items.join(',');
}

function clashEntry(block: YamlLine[], problems: string[]): ProxyNode | undefined {
  const flat = flatten(block);
  const rawType = get(flat, 'type').toLowerCase();
  const proxyType = CLASH_TYPE[rawType];
  if (proxyType === undefined) {
    problems.push(`${get(flat, 'name')}: unsupported type ${rawType}`);
    return undefined;
  }
  const name = get(flat, 'name');
  const host = get(flat, 'server');
  const port = parseInt(get(flat, 'port'), 10);
  if (host.length === 0 || isNaN(port)) {
    problems.push(`${name}: missing server or port`);
    return undefined;
  }
  if (proxyType === 'VLESS') {
    return clashVless(flat, name, host, port);
  }
  if (proxyType === 'Hysteria2') {
    return clashHysteria2(flat, name, host, port);
  }
  if (proxyType === 'Shadowsocks') {
    return clashShadowsocks(flat, name, host, port);
  }
  return clashHttp(flat, name, host, port);
}

function clashVless(flat: Map<string, string>, name: string, host: string, port: number): ProxyNode {
  const node: ProxyNode = { id: '', name, type: 'VLESS', host, port };
  node.uuid = get(flat, 'uuid');
  node.flow = get(flat, 'flow');
  node.network = get(flat, 'network') || 'tcp';
  node.sni = get(flat, 'servername') || get(flat, 'sni');
  node.fingerprint = get(flat, 'client-fingerprint');
  node.alpn = getList(flat, 'alpn');
  node.publicKey = get(flat, 'reality-opts.public-key');
  node.shortId = get(flat, 'reality-opts.short-id');
  node.wsPath = get(flat, 'ws-opts.path');
  node.wsHost = get(flat, 'ws-opts.headers.Host');
  node.grpcService = get(flat, 'grpc-opts.grpc-service-name');
  node.xhttpPath = get(flat, 'xhttp-opts.path');
  node.xhttpMode = get(flat, 'xhttp-opts.mode');
  node.insecure = getBool(flat, 'skip-cert-verify');
  if (node.publicKey !== undefined && node.publicKey.length > 0) {
    node.security = 'reality';
  } else if (getBool(flat, 'tls')) {
    node.security = 'tls';
  } else {
    node.security = 'none';
  }
  return node;
}

function clashHysteria2(flat: Map<string, string>, name: string, host: string, port: number): ProxyNode {
  const node: ProxyNode = { id: '', name, type: 'Hysteria2', host, port };
  node.password = get(flat, 'password') || get(flat, 'auth');
  node.sni = get(flat, 'sni') || get(flat, 'servername');
  node.alpn = getList(flat, 'alpn');
  node.fingerprint = get(flat, 'fingerprint') || get(flat, 'client-fingerprint');
  node.pinSha256 = get(flat, 'fingerprint-sha256');
  node.insecure = getBool(flat, 'skip-cert-verify');
  node.obfs = get(flat, 'obfs');
  node.obfsPassword = get(flat, 'obfs-password');
  node.up = get(flat, 'up');
  node.down = get(flat, 'down');
  node.congestion = get(flat, 'congestion-controller');
  return node;
}

function clashShadowsocks(flat: Map<string, string>, name: string, host: string, port: number): ProxyNode {
  const node: ProxyNode = { id: '', name, type: 'Shadowsocks', host, port };
  // Shadowsocks stores "cipher:password" in one field; keep the password half.
  const combined = get(flat, 'password');
  const colon = combined.indexOf(':');
  node.password = colon >= 0 ? combined.substring(colon + 1) : combined;
  return node;
}

function clashHttp(flat: Map<string, string>, name: string, host: string, port: number): ProxyNode {
  const node: ProxyNode = { id: '', name, type: 'HTTP', host, port };
  node.password = get(flat, 'password');
  return node;
}

// -------------------------------------------------------------- share links

function parseShareLinks(content: string, problems: string[]): ProxyNode[] {
  const nodes: ProxyNode[] = [];
  for (const raw of content.split('\n')) {
    const line = raw.trim();
    if (line.length === 0) {
      continue;
    }
    const node = parseShareLink(line, problems);
    if (node !== undefined) {
      nodes.push(node);
    }
  }
  return nodes;
}

export function parseShareLink(link: string, problems: string[]): ProxyNode | undefined {
  const schemeEnd = link.indexOf('://');
  if (schemeEnd < 0) {
    problems.push(`${shorten(link)}: not a link`);
    return undefined;
  }
  const scheme = link.substring(0, schemeEnd).toLowerCase();
  const proxyType = SCHEME_TYPE[scheme];
  if (proxyType === undefined) {
    problems.push(`${shorten(link)}: unsupported scheme ${scheme}`);
    return undefined;
  }
  const body = link.substring(schemeEnd + 3);
  if (proxyType === 'VLESS') {
    return shareVless(body, problems);
  }
  if (proxyType === 'Hysteria2') {
    return shareHysteria2(body, problems);
  }
  if (proxyType === 'VMess') {
    return shareVmess(body, problems);
  }
  return shareShadowsocks(body, problems);
}

interface LinkParts {
  userinfo: string;
  host: string;
  port: number;
  query: Map<string, string>;
  fragment: string;
}

function splitLink(body: string, problems: string[], link: string): LinkParts | undefined {
  let rest = body;
  let fragment = '';
  const hash = rest.indexOf('#');
  if (hash >= 0) {
    fragment = decodeURIComponent(rest.substring(hash + 1));
    rest = rest.substring(0, hash);
  }
  const query: Map<string, string> = new Map<string, string>();
  const question = rest.indexOf('?');
  if (question >= 0) {
    for (const pair of rest.substring(question + 1).split('&')) {
      if (pair.length === 0) {
        continue;
      }
      const eq = pair.indexOf('=');
      const key = eq < 0 ? pair : pair.substring(0, eq);
      const value = eq < 0 ? '' : pair.substring(eq + 1);
      query.set(decodeURIComponent(key), decodeURIComponent(value));
    }
    rest = rest.substring(0, question);
  }
  const at = rest.lastIndexOf('@');
  if (at < 0) {
    problems.push(`${shorten(link)}: missing user info`);
    return undefined;
  }
  const userinfo = rest.substring(0, at);
  const hostPort = rest.substring(at + 1);
  const colon = hostPort.lastIndexOf(':');
  if (colon < 0) {
    problems.push(`${shorten(link)}: missing port`);
    return undefined;
  }
  const host = hostPort.substring(0, colon).replace('[', '').replace(']', '');
  const port = parseInt(hostPort.substring(colon + 1), 10);
  if (host.length === 0 || isNaN(port)) {
    problems.push(`${shorten(link)}: bad host or port`);
    return undefined;
  }
  return { userinfo, host, port, query, fragment };
}

function shareVless(body: string, problems: string[]): ProxyNode | undefined {
  const parts = splitLink(body, problems, `vless://${body}`);
  if (parts === undefined) {
    return undefined;
  }
  const node: ProxyNode = {
    id: '', name: parts.fragment, type: 'VLESS', host: parts.host, port: parts.port
  };
  node.uuid = decodeURIComponent(parts.userinfo);
  node.flow = parts.query.get('flow') ?? '';
  node.network = parts.query.get('type') ?? 'tcp';
  node.security = parts.query.get('security') ?? 'none';
  node.sni = parts.query.get('sni') ?? '';
  node.alpn = parts.query.get('alpn') ?? '';
  node.fingerprint = parts.query.get('fp') ?? '';
  node.publicKey = parts.query.get('pbk') ?? '';
  node.shortId = parts.query.get('sid') ?? '';
  node.spiderX = parts.query.get('spx') ?? '';
  node.wsPath = parts.query.get('path') ?? '';
  node.wsHost = parts.query.get('host') ?? '';
  node.grpcService = parts.query.get('serviceName') ?? '';
  node.xhttpPath = parts.query.get('path') ?? '';
  node.xhttpMode = parts.query.get('mode') ?? '';
  node.insecure = (parts.query.get('allowInsecure') ?? '') === '1';
  return node;
}

function shareHysteria2(body: string, problems: string[]): ProxyNode | undefined {
  const parts = splitLink(body, problems, `hysteria2://${body}`);
  if (parts === undefined) {
    return undefined;
  }
  const node: ProxyNode = {
    id: '', name: parts.fragment, type: 'Hysteria2', host: parts.host, port: parts.port
  };
  node.password = decodeURIComponent(parts.userinfo);
  node.sni = parts.query.get('sni') ?? '';
  node.alpn = parts.query.get('alpn') ?? '';
  node.fingerprint = parts.query.get('fp') ?? '';
  node.insecure = (parts.query.get('insecure') ?? '') === '1';
  node.obfs = parts.query.get('obfs') ?? '';
  node.obfsPassword = parts.query.get('obfs-password') ?? '';
  node.up = parts.query.get('up') ?? '';
  node.down = parts.query.get('down') ?? '';
  return node;
}

function shareShadowsocks(body: string, problems: string[]): ProxyNode | undefined {
  const parts = splitLink(body, problems, `ss://${body}`);
  if (parts === undefined) {
    return undefined;
  }
  const node: ProxyNode = {
    id: '', name: parts.fragment, type: 'Shadowsocks', host: parts.host, port: parts.port
  };
  // Modern links keep "cipher:password" base64 encoded inside the user info.
  let userinfo = parts.userinfo;
  const decoded = tryBase64(userinfo);
  if (decoded !== undefined && decoded.includes(':')) {
    userinfo = decoded;
  }
  const colon = userinfo.indexOf(':');
  node.password = colon >= 0 ? userinfo.substring(colon + 1) : userinfo;
  return node;
}

/**
 * vmess:// carries a base64 encoded JSON blob rather than a URI:
 *   { v, ps, add, port, id, aid, scy, net, type, host, path, tls, sni, fp, alpn }
 * "v" is the format version ("2" everywhere in practice), `ps` is the label,
 * `add`/`port` the server, `id` the UUID and `aid` the legacy alterId which AEAD
 * no longer uses.
 */
interface VmessJson {
  v?: string;
  ps?: string;
  add?: string;
  port?: string;
  id?: string;
  aid?: string;
  scy?: string;
  net?: string;
  type?: string;
  host?: string;
  path?: string;
  tls?: string;
  sni?: string;
  fp?: string;
  alpn?: string;
}

function shareVmess(body: string, problems: string[]): ProxyNode | undefined {
  const text = tryBase64(body);
  if (text === undefined) {
    problems.push('vmess: payload is not base64');
    return undefined;
  }
  let json: VmessJson;
  try {
    json = JSON.parse(text) as VmessJson;
  } catch (e) {
    problems.push('vmess: payload is not JSON');
    return undefined;
  }
  const host = json.add !== undefined ? json.add : '';
  const port = json.port !== undefined ? Number.parseInt(json.port, 10) : 0;
  const uuid = json.id !== undefined ? json.id : '';
  if (host.length === 0 || !Number.isFinite(port) || port <= 0 || uuid.length === 0) {
    problems.push(`vmess: incomplete entry for ${json.ps !== undefined ? json.ps : '?'}`);
    return undefined;
  }
  const node: ProxyNode = {
    id: '',
    name: json.ps !== undefined ? json.ps : `${host}:${port}`,
    type: 'VMess',
    host: host,
    port: port
  };
  node.uuid = uuid;
  // "tls" is either empty or "tls"; REALITY is a VLESS-only concept here.
  node.security = (json.tls !== undefined && json.tls.length > 0) ? 'tls' : 'none';
  node.network = (json.net !== undefined && json.net.length > 0) ? json.net : 'tcp';
  node.sni = json.sni !== undefined ? json.sni : '';
  node.alpn = json.alpn !== undefined ? json.alpn : '';
  node.fingerprint = json.fp !== undefined ? json.fp : '';
  node.wsPath = json.path !== undefined ? json.path : '';
  // The WebSocket Host header doubles as a CDN fronting trick; when it is absent
  // the server name is the sensible default.
  node.wsHost = json.host !== undefined ? json.host : '';
  return node;
}

function shorten(text: string): string {
  return text.length <= 32 ? text : `${text.substring(0, 29)}...`;
}

// -------------------------------------------------------------------- base64

function tryBase64(text: string): string | undefined {
  const compact = text.replace(/[\r\n\s]/g, '');
  if (compact.length === 0 || compact.length % 4 === 1) {
    return undefined;
  }
  if (!/^[A-Za-z0-9+/\-_]+={0,2}$/.test(compact)) {
    return undefined;
  }
  try {
    const normalized = compact.replace(/-/g, '+').replace(/_/g, '/');
    const padded = normalized + '='.repeat((4 - normalized.length % 4) % 4);
    const helper = new util.Base64Helper();
    const bytes = helper.decodeSync(padded);
    const decoded = new util.TextDecoder('utf-8').decodeToString(bytes);
    // Reject binary noise: a subscription is always text.
    if (decoded.length === 0) {
      return undefined;
    }
    for (let i = 0; i < decoded.length; i++) {
      const code = decoded.charCodeAt(i);
      if (code === 0 || (code < 9 && code > 0)) {
        return undefined;
      }
    }
    return decoded;
  } catch (e) {
    return undefined;
  }
}
