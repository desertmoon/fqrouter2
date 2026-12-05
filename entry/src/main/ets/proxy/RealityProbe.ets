/**
 * On-device self test for the native REALITY transport.
 *
 * It deliberately goes through `createDialer`, i.e. the same code the tunnel uses,
 * so the ArkTS wrapper, the native handshake and the VLESS request are all covered.
 * The outcome is logged, because a broken handshake otherwise only shows up as a
 * page that never loads.
 */
import { hilog } from '@kit.PerformanceAnalysisKit';
import { createDialer } from './Dialer';
import { ProxyNode } from '../model/Types';

const DOMAIN = 0xF000;
const TAG = 'fqrouter2-realityprobe';

function toText(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += String.fromCharCode(bytes[i]);
  }
  return out;
}

function utf8(text: string): Uint8Array {
  const out = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) {
    out[i] = text.charCodeAt(i) & 0xff;
  }
  return out;
}

/** Build the node the test server was configured for. */
function testNode(serverHost: string, serverPort: number, shortId: string, flow?: string): ProxyNode {
  const node: ProxyNode = {
    id: 'reality-probe',
    name: 'reality-probe',
    type: 'VLESS',
    host: serverHost,
    port: serverPort,
    uuid: '7917213a-c22a-4a00-9233-e31b671b4301',
    network: 'tcp',
    security: 'reality',
    sni: 'localhost',
    publicKey: 'u0m0oNpJ40jiEKYSkLqHsyX3baR3V714nUchDQ6T4S0',
    shortId: shortId,
    spiderX: '/',
    flow: flow
  };
  return node;
}

/**
 * Dial example.com:80 through REALITY using the production dialer and read the
 * response head. Returns a human readable result for hilog.
 */
export async function probeReality(serverHost: string, serverPort: number, flow?: string): Promise<string> {
  const node = testNode(serverHost, serverPort, '0123456789abcdef', flow);
  const dialer = createDialer(node);
  const invalid = dialer.validate();
  if (invalid.length > 0) {
    hilog.error(DOMAIN, TAG, 'node invalid: %{public}s', invalid);
    return `invalid node: ${invalid}`;
  }
  try {
    const stream = await dialer.dial('example.com', 80);
    hilog.info(DOMAIN, TAG, 'dial ok');
    await stream.write(utf8('GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n'));

    let total = 0;
    let statusLine = '';
    for (let attempt = 0; attempt < 20; attempt++) {
      const chunk = await stream.readSome(16384, 5000);
      if (chunk.length === 0) {
        break;
      }
      if (statusLine.length === 0) {
        statusLine = toText(chunk.slice(0, Math.min(chunk.length, 64))).split('\r\n')[0];
      }
      total += chunk.length;
    }
    await stream.close();
    const result = `${statusLine} (${total} bytes)`;
    hilog.info(DOMAIN, TAG, 'REALITY PROBE %{public}s', result);
    return result;
  } catch (e) {
    const message = e instanceof Error ? e.message : JSON.stringify(e);
    hilog.error(DOMAIN, TAG, 'REALITY PROBE failed: %{public}s', message);
    return `failed: ${message}`;
  }
}

/**
 * A wrong short id must be rejected by the certificate HMAC check. Without that
 * check the server silently forwards the connection to its `dest`, the TLS
 * handshake succeeds, and the client would happily proxy through a stranger.
 */
export async function probeRealityRejectsBadShortId(serverHost: string, serverPort: number): Promise<string> {
  const node = testNode(serverHost, serverPort, 'ffffffffffffffff');
  const dialer = createDialer(node);
  try {
    const stream = await dialer.dial('example.com', 80);
    await stream.close();
    hilog.error(DOMAIN, TAG, 'NEGATIVE PROBE accepted a bad short id');
    return 'FAILED: bad short id was accepted';
  } catch (e) {
    const message = e instanceof Error ? e.message : JSON.stringify(e);
    hilog.info(DOMAIN, TAG, 'NEGATIVE PROBE rejected: %{public}s', message);
    return `rejected: ${message}`;
  }
}
