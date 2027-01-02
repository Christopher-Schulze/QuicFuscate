// Runs the real tunnel between owned Linux network namespaces. Every namespace belongs to one process of this
// run and never gets a name on the host, so ending the processes removes links, routes, rules and mounts with it.
import { createHash, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, readlinkSync, writeFileSync } from "node:fs";
import { connect, createServer, isIPv6 } from "node:net";
import { join } from "node:path";
import { CheckFailure, UsageError } from "./errors.js";
import { runHeavy } from "./heavy.js";
import { AdminClient, adminSocket, executable, OwnedProcess, parseMetrics, temporaryDirectory, waitFor, writeTlsIdentity } from "./product.js";
import { REPO_ROOT } from "./repo.js";

const TESTS = join(REPO_ROOT, "scripts/tests/tunnel");
const TOOLS = ["ip", "iptables", "mount", "nft", "nsenter", "ping", "setpriv", "sleep", "sysctl", "tc", "tcpdump", "unshare"];
/** Tools live in sbin, which a caller's PATH may omit. Product settings of the caller never reach a test. */
const ENVIRONMENT = {
  .../** @type {Record<string, string>} */ (Object.fromEntries(Object.entries(process.env).filter(([name]) => !name.startsWith("QUICFUSCATE_")))),
  PATH: `${process.env.PATH ?? ""}:/usr/local/sbin:/usr/sbin:/sbin:/usr/bin:/bin`,
  LC_ALL: "C",
};
const NSENTER = Bun.which("nsenter", { PATH: ENVIRONMENT.PATH }) ?? "nsenter";
const ENV = Bun.which("env", { PATH: ENVIRONMENT.PATH }) ?? "env";

export const TUN = "qtun0";
/** Tunnel addresses. The server is host 1, clients follow in the order in which they connect. */
export const TUNNEL = { v4: "10.0.1", v6: "fd00:" };
/** Documentation prefixes stand in for the public internet behind the server. */
export const INTERNET = { v4: "198.51.100", v6: "2001:db8:100:" };
/** @typedef {{ v4: string, v6: string }} Subnet first three groups of a /24 and the start of a /64 */
/** @param {number} index */
export const clientSubnet = (index) => ({ v4: `10.10.${index}`, v6: `2001:db8:${index}:` });
/** On no link of a client, like a server on the internet. It is also the name server of every host before a tunnel exists. */
export const SERVER_ADDRESS = "10.10.0.1";
export const PORT = 4433;
/** Port of the test service, see `serve`. */
const SERVICE_PORT = 17000;
const UDP_WINDOW = 32;

/** Remove credentials and key material before a log is shown. @param {string} text */
export const redact = (text) => text
  .replace(/QKey-[\w-]+/g, "QKey-<redacted>")
  .replace(/("(?:password|token)":\s*")[^"]*/g, "$1<redacted>")
  .replace(/\b[0-9a-f]{64}\b/gi, "<redacted>");

/**
 * Run one command to its end.
 * @param {string[]} command
 * @param {{ timeout?: number, allowFailure?: boolean }} [options]
 */
async function execute(command, { timeout = 10_000, allowFailure = false } = {}) {
  const child = Bun.spawn(command, { env: ENVIRONMENT, stdio: ["ignore", "pipe", "pipe"], timeout, killSignal: "SIGKILL" });
  const [output, errors, code] = await Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited]);
  if (child.signalCode || (code !== 0 && !allowFailure)) throw new Error(`${command.join(" ")} ended with ${child.signalCode ?? code}\n${output}${errors}`);
  return { code, output, errors };
}

// ---- packets ----

/** @param {Uint8Array} bytes */
function onesComplementSum(bytes) {
  let sum = 0;
  for (let at = 0; at < bytes.length; at += 2) sum += (bytes[at] << 8) | (bytes[at + 1] ?? 0);
  while (sum > 0xffff) sum = (sum & 0xffff) + (sum >>> 16);
  return sum;
}

/** @param {Buffer} bytes */
const ipv6Text = (bytes) => new URL(`http://[${Array.from({ length: 8 }, (_, group) => bytes.readUInt16BE(group * 2).toString(16)).join(":")}]/`).hostname.slice(1, -1);
const TCP_OPTIONS = ["eol", "nop", "mss", "ws", "sok", "5", "6", "7", "ts"];

/** @param {Buffer} options */
function tcpOptions(options) {
  /** @type {string[]} */
  const names = [];
  let [mss, scale] = [0, 0];
  for (let at = 0; at < options.length;) {
    const kind = options[at];
    names.push(TCP_OPTIONS[kind] ?? String(kind));
    const size = kind < 2 ? 1 : options[at + 1];
    if (!size || (kind > 1 && size < 2) || at + size > options.length) throw new Error("invalid TCP option");
    if (kind === 2) mss = options.readUInt16BE(at + 2);
    if (kind === 3) scale = options[at + 2];
    at += size;
  }
  return { names, mss, scale };
}

/**
 * Decode one IP packet as far as the assertions need it.
 * @param {Buffer} raw
 */
export function decodePacket(raw) {
  const version = raw[0] >> 4;
  if (version !== 4 && version !== 6) throw new Error(`not an IP packet: version ${version}`);
  const v4 = version === 4;
  const headerLength = v4 ? (raw[0] & 15) * 4 : 40;
  const length = v4 ? raw.readUInt16BE(2) : 40 + raw.readUInt16BE(4);
  if (headerLength < 20 || length < headerLength || length > raw.length) throw new Error("invalid IP length");
  const bytes = raw.subarray(0, length);
  const payload = bytes.subarray(headerLength);
  const protocol = bytes[v4 ? 9 : 6];
  const addresses = v4 ? bytes.subarray(12, 20) : bytes.subarray(8, 40);
  const [source, destination] = v4
    ? [addresses.subarray(0, 4).join("."), addresses.subarray(4).join(".")]
    : [ipv6Text(addresses.subarray(0, 16)), ipv6Text(addresses.subarray(16))];
  const fragmented = v4 && (bytes.readUInt16BE(6) & 0x3fff) !== 0;
  const ports = !fragmented && (protocol === 6 || protocol === 17) && payload.length >= 8;
  const tcp = ports && protocol === 6 ? { flags: payload[13], window: payload.readUInt16BE(14), ...tcpOptions(payload.subarray(20, (payload[12] >> 4) * 4)) } : undefined;
  // ICMP for IPv4 has no pseudo header. An IPv4 UDP checksum of zero means none was sent.
  const pseudo = v4 && protocol === 1 ? Buffer.alloc(0) : Buffer.from([...addresses, 0, protocol, payload.length >> 8, payload.length & 255]);
  const unchecked = fragmented || (v4 && protocol === 17 && payload.readUInt16BE(6) === 0);
  return {
    version, source, destination, protocol, payload, bytes, fragmented, tcp, length,
    ttl: bytes[v4 ? 8 : 7],
    df: v4 && (bytes[6] & 0x40) !== 0,
    id: v4 ? bytes.readUInt16BE(4) : 0,
    sourcePort: ports ? payload.readUInt16BE(0) : 0,
    destinationPort: ports ? payload.readUInt16BE(2) : 0,
    headerValid: !v4 || onesComplementSum(bytes.subarray(0, headerLength)) === 0xffff,
    payloadValid: unchecked || onesComplementSum(Buffer.concat([pseudo, payload])) === 0xffff,
  };
}
/** @typedef {ReturnType<typeof decodePacket> & { time: number }} Packet `time` in seconds */

/** Bytes before the IP header by link type. Tunnel devices have none. @type {Record<number, number | undefined>} */
const LINK_HEADER = { 1: 14, 12: 0, 101: 0 };

/**
 * Read the IP packets of a classic pcap file.
 * @param {Buffer} file
 * @param {{ growing?: boolean }} [options] `growing` accepts an incomplete last record of a running capture
 * @returns {Packet[]}
 */
export function readPcap(file, { growing = false } = {}) {
  if (growing && file.length < 24) return [];
  const magic = file.length < 24 ? 0 : file.readUInt32LE(0);
  if (magic !== 0xa1b2c3d4 && magic !== 0xa1b23c4d) throw new Error("not a little-endian pcap file");
  const linkType = file.readUInt32LE(20);
  const skip = LINK_HEADER[linkType];
  if (skip === undefined) throw new Error(`unsupported link type ${linkType}`);
  /** @type {Packet[]} */
  const packets = [];
  for (let at = 24; at < file.length;) {
    const captured = at + 16 <= file.length ? file.readUInt32LE(at + 8) : Infinity;
    const end = at + 16 + captured;
    if (end > file.length) {
      if (growing) break;
      throw new Error("truncated pcap record");
    }
    const frame = file.subarray(at + 16 + skip, end);
    const time = file.readUInt32LE(at) + file.readUInt32LE(at + 4) / (magic === 0xa1b2c3d4 ? 1e6 : 1e9);
    at = end;
    // ARP and other link traffic carries no IP version nibble.
    if (frame.length >= 20 && (skip !== 14 || [0x0800, 0x86dd].includes(file.readUInt16BE(end - frame.length - 2)))) packets.push({ ...decodePacket(frame), time });
  }
  return packets;
}

/**
 * The packets of a capture as a link carries them. A device with segmentation offload shows several
 * TCP packets as one frame and leaves its checksum open. Only such frames change, so a packet that is
 * really damaged stays damaged.
 * @param {Packet[]} packets with the first packets of their TCP connections
 * @returns {Packet[]}
 */
export function asSent(packets) {
  /** @param {Packet} packet */
  const connection = ({ source, sourcePort, destination, destinationPort }) => [`${source} ${sourcePort}`, `${destination} ${destinationPort}`].sort().join(" ");
  /** @type {Map<string, number>} */
  const sizes = new Map();
  for (const packet of packets) if (packet.tcp?.mss) sizes.set(connection(packet), Math.min(sizes.get(connection(packet)) ?? Infinity, packet.tcp.mss));
  return packets.flatMap((packet) => {
    const { bytes, payload, tcp, version, time } = packet;
    const start = bytes.length - payload.length;
    /** @param {Buffer} part IP packet */
    const pseudoSum = (part) => onesComplementSum(Buffer.concat([part.subarray(version === 4 ? 12 : 8, version === 4 ? 20 : 40), Buffer.from([0, 6, (part.length - start) >> 8, (part.length - start) & 255])]));
    if (!tcp || packet.payloadValid || payload.readUInt16BE(16) !== pseudoSum(bytes)) return [packet];
    const headers = start + (payload[12] >> 4) * 4;
    const data = bytes.subarray(headers);
    const size = (sizes.get(connection(packet)) ?? NaN) - (headers - start - 20);
    if (!(size > 0)) throw new Error("the capture lacks the start of a TCP connection");
    return Array.from({ length: Math.max(1, Math.ceil(data.length / size)) }, (_, index) => {
      const part = Buffer.concat([bytes.subarray(0, headers), data.subarray(index * size, (index + 1) * size)]);
      if (version === 4) {
        part.writeUInt16BE(part.length, 2);
        part.writeUInt16BE((packet.id + index) & 0xffff, 4);
        part.writeUInt16BE(0, 10);
        part.writeUInt16BE(~onesComplementSum(part.subarray(0, start)) & 0xffff, 10);
      } else part.writeUInt16BE(part.length - 40, 4);
      part.writeUInt32BE((payload.readUInt32BE(4) + index * size) % 2 ** 32, start + 4);
      // The end of a connection or of a push belongs to the last packet.
      if ((index + 1) * size < data.length) part[start + 13] &= ~0x09;
      part.writeUInt16BE(pseudoSum(part), start + 16);
      part.writeUInt16BE(~onesComplementSum(part.subarray(start)) & 0xffff, start + 16);
      return { ...decodePacket(part), time };
    });
  });
}

/** A running tcpdump. It counts as proof only if it ended cleanly and lost nothing. */
class Capture {
  /** @param {OwnedProcess} process @param {string} path */
  constructor(process, path) {
    this.process = process;
    this.path = path;
  }

  /** Wait until the packets so far satisfy the condition. @param {string} what @param {(packets: Packet[]) => boolean} condition */
  until(what, condition) {
    return waitFor(`capture of ${what}`, () => condition(readPcap(readFileSync(this.path), { growing: true })), { timeout: 10_000, needs: [this.process] });
  }

  async stop() {
    this.process.child.kill("SIGINT");
    const code = await this.process.waitForExit();
    if (code !== 0 || !/^0 packets dropped by kernel$/m.test(this.process.output)) throw new Error(`capture is incomplete, exit code ${code}\n${this.process.tail()}`);
    return readPcap(readFileSync(this.path));
  }
}

// ---- output parsers ----

/** How many of the first requests were answered. @param {string} output of ping @param {number} count */
export function parsePing(output, count) {
  const sent = Number(/^(\d+) packets transmitted/m.exec(output)?.[1]);
  if (!(sent >= count)) throw new Error(`unreadable ping output: ${output}`);
  const answered = new Map([...output.matchAll(/^\d+ bytes from .*icmp_seq=(\d+) .*time=([\d.]+)/gm)]
    .map(([, sequence, time]) => /** @type {[number, number]} */ ([Number(sequence), Number(time)])).filter(([sequence]) => sequence <= count)
    // Of a duplicated answer the first one counts.
    .reverse());
  const times = [...answered.values()].sort((left, right) => left - right);
  return { sent: count, received: answered.size, loss: 1 - answered.size / count, medianMs: times[times.length >> 1] ?? Infinity, p99Ms: times[Math.ceil(times.length * 0.99) - 1] ?? Infinity };
}

/** Share of lost packets from the counters for all and for lost ones. @param {string} rules */
export function parseLossShare(rules) {
  const [all, lost] = [...rules.matchAll(/counter packets (\d+)/g)].map(([, count]) => Number(count));
  if (!all || lost === undefined) throw new Error(`no packets were counted: ${rules}`);
  return lost / all;
}

/** Identifier, secret and server address of a credential. @param {string} qkey */
export function qkeyParts(qkey) {
  /** @type {{ token: string, remote: string }} */
  const { token, remote } = JSON.parse(Buffer.from(qkey.replace(/^QKey-/, ""), "base64url").toString());
  return { id: createHash("sha256").update(qkey).digest("hex").slice(0, 12), token, remote };
}

/**
 * Packets on the link of a client that do not belong to its tunnel. Neighbor discovery and group membership only keep the link itself alive.
 * @param {Packet[]} packets
 */
export const outsideTunnel = (packets) => packets.filter(({ protocol, source, destination, sourcePort, destinationPort, payload }) =>
  !(protocol === 17 && ((destination === SERVER_ADDRESS && destinationPort === PORT) || (source === SERVER_ADDRESS && sourcePort === PORT)))
  && !(protocol === 58 && payload[0] >= 133 && payload[0] <= 137) && !destination.startsWith("ff02:"))
  .map(({ protocol, source, destination, destinationPort }) => `${protocol} ${source} -> ${destination}:${destinationPort}`);

// ---- topology ----

/**
 * Commands that connect two namespaces. All but `rightUp` run in the left one.
 * @param {string} run unique prefix of this run
 * @param {number} index
 * @param {Subnet} subnet
 * @param {number} peer process that owns the right namespace
 */
export function linkPlan(run, index, subnet, peer) {
  const [left, right] = ["a", "b"].map((side) => `${run}${index}${side}`);
  /** @param {string} device @param {number} host */
  const setUp = (device, host) => [
    ["ip", "address", "add", `${subnet.v4}.${host}/24`, "dev", device],
    ["ip", "-6", "address", "add", `${subnet.v6}:${host}/64`, "dev", device, "nodad"],
    // Segment before the link, so captures and size filters see the packets of a real wire.
    ["ip", "link", "set", "dev", device, "gso_max_segs", "1"],
    ["ip", "link", "set", "dev", device, "up"],
  ];
  return { left, right, create: ["ip", "link", "add", left, "type", "veth", "peer", "name", right, "netns", String(peer)], leftUp: setUp(left, 1), rightUp: setUp(right, 2) };
}

/** @param {string | number} pid */
function networkNamespace(pid) {
  try {
    return readlinkSync(`/proc/${pid}/ns/net`);
  } catch {
    return "";
  }
}

const hostForwarding = () => ["ipv4/ip_forward", "ipv6/conf/all/forwarding"].map((name) => readFileSync(`/proc/sys/net/${name}`, "utf8").trim()).join();

/** One network namespace with its own /run and /etc, so ownership records and resolver changes of the product stay inside too. */
export class Node {
  /** @type {OwnedProcess[]} */
  processes = [];
  /** Link to the server, or to the internet on the server. */
  device = "";
  /** Kernel identity of the namespace, known once the holder entered it. */
  namespace = "";
  #captures = 0;

  /** @param {string} name @param {string} directory @param {OwnedProcess} holder */
  constructor(name, directory, holder) {
    this.name = name;
    this.directory = directory;
    this.holder = holder;
  }

  /** @param {string} name */
  path(name) {
    return join(this.directory, name);
  }

  /** @param {string} name @param {string} content */
  write(name, content) {
    writeFileSync(this.path(name), content);
    return this.path(name);
  }

  /** Ownership records of server routing. */
  routingRecords() {
    const directory = this.path("run/quicfuscate/routing");
    return existsSync(directory) ? readdirSync(directory).filter((name) => name.endsWith(".json")) : [];
  }

  /** nsenter replaces itself, so signals reach the command directly. @param {string[]} command */
  enter(command) {
    return [NSENTER, "--target", String(this.holder.child.pid), "--net", "--mount", "--", ...command];
  }

  /** @param {string[]} command @param {{ timeout?: number, allowFailure?: boolean }} [options] */
  run(command, options) {
    return execute(this.enter(command), options);
  }

  /** @param {string[]} command */
  async succeeds(command) {
    return (await this.run(command, { allowFailure: true })).code === 0;
  }

  /** @param {string[]} command @param {Record<string, string>} [env] */
  start(command, env = {}) {
    // Entering a mount namespace moves to its root, where a relative path of the product would hit the host.
    const owned = new OwnedProcess(this.enter([ENV, `--chdir=${this.directory}`, ...command]), { env: { ...ENVIRONMENT, HOME: this.directory, RUST_LOG: "info", ...env } });
    this.processes.push(owned);
    return owned;
  }

  /** Start the product, which must refuse, and return its output. @param {string[]} args @param {Record<string, string>} [env] */
  async refused(args, env) {
    const owned = this.start([executable(), ...args], env);
    if ((await owned.waitForExit()) === 0) throw new Error(`product ended successfully instead of refusing\n${owned.tail()}`);
    return owned.output;
  }

  /** Run one network operation inside this namespace. @param {keyof typeof PROBES} name @param {object} options @param {number} [timeout] @returns {Promise<any>} */
  async probe(name, options, timeout = 30_000) {
    return JSON.parse((await this.run([process.execPath, import.meta.path, name, JSON.stringify(options)], { timeout })).output);
  }

  /** Upload with a verified digest. @param {string} host @param {number} bytes @param {number} [timeout] @returns {Promise<{ peer: string, seconds: number }>} */
  tcp(host, bytes, timeout) {
    return this.probe("tcp", { host, bytes }, timeout);
  }

  /** Send datagrams at a fixed rate and count the ones that come back unchanged. @param {string} host @param {{ count: number, rate?: number, size?: number, sizes?: number }} options `sizes` lengths in turn, each 32 bytes more than the last, show the order on an encrypted wire @returns {Promise<{ sent: number, received: number, corrupted: number, duplicates: number, reordered: number, loss: number, seconds: number }>} */
  udp(host, options) {
    return this.probe("udp", { host, rate: 500, size: 300, ...options }, 60_000);
  }

  /** Ask one resolver. @param {string} host @returns {Promise<{ rcode: number, address: string } | null>} null without an answer */
  dns(host) {
    return this.probe("dns", { host });
  }

  /** Ask a DNS server `count` times with a pause before each question and return the answer times in ms, sorted. @param {string} host @param {{ count: number, pauseMs: number }} options @returns {Promise<number[]>} */
  dnsTimes(host, options) {
    return this.probe("dnsTimes", { host, ...options }, 120_000);
  }

  /** Echo requests through the tunnel, one every 100 ms. @param {string} host @param {number} [count] @param {string[]} [options] */
  async ping(host, count = 5, options = [], interval = 0.1) {
    // After the last request ping waits only two round trips. More requests give every counted one half a second to be answered.
    return parsePing((await this.run(["ping", "-n", "-c", String(count + 5), "-i", String(interval), "-W", "3", "-I", TUN, ...options, host], { timeout: 60_000, allowFailure: true })).output, count);
  }

  /** Echo requests through the tunnel until another process ends. @param {string} host @param {OwnedProcess} owner @param {number} interval in seconds */
  async pingUntil(host, owner, interval) {
    const ping = this.start(["ping", "-n", "-i", String(interval), "-W", "1", "-I", TUN, host]);
    await waitFor("the end of the observed process", () => owner.output.includes("finished") || owner.ended, { timeout: 90_000, needs: [] });
    ping.child.kill("SIGINT");
    await ping.waitForExit();
    const [, sent, received] = /^(\d+) packets transmitted, (\d+) received/m.exec(ping.output) ?? [];
    if (!sent) throw new Error(`unreadable ping output: ${ping.tail()}`);
    return { sent: Number(sent), loss: 1 - Number(received) / Number(sent) };
  }

  /** Whether one echo request gets an answer. @param {string} host @param {string[]} [options] */
  async reaches(host, options = []) {
    // Asks again right away within the same second, because the first packets of a new tunnel may be lost.
    return this.succeeds(["ping", "-n", "-c", "1", "-w", "1", "-i", "0.1", ...options, host]);
  }

  /** Start the test service on these addresses. @param {string[]} hosts @param {string} [dns] address in every DNS answer, enables DNS */
  async serve(hosts, dns) {
    const service = this.start([process.execPath, import.meta.path, "serve", JSON.stringify({ hosts, dns })]);
    await waitFor(`test service on ${this.name}`, () => service.output.includes("ready"), { needs: [service] });
  }

  /** @param {string} device @param {string} filter */
  async capture(device, filter) {
    const path = this.path(`capture-${this.#captures++}.pcap`);
    // The buffer is divided into slots of this capture size, and a frame of a device with offload has up to 64 KiB. This leaves room for 512 packets.
    const process = this.start(["tcpdump", "--immediate-mode", "-U", "-n", "-Z", "root", "-B", "32768", "-s", "65549", "-i", device, "-w", path, filter]);
    await waitFor(`capture on ${this.name}`, () => process.output.includes("listening on"), { needs: [process] });
    return new Capture(process, path);
  }

  /** Impair everything this node sends to the server. @param {string[]} netem parameters, none removes the impairment */
  async impair(...netem) {
    await this.run(["tc", "qdisc", "del", "dev", this.device, "root"], { allowFailure: true });
    if (netem.length > 0) await this.run(["tc", "qdisc", "add", "dev", this.device, "root", "netem", ...netem]);
  }

  /**
   * Lose tunnel packets of one sender in a fixed pattern when they arrive here. A queueing discipline at the sender
   * loses whole send batches and counts each as one packet, so it cannot tell how many datagrams were lost.
   * @param {string} sender @param {number} burst consecutive packets to lose @param {number} period out of this many
   */
  async lose(sender, burst, period) {
    const rule = ["nft", "add", "rule", "inet", "loss", "arrival", "ip", "saddr", sender, "udp", sender === SERVER_ADDRESS ? "sport" : "dport", String(PORT)];
    await this.run(["nft", "add", "table", "inet", "loss"]);
    await this.run(["nft", "add", "chain", "inet", "loss", "arrival", "{ type filter hook prerouting priority -300 ; }"]);
    await this.run([...rule, "counter"]);
    await this.run([...rule, "numgen", "inc", "mod", String(period), "<", String(burst), "counter", "drop"]);
  }

  /** End the loss and return the exact share of lost packets. */
  async endLoss() {
    const { output } = await this.run(["nft", "list", "chain", "inet", "loss", "arrival"]);
    await this.run(["nft", "delete", "table", "inet", "loss"]);
    return parseLossShare(output);
  }

  /** Addresses of the tunnel device, empty without one. Tentative ones cannot be used yet. */
  async tunnelAddresses() {
    const { code, output } = await this.run(["ip", "-json", "address", "show", "dev", TUN], { allowFailure: true });
    /** @type {{ scope: string, local: string, prefixlen: number, tentative?: boolean }[]} */
    const addresses = code === 0 ? JSON.parse(output)[0].addr_info : [];
    return addresses.filter(({ scope, tentative }) => scope === "global" && !tentative).map(({ local, prefixlen }) => `${local}/${prefixlen}`);
  }

  hasTunnel() {
    return this.succeeds(["ip", "link", "show", "dev", TUN]);
  }

  /** Rules of one product table, empty without it. @param {"quicfuscate_rt" | "quicfuscate_ks"} table */
  async rules(table) {
    return (await this.run(["nft", "-s", "list", "table", "inet", table], { allowFailure: true })).output;
  }

  /** Name server the system asks now. */
  async resolver() {
    return /^nameserver (\S+)$/m.exec((await this.run(["cat", "/etc/resolv.conf"])).output)?.[1] ?? "";
  }

  /**
   * Everything a client changes on its host, byte for byte. Without the link-local route of the wire itself, which the
   * kernel adds on its own a moment after the start.
   */
  async hostState() {
    const [ipv4, ipv6, dns] = await Promise.all([["ip", "route"], ["ip", "-6", "route"], ["cat", "/etc/resolv.conf"]].map((command) => this.run(command)));
    const ownWire = `fe80::/64 dev ${this.device} `;
    return { ipv4: ipv4.output, ipv6: ipv6.output.split("\n").filter((route) => !route.startsWith(ownWire)).join("\n"), dns: dns.output };
  }

  async forwarding() {
    return (await this.run(["sysctl", "-n", "net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding"])).output.trim().split("\n").join();
  }
}

/** @typedef {{ args?: string[], env?: Record<string, string>, tunnel?: boolean, listen?: string, program?: string }} ServerOptions */
/** @typedef {{ args?: string[], env?: Record<string, string>, doh?: string, remote?: string, tun?: string }} ClientOptions */
/** @typedef {Awaited<ReturnType<Network["startServer"]>>} TunnelServer */

/** The namespaces of one test. Use it through `withNetwork`. */
export class Network {
  /** @type {Node[]} */
  nodes = [];
  /** @type {{ node: Node, role: string, process: OwnedProcess }[]} */
  products = [];
  #directory = temporaryDirectory();
  #run = `q${randomBytes(3).toString("hex")}`;
  #links = 0;
  #sockets = 0;
  #forwarding = hostForwarding();

  constructor() {
    writeTlsIdentity(this.#directory.path);
  }

  /** @param {string} name */
  path(name) {
    return join(this.#directory.path, name);
  }

  /** @param {string} name */
  async addNode(name) {
    const directory = this.path(name);
    for (const part of ["run", "etc", "etc-work"]) mkdirSync(join(directory, part), { recursive: true });
    const holder = new OwnedProcess(["unshare", "--net", "--mount", "--propagation", "private", "sleep", "infinity"], { env: ENVIRONMENT });
    const node = new Node(name, directory, holder);
    this.nodes.push(node);
    await waitFor(`namespace of ${name}`, () => readFileSync(`/proc/${holder.child.pid}/comm`, "utf8").trim() === "sleep", { needs: [holder] });
    node.namespace = networkNamespace(holder.child.pid);
    if (!node.namespace || node.namespace === networkNamespace("self")) throw new Error(`${name} has no network namespace of its own`);
    await node.run(["mount", "--bind", node.path("run"), "/run"]);
    // The host's /sys lists the host's interfaces.
    await node.run(["mount", "-t", "sysfs", "sysfs", "/sys"]);
    node.write("etc/resolv.conf", `nameserver ${SERVER_ADDRESS}\n`);
    await node.run(["mount", "-t", "overlay", "overlay", "-o", `lowerdir=/etc,upperdir=${node.path("etc")},workdir=${node.path("etc-work")}`, "/etc"]);
    await node.run(["sysctl", "-q", "-w", "net.ipv4.ip_forward=0", "net.ipv6.conf.all.forwarding=0", "net.ipv6.conf.all.disable_ipv6=0", "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.default.rp_filter=0"]);
    await node.run(["ip", "link", "set", "dev", "lo", "up"]);
    return node;
  }

  /** The left node becomes host 1, the right one host 2. @param {Node} left @param {Node} right @param {Subnet} subnet @returns {Promise<string[]>} both devices */
  async link(left, right, subnet) {
    const plan = linkPlan(this.#run, this.#links++, subnet, right.holder.child.pid);
    for (const command of [plan.create, ...plan.leftUp]) await left.run(command);
    for (const command of plan.rightUp) await right.run(command);
    right.device = plan.right;
    // A virtual wire hands a packet to the queue of the CPU that sends. A sender that moves to another CPU would overtake
    // itself, which no cable does, so one CPU takes what arrives.
    for (const [node, device] of /** @type {[Node, string][]} */ ([[left, plan.left], [right, plan.right]])) {
      await node.run(["sh", "-c", `echo 1 > /sys/class/net/${device}/queues/rx-0/rps_cpus`]);
    }
    return [plan.left, plan.right];
  }

  /** @param {Node} node @param {Subnet} subnet */
  async defaultRoute(node, subnet) {
    await node.run(["ip", "route", "replace", "default", "via", `${subnet.v4}.1`]);
    await node.run(["ip", "-6", "route", "replace", "default", "via", `${subnet.v6}:1`]);
  }

  /** Clients, each on its own link to the server, and one internet host behind the server. @param {number} [count] */
  async standard(count = 1) {
    const [internet, server] = [await this.addNode("internet"), await this.addNode("server")];
    await this.link(internet, server, INTERNET);
    await this.defaultRoute(server, INTERNET);
    await server.run(["ip", "address", "add", `${SERVER_ADDRESS}/32`, "dev", "lo"]);
    /** @type {Node[]} */
    const clients = [];
    /** Devices of the server that lead to the clients. @type {string[]} */
    const gateways = [];
    for (let index = 1; index <= count; index++) {
      const client = await this.addNode(`client${index}`);
      gateways.push((await this.link(server, client, clientSubnet(index)))[0]);
      await this.defaultRoute(client, clientSubnet(index));
      clients.push(client);
    }
    return { internet, server, client: clients[0], clients, gateways };
  }

  /** Arguments of a server that owns the tunnel device. @param {string} [listen] @param {string} [tun] @param {string} [address] first three groups */
  serverArguments(listen = `${SERVER_ADDRESS}:${PORT}`, tun = TUN, address = TUNNEL.v4) {
    return [
      "server", "--listen", listen, "--cert", this.path("server.crt"), "--key", this.path("server.key"), "--no-drop-privileges",
      "--tun", "--tun-name", tun, "--tun-ip", `${address}.1`, "--tun-netmask", "255.255.255.0",
    ];
  }

  /** Start a server and wait until its admin socket answers. @param {Node} node @param {ServerOptions} [options] */
  async startServer(node, { args = [], env = {}, tunnel = true, listen, program = executable() } = {}) {
    const socketPath = node.path(`admin-${this.#sockets++}.sock`);
    const base = this.serverArguments(listen);
    const owned = node.start([
      program, "--telemetry", ...(tunnel ? [...base, "--tun-ip6", `${TUNNEL.v6}:1`, "--tun-prefix6", "64"] : base.slice(0, base.indexOf("--tun"))),
      "--admin-socket", socketPath, "--qkey-store", node.path("qkeys.json"), "--metrics-port", "9100", ...args,
    ], { QUICFUSCATE_METRICS_ADDR: "127.0.0.1:9898", ...env });
    this.products.push({ node, role: "server", process: owned });
    const issueQKey = async () => {
      const { success, message, data } = await adminSocket(socketPath, { cmd: "qkey" });
      if (!success || !data?.qkey) throw new Error(`no credential issued: ${message}`);
      return /** @type {string} */ (data.qkey);
    };
    await waitFor(`server on ${node.name}`, async () => (await adminSocket(socketPath, { cmd: "status" })).success, { timeout: 30_000, needs: [owned] });
    return {
      node, process: owned, issueQKey,
      metrics: async () => parseMetrics(await node.probe("http", { url: "http://127.0.0.1:9100/metrics" })),
      stop: () => stopCleanly(owned),
    };
  }

  /** Start a client without waiting for its tunnel. @param {Node} node @param {string} qkey @param {ClientOptions} [options] */
  startClient(node, qkey, { args = [], env = {}, doh, remote = `${SERVER_ADDRESS}:${PORT}`, tun = TUN } = {}) {
    const owned = node.start([
      executable(), "--telemetry", "client", "--remote", remote, "--qkey", qkey,
      "--ca-file", this.path("ca.crt"), "--verify-peer", "--no-utls", "--disable-fronting", ...(doh ? ["--doh-provider", doh] : ["--disable-doh"]),
      "--tun", "--tun-name", tun, ...args,
    ], { QUICFUSCATE_METRICS_ADDR: "127.0.0.1:9898", ...env });
    this.products.push({ node, role: "client", process: owned });
    return { node, process: owned, stop: () => stopCleanly(owned) };
  }

  /** Connect a client and wait until both address families carry traffic and the resolver is switched. @param {TunnelServer} server @param {Node} node @param {ClientOptions & { host?: number }} [options] `host` is the expected tunnel address, 2 for the first client */
  async connect(server, node, { host = 2, ...options } = {}) {
    const client = this.startClient(node, await server.issueQKey(), options);
    const needs = [client.process, server.process];
    await this.tunnelReady(node, [`${TUNNEL.v4}.${host}/24`, `${TUNNEL.v6}:${host.toString(16)}/64`], [`${TUNNEL.v4}.1`, `${TUNNEL.v6}:1`], needs);
    if (!options.args?.includes("--split-tunnel")) await waitFor(`resolver of ${node.name}`, async () => (await node.resolver()) !== SERVER_ADDRESS, { needs });
    return client;
  }

  /** @param {Node} node @param {string[]} expected addresses @param {string[]} peers @param {OwnedProcess[]} needs @param {number} [timeout] */
  async tunnelReady(node, expected, peers, needs, timeout = 30_000) {
    await waitFor(`tunnel addresses of ${node.name}`, async () => {
      const addresses = await node.tunnelAddresses();
      if (addresses.sort().join() !== [...expected].sort().join()) throw new Error(`addresses are ${addresses.join() || "missing"}`);
      return true;
    }, { timeout, needs });
    for (const peer of peers) await waitFor(`${peer} from ${node.name}`, () => node.reaches(peer, ["-I", TUN]), { timeout, needs });
  }

  /** The usual case: one server and one connected client. @param {{ server?: ServerOptions, client?: ClientOptions }} [options] */
  async tunnel(options = {}) {
    const nodes = await this.standard();
    const server = await this.startServer(nodes.server, options.server);
    return { ...nodes, vpn: server, connection: await this.connect(server, nodes.client, options.client) };
  }

  /** Internal errors that no successful test may leave in a log. */
  assertHealthy() {
    for (const { node, role, process: owned } of this.products) {
      const found = /^.*(?:panicked at|crypto failure|AEAD limit reached|Key update error|heartbeat timeout|InternalError|TUN packet send failed).*$/m.exec(owned.output);
      if (found) throw new Error(`${role} on ${node.name} reported: ${found[0]}`);
    }
  }

  report() {
    for (const { node, role, process: owned } of this.products) console.error(`---- ${role} on ${node.name} ----\n${redact(owned.tail())}`);
  }

  /** End everything this network started and prove that nothing is left. */
  async close() {
    try {
      for (const { processes, holder } of this.nodes) for (const owned of [...processes.reverse(), holder]) await owned[Symbol.asyncDispose]();
      await waitFor("empty test namespaces", () => {
        const namespaces = new Set(readdirSync("/proc").filter((name) => /^\d+$/.test(name)).map(networkNamespace));
        return this.nodes.every(({ namespace }) => !namespace || !namespaces.has(namespace));
      });
      /** @type {{ ifname: string }[]} */
      const links = JSON.parse((await execute(["ip", "-json", "link", "show"])).output);
      const left = links.filter(({ ifname }) => ifname.startsWith(this.#run)).map(({ ifname }) => ifname);
      if (left.length > 0) throw new Error(`test links left on the host: ${left.join()}`);
      if (hostForwarding() !== this.#forwarding) throw new Error("forwarding of the host changed during the test");
    } finally {
      this.#directory[Symbol.dispose]();
    }
  }
}

/** @param {OwnedProcess} owned */
async function stopCleanly(owned) {
  const code = await owned.stop();
  if (code !== 0) throw new Error(`product ended with ${code}\n${owned.tail()}`);
}

/**
 * Give the test its own network, then remove it. A failure shows the product logs without secrets.
 * @param {(network: Network) => Promise<void>} body
 * @param {{ faults?: boolean }} [options] `faults` allows internal errors in the logs because the test causes them
 */
export async function withNetwork(body, { faults = false } = {}) {
  const network = new Network();
  /** @type {unknown} */
  let failure;
  try {
    await body(network);
    if (!faults) network.assertHealthy();
  } catch (error) {
    failure = error;
    network.report();
  }
  try {
    await network.close();
  } catch (error) {
    if (failure) console.error(`cleanup failed too: ${redact(String(error))}`);
    else failure = error;
  }
  if (failure instanceof Error) {
    failure.message = redact(failure.message);
    if (failure.stack) failure.stack = redact(failure.stack);
  }
  if (failure) throw failure;
}

// ---- operations inside a namespace, each in its own process ----

/** Content of one datagram: its number, then bytes that depend on it. @param {number} sequence @param {number} size */
export function datagram(sequence, size) {
  const content = Buffer.alloc(size, createHash("sha256").update(String(sequence)).digest());
  content.writeUInt32BE(sequence);
  return content;
}

/** Query for the A record of leak-check.test. @param {number} id */
export const dnsQuery = (id) => Buffer.from([id >> 8, id & 255, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 10, ...Buffer.from("leak-check"), 4, ...Buffer.from("test"), 0, 0, 1, 0, 1]);

/** @param {Buffer} query @param {string} address */
export function dnsAnswer(query, address) {
  const answer = Buffer.concat([query, Buffer.from([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, ...address.split(".").map(Number)])]);
  answer.writeUInt16BE(0x8180, 2);
  answer.writeUInt16BE(1, 6);
  // Additional records of the query are not repeated in this answer.
  answer.writeUInt16BE(0, 10);
  return answer;
}

/** @param {Buffer} answer */
export const parseDnsAnswer = (answer) => ({ rcode: answer[3] & 15, address: answer.readUInt16BE(6) > 0 ? answer.subarray(-4).join(".") : "" });

const ANY = { 4: "0.0.0.0", 6: "::" };
/** @param {string} host @param {number} port @param {(data: Buffer) => void} receive */
const udpClient = (host, port, receive) => Bun.udpSocket({
  hostname: ANY[isIPv6(host) ? 6 : 4], connect: { hostname: host, port },
  socket: { data: (_socket, data) => receive(Buffer.from(data)), error() {} },
});

const PROBES = {
  /** Answers length-prefixed uploads with their digest, echoes datagrams and optionally answers DNS. @param {{ hosts: string[], dns?: string }} options */
  async serve({ hosts, dns }) {
    for (const host of hosts) {
      const server = createServer((socket) => {
        const hash = createHash("sha256");
        let head = Buffer.alloc(0);
        let received = 0;
        socket.on("error", () => {});
        socket.on("data", (/** @type {Buffer} */ chunk) => {
          let body = chunk;
          if (head.length < 4) {
            const joined = Buffer.concat([head, chunk]);
            [head, body] = [joined.subarray(0, 4), joined.subarray(4)];
            if (head.length < 4) return;
          }
          hash.update(body);
          received += body.length;
          if (received === head.readUInt32BE()) socket.end(`${JSON.stringify({ sha256: hash.digest("hex"), peer: socket.remoteAddress })}\n`);
        });
      });
      await new Promise((ready, fail) => server.once("error", fail).listen(SERVICE_PORT, host, () => ready(null)));
      await Bun.udpSocket({ hostname: host, port: SERVICE_PORT, socket: { data: (socket, data, port, address) => { socket.send(data, port, address); }, error() {} } });
      if (dns) await Bun.udpSocket({ hostname: host, port: 53, socket: { data: (socket, data, port, address) => { socket.send(dnsAnswer(Buffer.from(data), dns), port, address); }, error() {} } });
    }
    console.log("ready");
    await new Promise(() => {});
  },

  /** @param {{ host: string, bytes: number }} options */
  async tcp({ host, bytes }) {
    const content = randomBytes(bytes);
    const size = Buffer.alloc(4);
    size.writeUInt32BE(bytes);
    const started = performance.now();
    const text = await new Promise((done, fail) => {
      let answer = "";
      const socket = connect({ host, port: SERVICE_PORT }, () => socket.write(Buffer.concat([size, content])));
      socket.setEncoding("utf8").on("data", (chunk) => { answer += chunk; }).on("error", fail).on("close", () => done(answer));
    });
    const { sha256, peer } = JSON.parse(text);
    if (sha256 !== createHash("sha256").update(content).digest("hex")) throw new Error("upload arrived changed");
    return { peer, seconds: (performance.now() - started) / 1000 };
  },

  /** @param {{ host: string, count: number, rate: number, size: number, sizes?: number }} options */
  async udp({ host, count, rate, size, sizes = 1 }) {
    const content = (/** @type {number} */ sequence) => datagram(sequence, size + (sequence % sizes) * 32);
    /** @type {Set<number>} */
    const seen = new Set();
    let [corrupted, duplicates, reordered] = [0, 0, 0];
    const started = performance.now();
    let last = started;
    // Datagrams on the way or lost. A slow host delays them, and sending on regardless would only overflow its queues.
    let answered = 0;
    let newest = -1;
    const socket = await udpClient(host, SERVICE_PORT, (data) => {
      last = performance.now();
      const sequence = data.length < 4 ? count : data.readUInt32BE();
      if (sequence >= count || !data.equals(content(sequence))) corrupted++;
      else if (seen.has(sequence)) duplicates++;
      else {
        seen.add(sequence);
        if (sequence < newest) reordered++;
        newest = Math.max(newest, sequence);
      }
      answered = Math.max(answered, sequence + 1);
    });
    for (let sent = 0; sent < count; await Bun.sleep(1)) {
      const due = Math.min(count, Math.floor(((performance.now() - started) * rate) / 1000) + 1);
      // Nothing came back for a while, so what is missing counts as lost.
      if (sent - answered >= UDP_WINDOW && performance.now() - last > 100) [answered, last] = [sent, performance.now()];
      while (sent < Math.min(due, answered + UDP_WINDOW) && socket.send(content(sent))) sent++;
    }
    // Late repairs may still deliver something. One quiet second ends the measurement.
    const finished = performance.now();
    while (seen.size < count && performance.now() - Math.max(last, finished) < 1000) await Bun.sleep(5);
    return { sent: count, received: seen.size, corrupted, duplicates, reordered, loss: 1 - seen.size / count, seconds: (Math.max(last, finished) - started) / 1000 };
  },

  /** @param {{ host: string }} options */
  async dns({ host }) {
    const query = dnsQuery(0x5146);
    const answer = await new Promise((done) => {
      setTimeout(() => done(null), 6000);
      // A firewall may already refuse the send.
      udpClient(host, 53, done).then((socket) => socket.send(query)).catch(() => done(null));
    });
    return answer?.readUInt16BE() === 0x5146 ? parseDnsAnswer(answer) : null;
  },

  /** @param {{ host: string, count: number, pauseMs: number }} options */
  async dnsTimes({ host, count, pauseMs }) {
    /** @type {((id: number) => void) | null} */
    let answered = null;
    const socket = await udpClient(host, 53, (data) => answered?.(data.readUInt16BE()));
    const times = [];
    for (let id = 0; id < count; id++) {
      await Bun.sleep(pauseMs);
      const started = performance.now();
      const answer = new Promise((done, fail) => {
        answered = (received) => { if (received === id) done(null); };
        setTimeout(() => fail(new Error(`no answer to DNS question ${id}`)), 2000);
      });
      socket.send(dnsQuery(id));
      await answer;
      times.push(performance.now() - started);
    }
    return times.sort((left, right) => left - right);
  },

  /** @param {{ url: string }} options */
  async http({ url }) {
    const response = await fetch(url, { signal: AbortSignal.timeout(5000) });
    if (!response.ok) throw new Error(`${url}: HTTP ${response.status}`);
    return response.text();
  },

  /** Log in to the admin web interface and return the data of the last call. @param {{ origin: string, password: string, calls: [string, unknown?][] }} options */
  async admin({ origin, password, calls }) {
    const admin = new AdminClient(origin, password);
    await admin.login();
    let data = null;
    for (const [path, body] of calls) data = await admin.call(path, body);
    return data ?? null;
  },
};

// ---- command ----

/** @param {string[]} args test names such as `base`, none runs all */
export async function runTunnelTests(args) {
  const names = readdirSync(TESTS).filter((name) => name.endsWith(".test.js")).map((name) => name.replace(".test.js", "")).sort();
  const unknown = args.find((name) => !names.includes(name));
  if (unknown !== undefined) throw new UsageError(`unknown tunnel test: ${unknown}\nUsage: bun scripts/qf.js test tunnel [${names.join(" | ")}]...`);
  if (process.platform !== "linux" || process.getuid?.() !== 0) throw new CheckFailure(["UNAVAILABLE: tunnel tests need Linux and root for network namespaces"]);
  const missing = TOOLS.filter((tool) => !Bun.which(tool, { PATH: ENVIRONMENT.PATH }));
  if (missing.length > 0) throw new CheckFailure([`UNAVAILABLE: missing tools: ${missing.join(", ")}`]);
  if (!existsSync("/dev/net/tun")) throw new CheckFailure(["UNAVAILABLE: /dev/net/tun is missing"]);
  let binary = process.env.QF_BINARY;
  if (!binary) {
    await runHeavy(["cargo", "build", "--locked", "--profile", "tunnel", "--features", "wire-proof,engine-probe", "--bin", "quicfuscate", "--bin", "qf-aead-wire-proof", "--bin", "qf-e2e-desktop"]);
    binary = join(REPO_ROOT, "target/tunnel/quicfuscate");
  }
  const files = (args.length > 0 ? args : names).map((name) => join(TESTS, `${name}.test.js`));
  // Named tests are being worked on, so the first failure is all that matters. The whole suite shows every failure.
  // A repeated test looks for something that happens now and then, and then every result counts.
  const repeat = Number(process.env.QF_REPEAT ?? 1);
  if (!Number.isInteger(repeat) || repeat < 1) throw new UsageError("QF_REPEAT must be a positive number");
  const mode = repeat > 1 ? [`--rerun-each=${repeat}`] : args.length > 0 ? ["--bail"] : [];
  await runHeavy([process.execPath, "test", "--timeout", "150000", ...mode, ...files], { env: { QF_BINARY: binary } });
}

if (import.meta.main) {
  const [name, options] = process.argv.slice(2);
  const result = await PROBES[/** @type {keyof typeof PROBES} */ (name)](JSON.parse(options));
  console.log(JSON.stringify(result));
  process.exit(0);
}
