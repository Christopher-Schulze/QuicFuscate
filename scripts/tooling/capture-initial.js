// What an installed browser sends first: over QUIC its Initial packets, opened with the keys that everybody can compute, over
// TCP its ClientHello, which is not encrypted.
// The browser runs without a window, with an empty profile, and is given one address: a listener on this computer.
import { createCipheriv, createDecipheriv, createHash, createHmac } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CheckFailure, UsageError } from "./errors.js";

/** Salt and labels of RFC 9001 and RFC 9369 by version. @type {Record<number, { name: string, salt: string, label: string, initial: number }>} */
const VERSIONS = {
  0x00000001: { name: "v1", salt: "38762cf7f55934b34d179ae6a4c80cadccbb7f0a", label: "quic", initial: 0 },
  0x6b3343cf: { name: "v2", salt: "0dede3def700a6db819381be6e269dcbf9bd2ed9", label: "quicv2", initial: 1 },
};

/** Reads numbers and fields in order and never behind the end. */
class Reader {
  /** @param {Buffer} bytes */
  constructor(bytes) { this.bytes = bytes; this.at = 0; }
  get left() { return this.bytes.length - this.at; }
  /** @param {number} length */
  take(length) {
    if (length < 0 || length > this.left) throw new CheckFailure([`truncated: ${length} bytes at ${this.at} of ${this.bytes.length}`]);
    this.at += length;
    return this.bytes.subarray(this.at - length, this.at);
  }
  /** @param {number} length */
  number(length) { return this.take(length).readUIntBE(0, length); }
  /** Exact, because reserved identifiers use all 62 bits. */
  bigint() {
    const first = this.bytes[this.at] ?? 0;
    const bytes = Buffer.from(this.take(1 << (first >> 6)));
    bytes[0] &= 0x3f;
    return bytes.reduce((value, byte) => value * 256n + BigInt(byte), 0n);
  }
  varint() { return Number(this.bigint()); }
}

/** @param {Buffer} secret @param {string} label @param {number} length */
function expand(secret, label, length) {
  const name = Buffer.from(`tls13 ${label}`);
  const info = Buffer.concat([Buffer.from([length >> 8, length & 255, name.length]), name, Buffer.from([0, 1])]);
  return createHmac("sha256", secret).update(info).digest().subarray(0, length);
}

/**
 * Open all Initial packets of a client datagram.
 * @param {Buffer} datagram
 * @returns {{ version: string, dcid: string, scid: string, packetNumber: number, size: number, crypto: [number, Buffer][], frames: string[] }[]}
 */
export function openInitials(datagram) {
  const packets = [];
  const reader = new Reader(datagram);
  while (reader.left > 0 && (reader.bytes[reader.at] & 0xc0) === 0xc0) {
    const start = reader.at;
    const first = reader.number(1);
    const version = VERSIONS[reader.number(4)];
    if (!version || ((first >> 4) & 3) !== version.initial) break;
    const [dcid, scid] = [reader.take(reader.number(1)), reader.take(reader.number(1))];
    reader.take(reader.varint());
    const length = reader.varint();
    const header = reader.at - start;
    const packet = Buffer.from(reader.bytes.subarray(start, reader.at + length));
    reader.take(length);
    const secret = expand(createHmac("sha256", Buffer.from(version.salt, "hex")).update(dcid).digest(), "client in", 32);
    const [key, iv, hp] = [expand(secret, `${version.label} key`, 16), expand(secret, `${version.label} iv`, 12), expand(secret, `${version.label} hp`, 16)];
    const mask = createCipheriv("aes-128-ecb", hp, null).update(packet.subarray(header + 4, header + 20));
    packet[0] ^= mask[0] & 0x0f;
    const numberLength = (packet[0] & 3) + 1;
    for (let index = 0; index < numberLength; index++) packet[header + index] ^= mask[index + 1];
    const packetNumber = packet.readUIntBE(header, numberLength);
    const nonce = Buffer.from(iv);
    nonce.writeUInt32BE((nonce.readUInt32BE(8) ^ packetNumber) >>> 0, 8);
    const open = createDecipheriv("aes-128-gcm", key, nonce).setAAD(packet.subarray(0, header + numberLength)).setAuthTag(packet.subarray(-16));
    const payload = new Reader(Buffer.concat([open.update(packet.subarray(header + numberLength, -16)), open.final()]));
    /** @type {[number, Buffer][]} */
    const crypto = [];
    /** @type {string[]} */
    const frames = [];
    while (payload.left > 0) {
      const type = payload.varint();
      const name = ({ 0: "padding", 1: "ping", 6: "crypto" })[type];
      if (!name) throw new CheckFailure([`frame ${type} in a first packet`]);
      if (name === "crypto") {
        const [offset, bytes] = [payload.varint(), payload.take(payload.varint())];
        crypto.push([offset, bytes]);
        frames.push(`crypto ${offset}+${bytes.length}`);
      } else if (name === "padding" && frames.at(-1)?.startsWith(name)) {
        frames.push(`${name} ${Number(frames.pop()?.split(" ")[1]) + 1}`);
      } else {
        frames.push(name === "padding" ? `${name} 1` : name);
      }
    }
    packets.push({ version: version.name, dcid: dcid.toString("hex"), scid: scid.toString("hex"), packetNumber, size: datagram.length, crypto, frames });
  }
  return packets;
}

/** Joins what arrived of the handshake, or nothing while a part is missing. @param {[number, Buffer][]} parts @returns {Buffer | null} */
export function joinHandshake(parts) {
  let joined = Buffer.alloc(0);
  for (const [offset, bytes] of parts.toSorted(([left], [right]) => left - right)) {
    if (offset > joined.length) return null;
    joined = Buffer.concat([joined, bytes.subarray(Math.min(bytes.length, joined.length - offset))]);
  }
  return joined.length >= 4 && joined.length >= 4 + joined.readUIntBE(1, 3) ? joined : null;
}

/** The first handshake message of a TLS connection over TCP, or nothing while a part is missing. @param {Buffer} stream @returns {Buffer | null} */
export function readTlsRecords(stream) {
  const reader = new Reader(stream);
  let joined = Buffer.alloc(0);
  while (reader.left >= 5) {
    const type = reader.number(1);
    if (type !== 22 || reader.number(1) !== 3) throw new CheckFailure([`a first record of type ${type} is no TLS handshake`]);
    reader.take(1);
    const length = reader.number(2);
    if (length > reader.left) return null;
    joined = Buffer.concat([joined, reader.take(length)]);
    const hello = joinHandshake([[0, joined]]);
    if (hello) return hello;
  }
  return null;
}

/** Names of RFC 9000 and its extensions. @type {Record<number, string>} */
const PARAMETERS = {
  0x00: "original_destination_connection_id", 0x01: "max_idle_timeout", 0x03: "max_udp_payload_size", 0x04: "initial_max_data",
  0x05: "initial_max_stream_data_bidi_local", 0x06: "initial_max_stream_data_bidi_remote", 0x07: "initial_max_stream_data_uni",
  0x08: "initial_max_streams_bidi", 0x09: "initial_max_streams_uni", 0x0a: "ack_delay_exponent", 0x0b: "max_ack_delay",
  0x0c: "disable_active_migration", 0x0e: "active_connection_id_limit", 0x0f: "initial_source_connection_id", 0x11: "version_information",
  0x1d: "reset_stream_at", 0x20: "max_datagram_frame_size", 0xff02de1a: "min_ack_delay", 0xff04de1b: "min_ack_delay_07", 0x2ab2: "grease_quic_bit", 0x3128: "google_connection_options", 0xff080808: "apple_ff080808", 0x4752: "google_version",
};
/** Parameters whose value is no single number. */
const OPAQUE = new Set(["initial_source_connection_id", "version_information", "google_connection_options", "google_version", "disable_active_migration", "grease_quic_bit", "reset_stream_at"]);
const hex = (/** @type {number} */ value) => `0x${value.toString(16).padStart(4, "0")}`;
const isGrease = (/** @type {number} */ value) => (value & 0x0f0f) === 0x0a0a && value >> 8 === (value & 255);

/** @param {Buffer} bytes @returns {Record<string, number | string>} in the order of the wire */
export function transportParameters(bytes) {
  /** @type {Record<string, number | string>} */
  const found = {};
  const reader = new Reader(bytes);
  while (reader.left > 0) {
    const id = reader.bigint();
    const value = reader.take(reader.varint());
    const known = PARAMETERS[Number(id)];
    const isReserved = !known && id % 31n === 27n;
    const name = known ?? (isReserved ? "grease" : `0x${id.toString(16)}`);
    if (name in found) throw new CheckFailure([`transport parameter ${name} appears twice`]);
    const number = new Reader(Buffer.from(value));
    const isNumber = !OPAQUE.has(name) && !isReserved && value.length > 0 && 1 << (value[0] >> 6) === value.length;
    found[name] = isNumber ? number.varint() : value.toString("hex");
  }
  return found;
}

/** The fields of a ClientHello that fingerprints compare. @param {Buffer} handshake */
export function clientHello(handshake) {
  const reader = new Reader(handshake);
  if (reader.number(1) !== 1) throw new CheckFailure(["the first handshake message is no ClientHello"]);
  const body = new Reader(reader.take(reader.number(3)));
  body.take(34);
  body.take(body.number(1));
  const numbers = (/** @type {Buffer} */ bytes) => Array.from({ length: bytes.length >> 1 }, (_, index) => bytes.readUInt16BE(index * 2));
  const names = (/** @type {number[]} */ values) => values.map((value) => (isGrease(value) ? "grease" : hex(value)));
  const cipherSuites = names(numbers(body.take(body.number(2))));
  body.take(body.number(1));
  const extensions = new Reader(body.take(body.number(2)));
  /** @type {number[]} */
  const order = [];
  /** Where the host name starts, counted in the whole message. @type {number | null} */
  let nameAt = null;
  /** @type {Map<number, Buffer>} */
  const values = new Map();
  while (extensions.left > 0) {
    const id = extensions.number(2);
    order.push(id);
    values.set(id, extensions.take(extensions.number(2)));
    // The value has a length of the list, a type and a length of the name before the name.
    if (id === 0) nameAt = 4 + body.at - extensions.bytes.length + extensions.at - (values.get(id)?.length ?? 0) + 5;
  }
  const list = (/** @type {number} */ id, /** @type {number} */ prefix) => names(numbers((values.get(id) ?? Buffer.alloc(prefix)).subarray(prefix)));
  const shares = new Reader((values.get(0x33) ?? Buffer.alloc(2)).subarray(2));
  const keyShares = [];
  while (shares.left > 0) {
    keyShares.push(shares.number(2));
    shares.take(shares.number(2));
  }
  const alpn = new Reader((values.get(0x10) ?? Buffer.alloc(2)).subarray(2));
  const protocols = [];
  while (alpn.left > 0) protocols.push(alpn.take(alpn.number(1)).toString());
  return {
    length: handshake.length, server_name_at: nameAt, cipher_suites: cipherSuites, supported_groups: list(0x0a, 2), key_share_groups: names(keyShares), alpn: protocols,
    signature_algorithms: list(0x0d, 2), extension_order: names(order), ech: values.has(0xfe0d),
    transport_parameters: transportParameters(values.get(0x39) ?? Buffer.alloc(0)),
  };
}

/** Asks for one address with the network stack of the system, which Safari uses as well. */
const SYSTEM_STACK_REQUEST = `ObjC.import("Cocoa");
function run([address, quic]) {
  const request = $.NSMutableURLRequest.requestWithURL($.NSURL.URLWithString(address));
  request.assumesHTTP3Capable = quic === "true";
  const session = $.NSURLSession.sessionWithConfiguration($.NSURLSessionConfiguration.ephemeralSessionConfiguration);
  session.dataTaskWithRequest(request).resume;
  $.NSRunLoop.mainRunLoop.runUntilDate($.NSDate.dateWithTimeIntervalSinceNow(20));
}
`;

/** @typedef {{ application: string, version?: string[], launch: (profile: string, port: number, quic: boolean) => string[] }} Browser */
/** @type {Record<string, Browser>} */
const BROWSERS = {
  firefox: {
    application: "/Applications/Firefox.app/Contents/MacOS/firefox",
    launch(profile, port, quic) {
      // Nothing but the one address: no update, no telemetry, no start page, no captive portal check.
      const silent = ["app.update.enabled", "app.normandy.enabled", "toolkit.telemetry.enabled", "datareporting.healthreport.uploadEnabled", "datareporting.policy.dataSubmissionEnabled", "network.captive-portal-service.enabled", "network.connectivity-service.enabled", "browser.safebrowsing.malware.enabled", "browser.safebrowsing.phishing.enabled", "extensions.update.enabled", "browser.region.update.enabled"];
      const settings = [...silent.map((name) => [name, false]), ["services.settings.server", "data:,"], ["network.http.http3.enable", quic], ...(quic ? [["network.http.http3.alt-svc-mapping-for-testing", `localhost;h3=:${port}`]] : []), ["browser.shell.checkDefaultBrowser", false]];
      writeFileSync(join(profile, "user.js"), settings.map(([name, value]) => `user_pref(${JSON.stringify(name)}, ${JSON.stringify(value)});\n`).join(""));
      return ["--headless", "--no-remote", "--profile", profile, `https://localhost:${port}/`];
    },
  },
  // Safari itself cannot run without a window and with settings of its own. This is its stack, not its own request.
  "safari-stack": {
    application: "/usr/bin/osascript",
    version: ["/bin/sh", "-c", "echo Safari $(defaults read /Applications/Safari.app/Contents/Info CFBundleShortVersionString), URLSession of macOS $(sw_vers -productVersion)"],
    launch(profile, port, quic) {
      const program = join(profile, "request.js");
      writeFileSync(program, SYSTEM_STACK_REQUEST);
      return ["-l", "JavaScript", program, `https://localhost:${port}/`, String(quic)];
    },
  },
  chrome: {
    application: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    launch: (profile, port, quic) => ["--headless=new", `--user-data-dir=${profile}`, "--no-first-run", "--no-default-browser-check", "--disable-background-networking", "--disable-component-update", "--disable-sync", "--use-mock-keychain", "--host-resolver-rules=MAP localhost 127.0.0.1", quic ? `--origin-to-force-quic-on=localhost:${port}` : "--disable-quic", `https://localhost:${port}/`],
  },
};

/** @param {string} name */
async function installedBrowser(name) {
  const browser = BROWSERS[name];
  if (!browser) throw new UsageError(`Usage: bun scripts/qf.js capture <${Object.keys(BROWSERS).join(" | ")}> [tcp]`);
  if (!(await Bun.file(browser.application).exists())) throw new CheckFailure([`UNAVAILABLE: ${browser.application} is not installed`]);
  const { stdout } = Bun.spawnSync(browser.version ?? [browser.application, "--version"]);
  return { browser, origin: { browser: stdout.toString().trim(), os: `${process.platform} ${process.arch}`, captured_at: new Date().toISOString().slice(0, 10) } };
}

/**
 * Run the browser until `answer` is there, for at most `timeout` ms.
 * @template T @param {string} name @param {Browser} browser @param {number} port @param {boolean} quic @param {PromiseWithResolvers<T>} answer @param {number} timeout
 */
async function runBrowser(name, browser, port, quic, answer, timeout) {
  const profile = mkdtempSync(join(tmpdir(), "qf-browser-"));
  const child = Bun.spawn([browser.application, ...browser.launch(profile, port, quic)], { stdio: ["ignore", "ignore", "ignore"] });
  const timer = setTimeout(() => answer.reject(new CheckFailure([`${name} sent no complete ClientHello within ${timeout} ms`])), timeout);
  try {
    return await answer.promise;
  } finally {
    clearTimeout(timer);
    child.kill();
    await child.exited;
    rmSync(profile, { recursive: true, force: true });
  }
}

/** The first ClientHello over TCP. @param {string} name @param {number} [timeout] in ms */
export async function captureTcp(name, timeout = 30_000) {
  const { browser, origin } = await installedBrowser(name);
  /** @type {PromiseWithResolvers<Buffer>} */
  const answer = Promise.withResolvers();
  /** What arrived of each connection. A browser may open several at once. @type {WeakMap<object, Buffer>} */
  const streams = new WeakMap();
  const listener = Bun.listen({
    hostname: "127.0.0.1", port: 0,
    socket: {
      data(socket, bytes) {
        try {
          const stream = Buffer.concat([streams.get(socket) ?? Buffer.alloc(0), bytes]);
          streams.set(socket, stream);
          const hello = readTlsRecords(stream);
          if (hello) answer.resolve(hello);
        } catch (error) {
          answer.reject(error);
        }
      },
    },
  });
  try {
    const hello = await runBrowser(name, browser, listener.port, false, answer, timeout);
    const { transport_parameters: _, ...fields } = clientHello(hello);
    return { ...origin, sha256: createHash("sha256").update(hello).digest("hex"), ...fields };
  } finally {
    listener.stop(true);
  }
}

/**
 * The first ClientHello over QUIC.
 * @param {string} name @param {number} [timeout] in ms
 */
export async function captureInitial(name, timeout = 30_000) {
  const { browser, origin } = await installedBrowser(name);
  /** @type {Map<string, { packets: ReturnType<typeof openInitials>, hash: string }>} */
  const connections = new Map();
  /** @type {PromiseWithResolvers<{ hello: Buffer, packets: ReturnType<typeof openInitials>, hash: string }>} */
  const complete = Promise.withResolvers();
  const listener = await Bun.udpSocket({
    hostname: "127.0.0.1", port: 0,
    socket: {
      data(_, datagram) {
        try {
          for (const packet of openInitials(Buffer.from(datagram))) {
            const connection = connections.get(packet.dcid) ?? { packets: [], hash: "" };
            connection.packets.push(packet);
            connection.hash = createHash("sha256").update(connection.hash).update(datagram).digest("hex");
            connections.set(packet.dcid, connection);
            const hello = joinHandshake(connection.packets.flatMap(({ crypto }) => crypto));
            if (hello) complete.resolve({ hello, ...connection });
          }
        } catch (error) {
          complete.reject(error);
        }
      },
    },
  });
  try {
    const { hello, packets, hash } = await runBrowser(name, browser, listener.port, true, complete, timeout);
    return {
      ...origin, sha256: hash,
      quic_version: packets[0].version, dcid_length: packets[0].dcid.length / 2, scid_length: packets[0].scid.length / 2,
      datagrams: packets.map(({ size, packetNumber, frames }) => ({ size, packet_number: packetNumber, frames: frames.join(", ") })),
      ...clientHello(hello),
    };
  } finally {
    listener.close();
  }
}

/** Print what a browser sends first, as evidence for the persona fixtures. @param {string[]} args */
export async function runCapture(args) {
  const [name = "", over] = args;
  const isUsable = args.length === 1 || (args.length === 2 && over === "tcp");
  console.log(JSON.stringify(await (over ? captureTcp : captureInitial)(isUsable ? name : ""), null, 2));
}
