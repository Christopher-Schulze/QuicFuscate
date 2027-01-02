import { expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { asSent, datagram, decodePacket, dnsAnswer, dnsQuery, linkPlan, parseDnsAnswer, parseLossShare, parsePing, qkeyParts, readPcap, redact, runTunnelTests } from "./netns.js";

/** First packet of a TCP connection as Linux sends it, with valid checksums. */
const SYN = Buffer.from("4500003c1c4640004006" + "923e" + "0a000102c6336401" + "9c401b5800000001" + "00000000a002faf0" + "bb7f0000" + "020405b40402080a00000001000000000103030a", "hex");
/** Echo request over IPv6. */
const ECHO6 = Buffer.from("6000000000083a40" + "fd000000000000000000000000000002" + "fd000000000000000000000000000001" + "80008437000100" + "01", "hex");

/** @param {Buffer} bytes */
function sum(bytes) {
  let total = 0;
  for (let at = 0; at < bytes.length; at += 2) total += bytes.readUInt16BE(at);
  while (total > 0xffff) total = (total & 0xffff) + (total >>> 16);
  return ~total & 0xffff;
}
/** Set correct checksums, so the fixtures stay readable. @param {Buffer} packet */
function sealed(packet) {
  const copy = Buffer.from(packet);
  const v4 = copy[0] >> 4 === 4;
  const [start, checksum] = v4 ? [20, 36] : [40, 42];
  copy.writeUInt16BE(0, checksum);
  if (v4) {
    copy.writeUInt16BE(0, 10);
    copy.writeUInt16BE(sum(copy.subarray(0, 20)), 10);
  }
  const pseudo = Buffer.concat([copy.subarray(v4 ? 12 : 8, start), Buffer.from([0, copy[v4 ? 9 : 6], 0, copy.length - start])]);
  copy.writeUInt16BE(sum(Buffer.concat([pseudo, copy.subarray(start)])), checksum);
  return copy;
}

/** @param {number} linkType @param {Buffer[]} frames */
function pcap(linkType, frames) {
  const header = Buffer.alloc(24);
  header.writeUInt32LE(0xa1b2c3d4);
  header.writeUInt32LE(linkType, 20);
  return Buffer.concat([header, ...frames.flatMap((frame, index) => {
    const record = Buffer.alloc(16);
    record.writeUInt32LE(100 + index);
    record.writeUInt32LE(500_000, 4);
    record.writeUInt32LE(frame.length, 8);
    record.writeUInt32LE(frame.length, 12);
    return [record, frame];
  })]);
}
/** @param {number} type @param {Buffer} packet */
const ethernet = (type, packet) => Buffer.concat([Buffer.alloc(12), Buffer.from([type >> 8, type & 255]), packet]);

test("decodes the header values that the persona tests compare", () => {
  const packet = decodePacket(sealed(SYN));
  expect(packet).toMatchObject({
    version: 4, source: "10.0.1.2", destination: "198.51.100.1", protocol: 6, ttl: 64, df: true, id: 0x1c46, fragmented: false,
    sourcePort: 40000, destinationPort: 7000, headerValid: true, payloadValid: true,
  });
  expect(packet.tcp).toEqual({ flags: 2, window: 64240, names: ["mss", "sok", "ts", "nop", "ws"], mss: 1460, scale: 10 });
  expect(decodePacket(sealed(ECHO6))).toMatchObject({ version: 6, source: "fd00::2", destination: "fd00::1", protocol: 58, ttl: 64, payloadValid: true });
});

test("detects a changed header, changed content and impossible lengths", () => {
  const [header, content] = [sealed(SYN), sealed(SYN)];
  header[8] = 128;
  content[34] ^= 1;
  expect(decodePacket(header)).toMatchObject({ ttl: 128, headerValid: false, payloadValid: true });
  expect(decodePacket(content)).toMatchObject({ headerValid: true, payloadValid: false });
  expect(() => decodePacket(sealed(SYN).subarray(0, 50))).toThrow("invalid IP length");
  expect(() => decodePacket(Buffer.alloc(20))).toThrow("not an IP packet");
});

test("takes the frames of a device with offload apart, and nothing else", () => {
  const at = (/** @type {Buffer} */ bytes) => ({ ...decodePacket(bytes), time: 1 });
  /** Packet of the connection of SYN with 20 bytes of TCP header. @param {number} id @param {number} offset @param {Buffer} data @param {number} flags */
  const packet = (id, offset, data, flags) => {
    const bytes = Buffer.concat([SYN.subarray(0, 40), data]);
    bytes.writeUInt16BE(bytes.length, 2);
    bytes.writeUInt16BE(id, 4);
    bytes.writeUInt32BE(1 + offset, 24);
    bytes[32] = 0x50;
    bytes[33] = flags;
    bytes.writeUInt16BE(0, 10);
    bytes.writeUInt16BE(sum(bytes.subarray(0, 20)), 10);
    const pseudo = Buffer.concat([bytes.subarray(12, 20), Buffer.from([0, 6, (bytes.length - 20) >> 8, (bytes.length - 20) & 255])]);
    bytes.writeUInt16BE(0, 36);
    const open = Buffer.from(bytes);
    open.writeUInt16BE(~sum(pseudo) & 0xffff, 36);
    bytes.writeUInt16BE(sum(Buffer.concat([pseudo, bytes.subarray(20)])), 36);
    return { sealed: at(bytes), open: at(open) };
  };
  const data = Buffer.from(Array.from({ length: 3000 }, (_, index) => index % 251));
  const first = at(sealed(SYN));
  const parts = [packet(0xffff, 0, data.subarray(0, 1460), 0x10), packet(0, 1460, data.subarray(1460, 2920), 0x10), packet(1, 2920, data.subarray(2920), 0x19)];
  const wire = [first, ...parts.map((part) => part.sealed)];
  expect(wire.every((part) => part.payloadValid && part.headerValid)).toBe(true);
  expect(asSent([first, packet(0xffff, 0, data, 0x19).open])).toEqual(wire);
  expect(asSent(wire)).toEqual(wire);
  const damaged = at(Buffer.from(parts[0].sealed.bytes).fill(0, 50, 60));
  expect(asSent([first, damaged])).toEqual([first, damaged]);
  expect(() => asSent([parts[0].open])).toThrow("lacks the start");
});

test("reads captures of links and tunnel devices", () => {
  const packet = sealed(SYN);
  // Short frames are padded on the link, and ARP is not an IP packet.
  const link = readPcap(pcap(1, [ethernet(0x0800, Buffer.concat([packet, Buffer.alloc(6)])), ethernet(0x0806, Buffer.alloc(46)), ethernet(0x86dd, sealed(ECHO6))]));
  expect(link.map(({ version, length, time }) => [version, length, time])).toEqual([[4, 60, 100.5], [6, 48, 102.5]]);
  expect(readPcap(pcap(101, [packet]))[0].bytes.equals(packet)).toBe(true);
  expect(readPcap(pcap(1, []))).toEqual([]);
});

test("a truncated capture is an error unless it is still growing", () => {
  const file = pcap(101, [sealed(SYN), sealed(SYN)]);
  for (const cut of [1, 65]) {
    expect(() => readPcap(file.subarray(0, -cut))).toThrow("truncated");
    expect(readPcap(file.subarray(0, -cut), { growing: true })).toHaveLength(1);
  }
  expect(() => readPcap(Buffer.alloc(10))).toThrow("not a little-endian pcap");
  expect(readPcap(Buffer.alloc(10), { growing: true })).toEqual([]);
  expect(() => readPcap(pcap(147, []))).toThrow("link type 147");
});

test("reads ping and loss statistics", () => {
  /** @param {number} sequence @param {number} [time] */
  const answer = (sequence, time = 0.41) => `64 bytes from 10.0.1.1: icmp_seq=${sequence} ttl=64 time=${time} ms`;
  // The duplicate and the request that was only sent to keep ping waiting do not count.
  const output = [answer(1, 0.2), answer(3), `${answer(3, 9)} (DUP!)`, answer(4), "", "4 packets transmitted, 3 received, +1 duplicates, 25% packet loss, time 305ms"].join("\n");
  expect(parsePing(output, 3)).toEqual({ sent: 3, received: 2, loss: expect.closeTo(1 / 3), medianMs: 0.41, p99Ms: 0.41 });
  expect(parsePing("From 10.0.1.2 icmp_seq=1 Destination Host Unreachable\n\n2 packets transmitted, 0 received, +1 errors, 100% packet loss", 1).loss).toBe(1);
  expect(() => parsePing("ping: connect: Network is unreachable", 1)).toThrow("unreadable");
  expect(parseLossShare("ip saddr 10.10.1.2 counter packets 110 bytes 9\n numgen inc mod 11 < 1 counter packets 10 bytes 3 drop")).toBe(10 / 110);
  expect(() => parseLossShare("counter packets 0 bytes 0\n counter packets 0 bytes 0 drop")).toThrow("no packets");
});

test("plans a link without creating anything in the host namespace", () => {
  const plan = linkPlan("qabc", 2, { v4: "10.10.1", v6: "2001:db8:1:" }, 4711);
  expect(plan.create).toEqual(["ip", "link", "add", "qabc2a", "type", "veth", "peer", "name", "qabc2b", "netns", "4711"]);
  expect(plan.leftUp[0]).toEqual(["ip", "address", "add", "10.10.1.1/24", "dev", "qabc2a"]);
  expect(plan.rightUp[1]).toEqual(["ip", "-6", "address", "add", "2001:db8:1::2/64", "dev", "qabc2b", "nodad"]);
  expect(plan.rightUp.at(-1)).toEqual(["ip", "link", "set", "dev", "qabc2b", "up"]);
});

test("splits a credential and hides it in logs", () => {
  const token = "ab".repeat(32);
  const qkey = `QKey-${Buffer.from(JSON.stringify({ remote: "10.10.1.1:4433", token })).toString("base64url")}`;
  expect(qkeyParts(qkey)).toEqual({ id: createHash("sha256").update(qkey).digest("hex").slice(0, 12), token, remote: "10.10.1.1:4433" });
  const shown = redact(`--qkey ${qkey} token ${token} {"password":"secret"} mtu 1280`);
  expect(shown).toBe('--qkey QKey-<redacted> token <redacted> {"password":"<redacted>"} mtu 1280');
});

test("test traffic is reproducible and differs per datagram", () => {
  expect(datagram(7, 300)).toHaveLength(300);
  expect(datagram(7, 300).readUInt32BE()).toBe(7);
  expect(datagram(7, 300).equals(datagram(7, 300))).toBe(true);
  expect(datagram(7, 300).subarray(4).equals(datagram(8, 300).subarray(4))).toBe(false);
});

test("builds and reads DNS messages", () => {
  const query = dnsQuery(0x5146);
  expect(query.toString("latin1")).toContain("leak-check");
  const answer = dnsAnswer(query, "192.0.2.53");
  expect(answer.readUInt16BE()).toBe(0x5146);
  expect(parseDnsAnswer(answer)).toEqual({ rcode: 0, address: "192.0.2.53" });
  const failure = Buffer.from(query);
  failure[3] = 0x82;
  expect(parseDnsAnswer(failure)).toEqual({ rcode: 2, address: "" });
});

test("rejects an unknown test before any work", async () => {
  await expect(runTunnelTests(["bas"])).rejects.toThrow(/unknown tunnel test: bas[^]*base \| blocked-udp \| circuit-rotation \| clients/);
});

test.skipIf(process.platform === "linux")("names the missing platform (Linux runs the tests instead)", async () => {
  await expect(runTunnelTests([])).rejects.toThrow("UNAVAILABLE");
});
