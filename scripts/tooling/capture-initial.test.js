import { expect, test } from "bun:test";
import { createCipheriv } from "node:crypto";
import { captureInitial, clientHello, joinHandshake, openInitials, readTlsRecords, transportParameters } from "./capture-initial.js";

/** Client keys of RFC 9001, appendix A.1, for the destination connection ID 8394c8f03e515708. */
const [DCID, KEY, IV, HP] = ["8394c8f03e515708", "1f369613dd76d5467730efcbe3b1a22d", "fa044b2f42a3fd3b46fb255c", "9f50449e04a0e810283a1e9933adedd2"].map((hex) => Buffer.from(hex, "hex"));

/** A protected Initial with packet number 2, built only from the keys of the RFC. @param {Buffer} frames */
function protect(frames) {
  const length = Buffer.alloc(2);
  length.writeUInt16BE(0x4000 | (4 + frames.length + 16));
  const header = Buffer.concat([Buffer.from("c300000001", "hex"), Buffer.from([DCID.length]), DCID, Buffer.from([0, 0]), length, Buffer.from([0, 0, 0, 2])]);
  const nonce = Buffer.from(IV);
  nonce[11] ^= 2;
  const seal = createCipheriv("aes-128-gcm", KEY, nonce).setAAD(header);
  const sealed = Buffer.concat([seal.update(frames), seal.final(), seal.getAuthTag()]);
  const mask = createCipheriv("aes-128-ecb", HP, null).update(sealed.subarray(0, 16));
  header[0] ^= mask[0] & 15;
  for (let index = 0; index < 4; index++) header[header.length - 4 + index] ^= mask[index + 1];
  return Buffer.concat([header, sealed]);
}

test("opens an Initial of the standard, also behind another one, and no changed one", () => {
  // A ping, a part of the handshake at offset 2 and padding.
  const packet = protect(Buffer.concat([Buffer.from([1, 6, 2, 3, 7, 8, 9]), Buffer.alloc(40)]));
  const [first, second] = openInitials(Buffer.concat([packet, packet]));
  expect(first).toMatchObject({ version: "v1", dcid: DCID.toString("hex"), scid: "", packetNumber: 2, crypto: [[2, Buffer.from([7, 8, 9])]], frames: ["ping", "crypto 2+3", "padding 40"] });
  expect(second).toEqual(first);
  packet[60] ^= 1;
  expect(() => openInitials(packet)).toThrow();
  expect(openInitials(Buffer.from("4012345678", "hex"))).toEqual([]);
});

test("reads a handshake from the records of a TCP stream, however they are cut", () => {
  const message = Buffer.from([1, 0, 0, 4, 10, 11, 12, 13]);
  const record = (/** @type {Buffer} */ bytes) => Buffer.concat([Buffer.from([22, 3, 1, 0, bytes.length]), bytes]);
  const stream = Buffer.concat([record(message.subarray(0, 3)), record(message.subarray(3))]);
  expect(readTlsRecords(stream)).toEqual(message);
  for (let length = 0; length < stream.length; length++) expect(readTlsRecords(stream.subarray(0, length))).toBeNull();
  expect(() => readTlsRecords(Buffer.from("GET / HTTP/1.1"))).toThrow("no TLS handshake");
});

test("joins a handshake in any order and waits for missing parts", () => {
  const message = Buffer.from([1, 0, 0, 4, 10, 11, 12, 13]);
  const parts = /** @type {[number, Buffer][]} */ ([[5, message.subarray(5)], [0, message.subarray(0, 3)], [2, message.subarray(2, 6)]]);
  expect(joinHandshake(parts)).toEqual(message);
  expect(joinHandshake(parts.slice(0, 2))).toBeNull();
  expect(joinHandshake(parts.slice(1))).toBeNull();
});

test("names transport parameters in the order of the wire and recognizes reserved ones exactly", () => {
  const block = Buffer.from("010480007530" + "040481800000" + "c0000000ff02de1a0243e8" + "1d00" + "0f03aabbcc" + "c2c57623f7c576e004f5b2a3f7", "hex");
  const found = transportParameters(block);
  expect(Object.keys(found)).toEqual(["max_idle_timeout", "initial_max_data", "min_ack_delay", "reset_stream_at", "initial_source_connection_id", expect.any(String)]);
  expect(found).toMatchObject({ max_idle_timeout: 30000, initial_max_data: 25165824, min_ack_delay: 1000, reset_stream_at: "", initial_source_connection_id: "aabbcc" });
  expect(() => transportParameters(Buffer.from("0104800075300104", "hex"))).toThrow(/truncated/);
  expect(() => transportParameters(Buffer.from("010101010101", "hex"))).toThrow(/twice/);
  // 31 * 2^53 + 27 is reserved, its neighbor is not. Ordinary numbers could not tell them apart.
  const reserved = 31n * 2n ** 53n + 27n;
  const encode = (/** @type {bigint} */ id) => Buffer.concat([Buffer.from((id | (3n << 62n)).toString(16), "hex"), Buffer.from([0])]);
  expect(Object.keys(transportParameters(encode(reserved)))).toEqual(["grease"]);
  expect(Object.keys(transportParameters(encode(reserved + 1n)))).toEqual([`0x${(reserved + 1n).toString(16)}`]);
});

test("reads what fingerprints compare in a ClientHello", () => {
  const field = (/** @type {number} */ size, /** @type {Buffer} */ value) => { const length = Buffer.alloc(size); length.writeUIntBE(value.length, 0, size); return Buffer.concat([length, value]); };
  const extension = (/** @type {string} */ id, /** @type {Buffer} */ value) => Buffer.concat([Buffer.from(id, "hex"), field(2, value)]);
  const hex = (/** @type {string} */ text) => Buffer.from(text, "hex");
  const extensions = Buffer.concat([extension("2a2a", hex("")), extension("0000", field(2, Buffer.concat([hex("00"), field(2, Buffer.from("host.example"))]))), extension("000a", field(2, hex("11ec001d"))), extension("0010", field(2, field(1, Buffer.from("h3")))), extension("0033", field(2, Buffer.concat([hex("001d"), field(2, hex("aabb"))]))), extension("000d", field(2, hex("04030804"))), extension("0039", hex("08024064")), extension("fe0d", hex("00"))]);
  const body = Buffer.concat([hex("0303"), Buffer.alloc(32), field(1, hex("")), field(2, hex("5a5a13011303")), field(1, hex("00")), field(2, extensions)]);
  expect(clientHello(Buffer.concat([hex("01"), field(3, body)]))).toEqual({
    length: body.length + 4, server_name_at: Buffer.concat([hex("01"), field(3, body)]).indexOf("host.example"), cipher_suites: ["grease", "0x1301", "0x1303"], supported_groups: ["0x11ec", "0x001d"], key_share_groups: ["0x001d"], alpn: ["h3"],
    signature_algorithms: ["0x0403", "0x0804"], extension_order: ["grease", "0x0000", "0x000a", "0x0010", "0x0033", "0x000d", "0x0039", "0xfe0d"], ech: true, transport_parameters: { initial_max_streams_bidi: 100 },
  });
  expect(() => clientHello(Buffer.concat([hex("02"), field(3, body)]))).toThrow(/no ClientHello/);
});

test("names the browsers it knows", async () => {
  await expect(captureInitial("lynx")).rejects.toThrow("capture <firefox | safari-stack | chrome>");
});
