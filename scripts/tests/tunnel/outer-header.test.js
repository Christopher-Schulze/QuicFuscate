// What an observer of the link reads of a persona: the outer headers of every packet, and the first packets of the
// connection, which everybody can open.
import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { clientHello, joinHandshake, openInitials } from "../../tooling/capture-initial.js";
import { executable, SERVER_NAME } from "../../tooling/product.js";
import { directConfig } from "../../tooling/circuit.js";
import { clientSubnet, PORT, qkeyParts, TUNNEL, withNetwork } from "../../tooling/netns.js";

const LINK = clientSubnet(1);
/** Expected TTL or hop limit, the DF flag of IPv4 and a browser of that system. @type {Record<string, [number, boolean, string]>} */
const PERSONAS = { windows: [128, true, "chrome"], macos: [64, true, "safari"], linux: [64, true, "firefox"], android: [64, true, "chrome"], ios: [64, false, "safari"] };
/** What the browsers themselves send. @type {Record<string, Record<string, any>>} */
const FIXTURES = /** @type {any} */ (Bun.TOML.parse(readFileSync(new URL("../../../crates/qf-stealth/fixtures/transport_params.toml", import.meta.url), "utf8")));
/** Known differences: the provider has no ffdhe groups and no P-521, and the project offers no ChaCha20 over QUIC. */
const [MISSING_GROUPS, MISSING_SUITE] = [["0x0019", "0x0100", "0x0101"], "0x1303"];

test.each(["v4", "v6"])("the outer header belongs to the persona over IP%s", (family) => withNetwork(async (net) => {
  const { server, client } = await net.standard();
  const host = family === "v4" ? `${LINK.v4}.1` : `[${LINK.v6}:1]`;
  const vpn = await net.startServer(server, { listen: `${host}:${PORT}` });
  const { id, token } = qkeyParts(await vpn.issueQKey());
  for (const [os, [ttl, df, browser]] of Object.entries(PERSONAS)) {
    const config = directConfig(net, client, { host, id, browser, os });
    const link = await client.capture(client.device, `udp dst port ${PORT}`);
    const owned = client.start([executable(), "client", "--remote", `${host}:${PORT}`, "--config", config], { QF_HOP: token });
    net.products.push({ node: client, role: "client", process: owned });
    await net.tunnelReady(client, [`${TUNNEL.v4}.2/24`, `${TUNNEL.v6}:2/64`], [`${TUNNEL.v4}.1`], [owned, vpn.process]);
    expect((await client.ping(`${TUNNEL.v4}.1`, 20, [], 0.02)).loss).toBe(0);
    await owned.stop();
    const packets = await link.stop();
    expect(packets.length).toBeGreaterThan(20);
    const trafficClass = (/** @type {Buffer} */ bytes) => (family === "v4" ? bytes[1] : ((bytes[0] & 15) << 4) | (bytes[1] >> 4));
    expect(packets.filter((packet) => packet.ttl !== ttl || trafficClass(packet.bytes) !== 0 || (family === "v4" && packet.df !== df))).toEqual([]);
    expect(new Set(packets.map(({ sourcePort }) => sourcePort)).size).toBe(1);

    // Later packets have another connection ID, which no longer tells the keys.
    /** @type {[number, Buffer][]} */
    const parts = [];
    const sizes = [];
    /** @type {[number, number][]} own connection ID and the one for the server, in bytes */
    const ids = [];
    /** @type {string[]} */
    const frames = [];
    /** @type {number[]} */
    const numbers = [];
    /** @type {[number, number][][]} start and end of every piece, one list per packet */
    const pieces = [];
    let hello = null;
    for (const { payload } of packets) {
      const initials = openInitials(payload.subarray(8));
      sizes.push(payload.length - 8);
      ids.push(...initials.map(({ scid, dcid }) => /** @type {[number, number]} */ ([scid.length / 2, dcid.length / 2])));
      frames.push(...initials.flatMap((initial) => initial.frames));
      numbers.push(...initials.map(({ packetNumber }) => packetNumber));
      pieces.push(...initials.map((initial) => initial.crypto.map(([from, bytes]) => /** @type {[number, number]} */ ([from, from + bytes.length]))));
      parts.push(...initials.flatMap(({ crypto }) => crypto));
      hello = joinHandshake(parts);
      if (hello) break;
    }
    if (!hello) throw new Error("no complete ClientHello in the first packets");
    const [sent, real] = [clientHello(hello), FIXTURES[browser]];
    const { version_information: versions, grease, ...parameters } = sent.transport_parameters;
    const names = real.sends.filter((/** @type {string} */ name) => name !== "version_information");
    if (real.randomize_order) expect(Object.keys(parameters).sort()).toEqual([...names].sort());
    else {
      // Safari starts its cycle at a random parameter.
      const order = Object.keys(parameters);
      const start = real.rotated_params ? order.indexOf(names[0]) : 0;
      const cycle = order.slice(0, real.rotated_params ?? 0);
      expect([...cycle.slice(start), ...cycle.slice(0, start), ...order.slice(cycle.length)]).toEqual(names);
    }
    for (const name of names) if (typeof real[name] === "number") expect([name, parameters[name]]).toEqual([name, name === "max_udp_payload_size" ? expect.any(Number) : real[name]]);
    expect(grease !== undefined).toBe(real.grease_tp);
    const reserved = (String(versions).match(/.{8}/g) ?? []).slice(1).map((version) => /^(?:.a){4}$/.test(version));
    expect(reserved.filter(Boolean).length).toBe(1);
    if (real.reserved_version === "first") expect(reserved[0]).toBe(true);
    expect(sent.cipher_suites).toEqual(real.cipher_suites.filter((/** @type {string} */ suite) => suite !== MISSING_SUITE));
    expect(sent.key_share_groups).toEqual(browser === "safari" ? ["0x001d"] : ["0x11ec", "0x001d"]);
    expect(sent.supported_groups).toEqual(real.supported_groups.filter((/** @type {string} */ group) => !MISSING_GROUPS.includes(group)));
    expect(sent.alpn).toEqual(real.alpn);

    const [[own, forServer]] = ids;
    const [shortest, longest] = real.initial_destination_connection_id_len ?? [20, 20];
    expect(own).toBe(real.initial_source_connection_id_len ?? 20);
    expect(forServer).toBeGreaterThanOrEqual(shortest);
    expect(forServer).toBeLessThanOrEqual(longest);
    expect(new Set(sizes)).toEqual(new Set([real.initial_datagram_len ?? 1200]));
    expect(numbers).toEqual(numbers.map((_, index) => numbers[0] + index));
    if (real.random_first_packet_number) expect(numbers[0]).toBeGreaterThan(0);
    else expect(numbers[0]).toBe(0);
    const end = sent.length;
    if (real.initial_layout === "split-name") {
      const middle = (sent.server_name_at ?? 0) + (SERVER_NAME.length >> 1);
      // The first packet has the end and, behind it, the start, one of them with half of the name. The rest follows.
      const inFirst = end >> 1;
      const start = middle <= inFirst ? middle : inFirst - (end - middle);
      const last = end - (inFirst - start);
      expect(pieces).toEqual([[[last, end], [0, start]], [[start, last]]]);
      expect([start, last]).toContain(middle);
    } else if (real.initial_layout === "shuffled") {
      // The first packet has the start and the end in pieces, the second one what lies between them.
      const [first, second] = pieces.map((list) => list.sort(([left], [right]) => left - right));
      expect(pieces.length).toBe(2);
      expect([first[0][0], first.at(-1)?.[1]]).toEqual([0, end]);
      const start = second[0][0];
      expect(start).toBeGreaterThanOrEqual(55);
      expect(start).toBeLessThanOrEqual(86);
      expect(first.some(([from]) => from === second.at(-1)?.[1])).toBe(true);
      expect(frames.filter((frame) => frame === "ping").length).toBeGreaterThanOrEqual(4);
      expect(frames.filter((frame) => frame.startsWith("padding")).length).toBeGreaterThan(0);
    } else {
      expect(pieces).toEqual([[[0, end]]]);
    }
    // The kernel of this computer chooses the ID, whatever the persona is: one counter per connected socket.
    if (family === "v4") expect(new Set(packets.slice(1).map(({ id }, index) => (id - packets[index].id) & 0xffff))).toEqual(new Set([1]));
  }
}), 150_000);
