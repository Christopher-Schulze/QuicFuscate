// What an observer of the link reads in the outer headers, for both data paths, both families and every persona.
import { expect, test } from "bun:test";
import { executable, SERVER_NAME } from "../../tooling/product.js";
import { clientSubnet, PORT, qkeyParts, TUN, TUNNEL, withNetwork } from "../../tooling/netns.js";

const LINK = clientSubnet(1);
/** Expected TTL or hop limit, and the DF flag of IPv4. @type {Record<string, [number, boolean]>} */
const PERSONAS = { windows: [128, true], macos: [64, true], linux: [64, true], android: [64, true], ios: [64, false] };

test.each(["v4", "v6"])("the outer header belongs to the persona over IP%s", (family) => withNetwork(async (net) => {
  const { server, client } = await net.standard();
  const host = family === "v4" ? `${LINK.v4}.1` : `[${LINK.v6}:1]`;
  const vpn = await net.startServer(server, { listen: `${host}:${PORT}` });
  const { id, token } = qkeyParts(await vpn.issueQKey());
  for (const [os, [ttl, df]] of Object.entries(PERSONAS)) {
    const config = client.write(`${os}.toml`, `[engine]
mode = "client"

[interface]
type = "tun"
tun_name = "${TUN}"

[stealth]
enable_doh = false
initial_browser = "${os === "ios" ? "safari" : "chrome"}"
initial_os = "${os}"

[circuit]
max_hops = 1

[[circuit.hops]]
label = "exit"
endpoint = "${host}:${PORT}"
sni = "${SERVER_NAME}"
verify_peer = true
ca_file = "${net.path("ca.crt")}"
qkey_id = "${id}"
qkey_token_ref = "env:QF_HOP"
role = "exit"
`);
    const link = await client.capture(client.device, `udp dst port ${PORT}`);
    const owned = client.start([executable(), "client", "--remote", `${host}:${PORT}`, "--config", config], { QF_HOP: token });
    net.products.push({ node: client, role: "client", process: owned });
    await net.tunnelReady(client, [`${TUNNEL.v4}.2/24`, `${TUNNEL.v6}:2/64`], [`${TUNNEL.v4}.1`], [owned, vpn.process]);
    expect((await client.ping(`${TUNNEL.v4}.1`, 20)).loss).toBe(0);
    await owned.stop();
    const packets = await link.stop();
    expect(packets.length).toBeGreaterThan(20);
    const trafficClass = (/** @type {Buffer} */ bytes) => (family === "v4" ? bytes[1] : ((bytes[0] & 15) << 4) | (bytes[1] >> 4));
    expect(packets.filter((packet) => packet.ttl !== ttl || trafficClass(packet.bytes) !== 0 || (family === "v4" && packet.df !== df))).toEqual([]);
    expect(new Set(packets.map(({ sourcePort }) => sourcePort)).size).toBe(1);
    // The kernel of this computer chooses the ID, whatever the persona is: one counter per connected socket.
    if (family === "v4") expect(new Set(packets.slice(1).map(({ id }, index) => (id - packets[index].id) & 0xffff))).toEqual(new Set([1]));
  }
}), 150_000);
