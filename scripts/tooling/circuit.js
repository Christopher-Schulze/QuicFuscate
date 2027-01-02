// Servers in a row and the client configuration that sends its traffic through all of them.
import { PORT, qkeyParts, TUN, TUNNEL } from "./netns.js";
import { SERVER_NAME } from "./product.js";

/** Links from the client to the exit. On each one the server side is host 2. */
export const CIRCUIT_LINKS = [41, 42, 43].map((part) => ({ v4: `10.${part}.0`, v6: `2001:db8:${part}:` }));
/** Links of a second circuit that has nothing in common with the first. */
export const ALTERNATE_LINKS = [51, 52].map((part) => ({ v4: `10.${part}.0`, v6: `2001:db8:${part}:` }));
/** The exit inside of the tunnel. */
export const CIRCUIT_EXIT = { v4: `${TUNNEL.v4}.1`, v6: `${TUNNEL.v6}:1` };

/**
 * Settings for a network without name service. The engine asks for the ECH key of its first hop, and this address
 * refuses at once. The real service would be silence here, which delays every dial by 4 s.
 */
export const NO_RESOLVER = `enable_doh = false
doh_provider = "https://127.0.0.1:1/dns-query"`;

/** Permission to pass traffic on to exactly one neighbor. @param {import("./netns.js").Subnet} next */
export const relayTo = (next) => ({
  QUICFUSCATE_MASQUE_RELAY_ENABLED: "1",
  QUICFUSCATE_MASQUE_RELAY_ALLOW_NON_GLOBAL_TARGETS: "1",
  QUICFUSCATE_MASQUE_RELAY_ALLOWED_HOSTS: `${next.v4}.2`,
  QUICFUSCATE_MASQUE_RELAY_ALLOWED_CIDRS: `${next.v4}.0/24`,
  QUICFUSCATE_MASQUE_RELAY_ALLOWED_PORTS: String(PORT),
});

/**
 * Client configuration of a circuit over these servers, and the login tokens it refers to.
 * @param {import("./netns.js").Network} net @param {import("./netns.js").Node} client
 * @param {import("./netns.js").TunnelServer[]} servers @param {string} [exitName] name that the certificate of the exit must have
 * @param {import("./netns.js").TunnelServer[]} [alternate] servers on `ALTERNATE_LINKS` that stand by
 */
export async function circuit(net, client, servers, exitName = SERVER_NAME, alternate = []) {
  /** @type {Record<string, string>} */
  const tokens = {};
  let hops = "";
  const all = [...servers.map((server, index) => ({ server, link: CIRCUIT_LINKS[index], table: "circuit" })),
    ...alternate.map((server, index) => ({ server, link: ALTERNATE_LINKS[index], table: "alternate_circuit" }))];
  for (const [index, { server, link, table }] of all.entries()) {
    const { id, token } = qkeyParts(await server.issueQKey());
    const isExit = server === servers.at(-1) || server === alternate.at(-1);
    tokens[`QF_HOP_${index}`] = token;
    if (server === alternate[0]) hops += `
[alternate_circuit]
max_hops = ${alternate.length}
max_parallel_circuits = 2
allow_single_hop_fallback = false
`;
    hops += `
[[${table}.hops]]
label = "${server.node.name}"
endpoint = "${link.v4}.2:${PORT}"
sni = "${isExit ? exitName : SERVER_NAME}"
verify_peer = true
ca_file = "${net.path("ca.crt")}"
qkey_id = "${id}"
qkey_token_ref = "env:QF_HOP_${index}"
role = "${isExit ? "exit" : "relay"}"
connect_timeout_ms = 30000
`;
  }
  const config = client.write("circuit.toml", `[engine]
mode = "client"

[interface]
type = "tun"
tun_name = "${TUN}"
dns_servers = ["${CIRCUIT_EXIT.v4}"]

[stealth]
${NO_RESOLVER}

[security]
kill_switch = true

[circuit]
max_hops = ${servers.length}
max_parallel_circuits = 2
allow_single_hop_fallback = false
${hops}`);
  return { config, tokens };
}

/**
 * Engine configuration of one server with a browser persona. Its login token is expected in QF_HOP.
 * @param {import("./netns.js").Network} net @param {import("./netns.js").Node} client
 * @param {{ host: string, id: string, browser: string, os: string }} options `id` is the one of the QKey
 */
export const directConfig = (net, client, { host, id, browser, os }) => client.write(`${browser}-${os}.toml`, `[engine]
mode = "client"

[interface]
type = "tun"
tun_name = "${TUN}"

[stealth]
${NO_RESOLVER}
initial_browser = "${browser}"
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
