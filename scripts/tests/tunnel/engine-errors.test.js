// Every failure names its cause, so that somebody in front of the application knows what to do.
import { expect, test } from "bun:test";
import { executable, waitFor } from "../../tooling/product.js";
import { TUNNEL, withNetwork } from "../../tooling/netns.js";

const DEVICE = "quicfuse0";

test("the engine tells why it did not connect or lost its connection", () => withNetwork(async (net) => {
  const { server, client } = await net.standard();
  const before = await client.hostState();
  /** @param {string} qkey @param {Record<string, string>} [env] @param {string[]} [prefix] */
  const connect = (qkey, env = {}, prefix = []) => client.start([...prefix, executable("qf-e2e-desktop"), "--qkey", qkey, "--hold-ms", "45000"], { QF_E2E_CA_FILE: net.path("ca.crt"), ...env });
  /** @param {ReturnType<typeof connect>} engine @param {string} cause */
  const endsWith = async (engine, cause) => {
    await engine.waitForExit(60_000);
    expect(engine.output).toContain(cause);
    expect(await client.hostState()).toEqual(before);
  };
  const vpn = await net.startServer(server, { args: ["--qkey-ttl-secs", "12"] });
  const qkey = await vpn.issueQKey();
  await endsWith(connect(qkey, { QF_E2E_CA_FILE: "" }), "invalid peer certificate: UnknownIssuer");
  const unprivileged = ["setpriv", "--inh-caps=-net_admin", "--bounding-set=-net_admin"];
  await endsWith(connect(qkey, {}, unprivileged), "TUN error: ");
  await endsWith(connect(qkey), "lost RemoteClosed, state Running, message Peer application closed: code=0 reason=qkey_expired");
  // A server does not tell strangers that it knows their key, or it would give itself away.
  await endsWith(connect(qkey), "No answer from the server: timed out");

  const other = await vpn.issueQKey();
  const connected = connect(other);
  net.products.push({ node: client, role: "engine", process: connected });
  await waitFor("the tunnel", () => client.reaches(`${TUNNEL.v4}.1`, ["-I", DEVICE]), { timeout: 30_000, needs: [connected] });
  await vpn.stop();
  await endsWith(connected, "lost RemoteClosed, state Running, message Peer application closed: ");
  await endsWith(connect(other), "No answer from the server: Connection refused");
}), 400_000);
