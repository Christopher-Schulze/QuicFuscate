import { expect, test } from "bun:test";
import { crc32, deflateSync } from "node:zlib";
import { changedLines, differingPixels, likeWebKit, readPng } from "./ui-parity.js";

test("a comparison names lines that are missing, new or repeated", () => {
  expect(changedLines(["a", "b"], ["a", "b"])).toEqual([]);
  expect(changedLines(["a", "b"], ["b", "c"])).toEqual(["- a", "+ c"]);
  expect(changedLines(["a"], ["a", "a"])).toEqual(["+ a"]);
});

test("a blur that only has its prefixed name also gets the standard one", () => {
  expect(likeWebKit(".a{-webkit-backdrop-filter:blur(4px);color:red}")).toBe(".a{backdrop-filter:blur(4px);-webkit-backdrop-filter:blur(4px);color:red}");
  const both = ".a{backdrop-filter:blur(4px);-webkit-backdrop-filter:blur(4px)}.b{color:red}";
  expect(likeWebKit(both)).toBe(both);
});

/** A 2 by 2 picture whose second row uses the given filter. @param {number} filter @param {number[]} second */
function png(filter, second) {
  const chunk = (/** @type {string} */ name, /** @type {Buffer} */ data) => {
    const body = Buffer.concat([Buffer.from(name), data]);
    const [length, sum] = [Buffer.alloc(4), Buffer.alloc(4)];
    length.writeUInt32BE(data.length);
    sum.writeUInt32BE(crc32(body));
    return Buffer.concat([length, body, sum]);
  };
  const header = Buffer.from([0, 0, 0, 2, 0, 0, 0, 2, 8, 2, 0, 0, 0]);
  const rows = Buffer.from([0, 10, 20, 30, 40, 50, 60, filter, ...second]);
  return Buffer.concat([Buffer.from("\x89PNG\r\n\x1a\n", "latin1"), chunk("IHDR", header), chunk("IDAT", deflateSync(rows)), chunk("IEND", Buffer.alloc(0))]);
}

test("every PNG row filter gives the same pixels", () => {
  const plain = [11, 22, 33, 44, 55, 66];
  const filtered = [plain, [11, 22, 33, 33, 33, 33], [1, 2, 3, 4, 5, 6], [6, 12, 18, 19, 19, 20], [1, 2, 3, 4, 5, 6]];
  for (const [filter, row] of filtered.entries()) expect([...readPng(png(filter, row)).pixels]).toEqual([10, 20, 30, 40, 50, 60, ...plain]);
  expect(differingPixels(png(0, plain), png(2, [1, 2, 3, 4, 5, 6]))).toBeNull();
  expect(differingPixels(png(0, plain), png(0, [11, 22, 33, 44, 55, 67]))).toEqual({ count: 1, area: "1,1 to 1,1" });
});
