import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { httpProbe, waitForTargets } from "../src/wait.js";
import { freePort, startServer, type TestServer } from "./helpers/server.js";

let srv: TestServer;

beforeAll(async () => {
  srv = await startServer();
});

afterAll(async () => {
  await srv.close();
});

/** Fake clock: sleep advances time instantly. */
function fakeTime() {
  let t = 0;
  return {
    now: () => t,
    sleep: (ms: number) => {
      t += ms;
      return Promise.resolve();
    },
  };
}

describe("httpProbe", () => {
  it("is true for any HTTP answer, including 404 and 500", async () => {
    expect(await httpProbe(`${srv.base}/good`, 1000)).toBe(true);
    expect(await httpProbe(`${srv.base}/missing`, 1000)).toBe(true);
    expect(await httpProbe(`${srv.base}/broken`, 1000)).toBe(true);
  });

  it("does not follow redirects", async () => {
    expect(await httpProbe(`${srv.base}/to-good`, 1000)).toBe(true);
  });

  it("is false when nothing listens", async () => {
    expect(await httpProbe(`http://127.0.0.1:${String(await freePort())}/`, 1000)).toBe(false);
  });
});

describe("waitForTargets", () => {
  it("returns at once when everything answers", async () => {
    const time = fakeTime();
    const down = await waitForTargets(["a", "b"], {
      timeoutMs: 10_000,
      probe: () => Promise.resolve(true),
      ...time,
    });
    expect(down).toEqual([]);
    expect(time.now()).toBe(0);
  });

  it("keeps polling until a slow server comes up", async () => {
    const time = fakeTime();
    const calls: string[] = [];
    const down = await waitForTargets(["web", "api"], {
      timeoutMs: 10_000,
      intervalMs: 500,
      probe: (url) => {
        calls.push(url);
        return Promise.resolve(url === "api" || time.now() >= 1_500);
      },
      ...time,
    });
    expect(down).toEqual([]);
    // "api" answered on the first round and is not probed again.
    expect(calls.filter((c) => c === "api")).toHaveLength(1);
    expect(calls.filter((c) => c === "web")).toHaveLength(4);
  });

  it("gives up at the deadline and names what never answered", async () => {
    const time = fakeTime();
    const down = await waitForTargets(["web", "api"], {
      timeoutMs: 2_000,
      probe: (url) => Promise.resolve(url === "api"),
      ...time,
    });
    expect(down).toEqual(["web"]);
    expect(time.now()).toBe(2_000);
  });

  it("works against a real local server", async () => {
    expect(await waitForTargets([`${srv.base}/good`], { timeoutMs: 2_000 })).toEqual([]);
  });

  it("validates its options", async () => {
    await expect(waitForTargets(["a"], { timeoutMs: -1 })).rejects.toThrow(RangeError);
    await expect(waitForTargets(["a"], { timeoutMs: 1, intervalMs: 0 })).rejects.toThrow(
      RangeError,
    );
  });
});
