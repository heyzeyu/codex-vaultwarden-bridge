import { describe, expect, it } from "vitest";

import { buildServer } from "../src/server.js";

describe("MCP server", () => {
  it("builds without reading secrets", () => {
    const server = buildServer({
    });

    expect(server).toBeTruthy();
  });
});
