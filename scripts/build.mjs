#!/usr/bin/env node
import { build } from "esbuild";

await build({
  entryPoints: ["src/server.ts", "src/connect.ts"],
  outdir: "mcp",
  outExtension: { ".js": ".mjs" },
  bundle: true,
  platform: "node",
  format: "esm",
  target: "node20",
  sourcemap: false,
  banner: {
    js: "#!/usr/bin/env node"
  }
});
