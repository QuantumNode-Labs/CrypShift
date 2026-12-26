"use strict";

const fs = require("node:fs");
const path = require("node:path");

function loadNativeAddon() {
  const platformTag = `${process.platform}-${process.arch}`;
  const candidates = [
    process.env.CRYPSHIFT_NODE_BINARY,
    path.join(__dirname, "prebuilds", `crypshift.${platformTag}.node`),
    path.join(__dirname, `crypshift.${platformTag}.node`),
    path.join(__dirname, "crypshift.node"),
    path.join(__dirname, "..", "..", "target", "release", "libcrypshift_node.so"),
    path.join(__dirname, "..", "..", "target", "debug", "libcrypshift_node.so"),
    path.join(__dirname, "..", "..", "target", "release", "libcrypshift_node.dylib"),
    path.join(__dirname, "..", "..", "target", "debug", "libcrypshift_node.dylib"),
    path.join(__dirname, "..", "..", "target", "release", "crypshift_node.dll"),
    path.join(__dirname, "..", "..", "target", "debug", "crypshift_node.dll"),
  ].filter(Boolean);

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      if (candidate.endsWith(".node")) {
        return require(candidate);
      }
      const mod = { exports: {} };
      process.dlopen(mod, candidate);
      return mod.exports;
    }
  }
  throw new Error(
    "Unable to locate native CrypShift Node addon. Build it with: cargo build -p crypshift-node"
  );
}

module.exports = loadNativeAddon();
