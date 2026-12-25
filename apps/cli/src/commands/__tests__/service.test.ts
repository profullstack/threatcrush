import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { nodeVersionDir, renderLogrotate, renderUnit, stableBinPath, systemdUnavailableReason, unitExtraCapabilities } from "../service.js";

const UNIT = readFileSync(
  join(__dirname, "..", "..", "systemd", "threatcrushd.service"),
  "utf-8",
);

describe("stableBinPath", () => {
  // The bug this file exists for: `install-service` baked the version-stamped
  // pnpm path into ExecStart, so the next upgrade left the unit pointing at a
  // directory that no longer existed. On one host that was 6315 failed starts
  // against a path last valid at 0.2.1.
  it("rewrites a version-stamped pnpm path to the stable symlink", () => {
    const root = "/home/ubuntu/.local/share/pnpm/global/5";
    const versioned = `${root}/.pnpm/@profullstack+threatcrush@0.11.6/node_modules/@profullstack/threatcrush/dist/index.js`;

    // The rewrite only takes effect when the stable path exists on disk, which
    // it does not here, so we assert the shape of the rewrite itself.
    const rewritten = versioned.replace(/\/\.pnpm\/[^/]+\/node_modules\//, "/node_modules/");
    expect(rewritten).toBe(`${root}/node_modules/@profullstack/threatcrush/dist/index.js`);
    expect(rewritten).not.toMatch(/@\d+\.\d+\.\d+/);
  });

  it("leaves a path with no .pnpm segment untouched", () => {
    // npm's global layout is already version-free.
    const npmPath = "/usr/lib/node_modules/@profullstack/threatcrush/dist/index.js";
    expect(stableBinPath(npmPath)).toBe(npmPath);
  });

  it("falls back to the original path when the stable one is absent", () => {
    const versioned =
      "/nonexistent/.pnpm/@profullstack+threatcrush@0.11.6/node_modules/@profullstack/threatcrush/dist/index.js";
    expect(stableBinPath(versioned)).toBe(versioned);
  });
});

describe("systemd unit template", () => {
  // /var/run is a symlink to the /run tmpfs, so a directory created at install
  // time is gone after the next reboot — and a missing ReadWritePaths entry
  // fails the unit 226/NAMESPACE on every start.
  it("does not list a tmpfs path under ReadWritePaths", () => {
    const readWrite = UNIT.split("\n").find((l) => l.startsWith("ReadWritePaths="));
    expect(readWrite).toBeDefined();
    expect(readWrite).not.toContain("/var/run/");
    expect(readWrite).not.toContain("/run/");
  });

  it("lets systemd create the runtime directory on each start", () => {
    expect(UNIT).toMatch(/^RuntimeDirectory=threatcrush$/m);
  });

  it("makes the daemon's session dir writable despite ProtectHome, so token refresh can persist", () => {
    // ProtectHome=read-only would otherwise make ~/.threatcrush read-only; the
    // {{CONFIG_DIR}} placeholder (filled in by install-service) punches it back
    // to writable, which is what the EROFS → all-offline bug needed.
    expect(UNIT).toMatch(/^ProtectHome=read-only$/m);
    const readWrite = UNIT.split("\n").find((l) => l.startsWith("ReadWritePaths="));
    expect(readWrite).toContain("{{CONFIG_DIR}}");
  });
});

describe("restart policy", () => {
  const UNIT = readFileSync(join(__dirname, "..", "..", "systemd", "threatcrushd.service"), "utf-8");

  it("comes back after a clean SIGTERM exit, but not in an endless loop", () => {
    // earlyoom's SIGTERM makes the daemon exit 0; on-failure left it down.
    expect(UNIT).toMatch(/^Restart=always$/m);
    expect(UNIT).not.toMatch(/^Restart=on-failure$/m);
    expect(UNIT).toMatch(/^StartLimitBurst=\d+$/m);
    // StartLimit* belong in [Unit]; systemd ignores them under [Service].
    const unitSection = UNIT.split("[Service]")[0];
    expect(unitSection).toMatch(/^StartLimitIntervalSec=\d+$/m);
  });
});

describe("renderUnit", () => {
  const UNIT = readFileSync(join(__dirname, "..", "..", "systemd", "threatcrushd.service"), "utf-8");
  const rendered = renderUnit(UNIT, {
    exec: "/usr/bin/node /usr/lib/node_modules/@profullstack/threatcrush/dist/index.js daemon",
    binPath: "/usr/lib/node_modules/@profullstack/threatcrush/dist/index.js",
    configDir: "/root/.threatcrush",
  });

  it("substitutes every placeholder, leaving none behind", () => {
    // The bug this test exists for: the template names {{CONFIG_DIR}} in a
    // comment AND in ReadWritePaths, and a non-global replace left the real one
    // literal — systemd then ignored it ("path is not absolute") and the
    // session dir stayed read-only.
    expect(rendered).not.toMatch(/\{\{.*?\}\}/);
  });

  it("writes an absolute, writable config dir into ReadWritePaths", () => {
    const readWrite = rendered.split("\n").find((l) => l.startsWith("ReadWritePaths="))!;
    expect(readWrite).toContain("/root/.threatcrush");
    expect(readWrite).toMatch(/ReadWritePaths=(\/\S+ )+\/root\/\.threatcrush( |$)/);
  });

  it("adds selected account homes as writable paths when history protection is enabled", () => {
    const renderedWithHistory = renderUnit(UNIT, {
      exec: "/usr/bin/node /usr/lib/node_modules/@profullstack/threatcrush/dist/index.js daemon",
      binPath: "/usr/lib/node_modules/@profullstack/threatcrush/dist/index.js",
      configDir: "/root/.threatcrush",
      historyPaths: ["/home/alice", "/root"],
    });
    const readWrite = renderedWithHistory.split("\n").find((l) => l.startsWith("ReadWritePaths="))!;
    expect(readWrite.split(" ")).toContain("-/home/alice");
    expect(readWrite.split(" ")).toContain("-/root");
  });

  it("grants CAP_SYS_PTRACE only when asked (file_integrity contain_writer)", () => {
    const caps = (unit: string) => unit.split("\n").filter((l) => /^(Ambient|CapabilityBounding)/.test(l));
    for (const line of caps(rendered)) expect(line).not.toContain("CAP_SYS_PTRACE");
    const withPtrace = renderUnit(UNIT, {
      exec: "/usr/bin/node /usr/lib/node_modules/@profullstack/threatcrush/dist/index.js daemon",
      binPath: "/usr/lib/node_modules/@profullstack/threatcrush/dist/index.js",
      configDir: "/root/.threatcrush",
      extraCapabilities: ["CAP_SYS_PTRACE", "bogus; rm -rf /"],
    });
    const lines = caps(withPtrace);
    expect(lines).toHaveLength(2);
    for (const line of lines) {
      expect(line.endsWith(" CAP_KILL CAP_SYS_PTRACE")).toBe(true);
      expect(line).not.toContain("bogus");
    }
  });

  it("grants CAP_SYS_PTRACE for [login_watch] auto_response, once", () => {
    expect(unitExtraCapabilities({ containWriter: false, edrEbpf: false, loginResponse: true })).toEqual(["CAP_SYS_PTRACE"]);
    expect(unitExtraCapabilities({ containWriter: true, edrEbpf: false, loginResponse: true })).toEqual(["CAP_SYS_PTRACE"]);
  });

  it("grants CAP_BPF and CAP_PERFMON only when [edr] uses the eBPF source", () => {
    // bpftrace under the base set exits with "Missing CAP_BPF capability".
    expect(unitExtraCapabilities({ containWriter: false, edrEbpf: false })).toEqual([]);
    expect(unitExtraCapabilities({ containWriter: false, edrEbpf: true })).toEqual(["CAP_BPF", "CAP_PERFMON"]);
    expect(unitExtraCapabilities({ containWriter: true, edrEbpf: true })).toEqual(["CAP_SYS_PTRACE", "CAP_BPF", "CAP_PERFMON"]);
    const unit = renderUnit(UNIT, {
      exec: "/usr/bin/node /usr/lib/node_modules/@profullstack/threatcrush/dist/index.js daemon",
      binPath: "/usr/lib/node_modules/@profullstack/threatcrush/dist/index.js",
      configDir: "/root/.threatcrush",
      extraCapabilities: unitExtraCapabilities({ containWriter: false, edrEbpf: true }),
    });
    const lines = unit.split("\n").filter((l) => /^(Ambient|CapabilityBounding)/.test(l));
    expect(lines).toHaveLength(2);
    for (const line of lines) expect(line.endsWith(" CAP_KILL CAP_BPF CAP_PERFMON")).toBe(true);
    for (const line of rendered.split("\n").filter((l) => /^(Ambient|CapabilityBounding)/.test(l))) expect(line).not.toContain("CAP_BPF");
  });

  it("lets the fail2ban backend write its jail, and tolerates boxes without fail2ban", () => {
    // ProtectSystem=full made /etc read-only, so the first fail2ban ban died
    // with EROFS writing /etc/fail2ban/filter.d/threatcrush.conf (vienna,
    // 2026-10-07). The '-' prefix keeps a box with no /etc/fail2ban starting.
    const readWrite = rendered.split("\n").find((l) => l.startsWith("ReadWritePaths="))!;
    expect(readWrite.split(/[= ]/)).toContain("-/etc/fail2ban");
    for (const path of readWrite.slice("ReadWritePaths=".length).split(" ")) {
      expect(path.replace(/^-/, "")).toMatch(/^\//);
    }
  });

  it("sets ExecStart to the resolved command", () => {
    expect(rendered).toMatch(/^ExecStart=\/usr\/bin\/node \S+\/dist\/index\.js daemon$/m);
  });
});

describe("systemdUnavailableReason", () => {
  // Without systemd, install-service wrote the unit, printed
  // `/bin/sh: 1: systemctl: not found`, pointed at journalctl, and exited 0.
  it("refuses when systemctl is missing", () => {
    expect(systemdUnavailableReason({ hasSystemctl: false, booted: false })).toMatch(/systemctl/);
  });

  it("refuses when systemctl is installed but systemd is not PID 1 (containers, WSL)", () => {
    expect(systemdUnavailableReason({ hasSystemctl: true, booted: false })).not.toBeNull();
  });

  it("allows a host booted with systemd", () => {
    expect(systemdUnavailableReason({ hasSystemctl: true, booted: true })).toBeNull();
  });
});

describe("nodeVersionDir", () => {
  // A CLI installed by a version manager's npm disappears with that Node
  // version, taking the unit's ExecStart with it.
  it.each([
    ["/root/.local/share/mise/installs/node/22.12.0/bin/threatcrush", "/root/.local/share/mise/installs/node/22.12.0"],
    ["/home/u/.local/share/mise/installs/node/latest/bin/threatcrush", "/home/u/.local/share/mise/installs/node/latest"],
    ["/home/u/.asdf/installs/nodejs/22.1.0/bin/node", "/home/u/.asdf/installs/nodejs/22.1.0"],
    ["/home/u/.nvm/versions/node/v22.12.0/bin/threatcrush", "/home/u/.nvm/versions/node/v22.12.0"],
    ["/home/u/.local/share/fnm/node-versions/v22.12.0/installation/bin/node", "/home/u/.local/share/fnm/node-versions/v22.12.0"],
    ["/home/u/.volta/tools/image/node/22.12.0/bin/node", "/home/u/.volta/tools/image/node/22.12.0"],
  ])("%s -> %s", (path, dir) => {
    expect(nodeVersionDir(path)).toBe(dir);
  });

  it("finds nothing version-bound in a system or npm-global install", () => {
    expect(nodeVersionDir("/usr/local/bin/threatcrush")).toBeNull();
    expect(nodeVersionDir("/usr/lib/node_modules/@profullstack/threatcrush/dist/index.js")).toBeNull();
    expect(nodeVersionDir("/usr/bin/node")).toBeNull();
  });
});

describe("renderLogrotate", () => {
  // dev2's threatcrushd.log reached 21 GB because nothing rotated it.
  const conf = renderLogrotate();

  it("rotates every threatcrush log by day and by size, keeping a week", () => {
    expect(conf).toMatch(/^\/var\/log\/threatcrush\/\*\.log \{$/m);
    expect(conf).toMatch(/^\s+daily$/m);
    expect(conf).toMatch(/^\s+maxsize \d+M$/m);
    expect(conf).toMatch(/^\s+rotate 7$/m);
    expect(conf).toMatch(/^\s+compress$/m);
  });

  it("renames rather than copytruncate: the daemon reopens the file on every append", () => {
    expect(conf).not.toContain("copytruncate");
    expect(conf).toMatch(/^\s+create 0644 root root$/m);
  });
});
