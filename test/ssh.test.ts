import { describe, expect, it } from "vitest";

import { commandConfirmation, isDangerousCommand, sshOutcome } from "../src/ssh.js";

describe("ssh safety helpers", () => {
  it("flags common dangerous commands", () => {
    expect(isDangerousCommand("rm -rf /tmp/example")).toBe(true);
    expect(isDangerousCommand("systemctl restart nginx")).toBe(true);
    expect(isDangerousCommand("systemctl reload nginx")).toBe(true);
    expect(isDangerousCommand("install build /opt/app/app")).toBe(true);
    expect(isDangerousCommand("docker compose up -d")).toBe(true);
    expect(isDangerousCommand("hostname; uptime")).toBe(false);
  });

  it("builds stable confirmation tokens", () => {
    expect(commandConfirmation("HK VPS", "systemctl restart nginx")).toBe(
      commandConfirmation("HK VPS", "systemctl restart nginx")
    );
    expect(commandConfirmation("HK VPS", "systemctl restart nginx")).toMatch(
      /^run:HK VPS:[a-f0-9]{12}$/
    );
  });
});

describe("ssh outcomes", () => {
  it("separates a remote exit from an ambiguous transport or timeout", () => {
    expect(sshOutcome(0)).toMatchObject({ ok: true, commandStatus: "exited_zero" });
    expect(sshOutcome(1)).toMatchObject({ ok: false, connection: "established", commandStatus: "nonzero" });
    for (const code of [null, 255]) {
      expect(sshOutcome(code)).toMatchObject({ ok: false, connection: "unverified", commandStatus: "unknown" });
    }
    expect(sshOutcome(0, true)).toMatchObject({ ok: false, commandStatus: "timeout" });
  });
});
