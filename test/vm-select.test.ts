// Official vector: protocols/test-vectors/vm-select-v1.json from the
// Muse Gadget SDK (Apache-2.0), replayed against selectVm/vmSessionId.

import { describe, expect, it } from "vitest";
import vectors from "./vectors/vm-select-v1.json";
import { selectVm, vmSessionId, type VmLease } from "../src/credentials/client";

interface VectorVm {
  vm_id: string;
  vm_name: string;
  vm_url: string;
  is_default: boolean;
}

function toLease(v: VectorVm): VmLease {
  return {
    vmId: v.vm_id,
    vmUrl: v.vm_url,
    vmAuthToken: "test-token",
    vmName: v.vm_name,
    isDefault: v.is_default,
  };
}

describe("vm-select-v1 official vectors", () => {
  for (const c of vectors.cases) {
    it(c.name, () => {
      const vms = (c.vms as VectorVm[]).map(toLease);
      const chosen = selectVm(vms, c.preferred);
      expect(chosen).not.toBeNull();
      expect(chosen!.vmName).toBe(c.expect.vm_name);
      // The vector writes "no id" as null; the reference function returns "".
      expect(vmSessionId(chosen!) || null).toBe(c.expect.session_id);
    });
  }
});
