// Link session against a fake VM, mirroring the reference test-suite's
// FakeVm (linux/tests/test_link_client.py / test_link_transport.py):
// Noise responder + control stream, register ack, chat request/response,
// subscribe existence check, link.invoke dispatch and service routing
// (control stream on the Gadget service, chat on the daemon service).

import { describe, expect, it, vi } from "vitest";
import {
  LinkSession,
  MessageDecoder,
  NoiseFrameDecoder,
  NoiseSocket,
  NoiseTransport,
  NoiseXXResponder,
  ServiceType,
  decodeServiceFrame,
  decodeServiceRequest,
  encodeMessage,
  encodeNoiseFrames,
  encodeResponseEnvelope,
  serviceFrame,
  type RunCommandFn,
  type ApplicationResponse,
  type ServiceFrame,
} from "../src/protocol";

class Queue<T> {
  private items: T[] = [];
  private waiters: Array<(v: T) => void> = [];
  push(v: T): void {
    const w = this.waiters.shift();
    if (w) w(v);
    else this.items.push(v);
  }
  next(): Promise<T> {
    const item = this.items.shift();
    if (item !== undefined) return Promise.resolve(item);
    return new Promise((resolve) => this.waiters.push(resolve));
  }
}

function pipePair(): [NoiseSocket, NoiseSocket] {
  const a = new Queue<Uint8Array>();
  const b = new Queue<Uint8Array>();
  let closed = false;
  const make = (inQ: Queue<Uint8Array>, outQ: Queue<Uint8Array>): NoiseSocket => ({
    send: async (data) => {
      if (closed) throw new Error("socket closed");
      outQ.push(new Uint8Array(data));
    },
    recv: async () => {
      const v = await inQ.next();
      if (v.length === 0 && closed) throw new Error("socket closed");
      return v;
    },
    close: async () => {
      closed = true;
      inQ.push(new Uint8Array(0));
      outQ.push(new Uint8Array(0));
    },
  });
  return [make(a, b), make(b, a)];
}

class FakeVm {
  private decoder = new NoiseFrameDecoder();
  private messages = new MessageDecoder();
  private sendCipher!: import("../src/protocol").CipherState;
  private recvCipher!: import("../src/protocol").CipherState;
  streamId = 0n;
  services = new Map<bigint, Set<ServiceType>>();

  constructor(private ws: NoiseSocket) {}

  async handshake(): Promise<void> {
    const responder = new NoiseXXResponder();
    await responder.initialize();
    const msg2 = await responder.readMessage1AndWriteMessage2(await this.ws.recv());
    await this.ws.send(msg2);
    await responder.readMessage3(await this.ws.recv());
    const [send, recv] = await responder.split();
    this.sendCipher = send;
    this.recvCipher = recv;
  }

  async nextRequest(): Promise<{ service: ServiceType; frame: ServiceFrame }> {
    for (;;) {
      const plain = await this.recvCipher.decryptWithAd(new Uint8Array(0), await this.ws.recv());
      const assembled = this.decoder.decode(plain);
      if (assembled !== null) {
        const request = decodeServiceRequest(assembled);
        const frame = decodeServiceFrame(request.payload);
        const set = this.services.get(frame.streamId) ?? new Set<ServiceType>();
        set.add(request.service);
        this.services.set(frame.streamId, set);
        return { service: request.service, frame };
      }
    }
  }

  async nextFrame(): Promise<ServiceFrame> {
    return (await this.nextRequest()).frame;
  }

  async sendFrame(frame: ServiceFrame): Promise<void> {
    for (const chunk of encodeNoiseFrames(encodeResponseEnvelope(frame))) {
      await this.ws.send(await this.sendCipher.encryptWithAd(new Uint8Array(0), chunk));
    }
  }

  async acceptControlStream(status = 200): Promise<ServiceFrame> {
    const request = await this.nextFrame();
    this.streamId = request.streamId;
    const response: ApplicationResponse = {
      status,
      headers: [],
      body: new Uint8Array(0),
      endBody: status >= 400,
    };
    await this.sendFrame(serviceFrame.response(this.streamId, response));
    return request;
  }

  async nextMessage(): Promise<Record<string, unknown>> {
    for (;;) {
      const frame = await this.nextFrame();
      if (frame.kind !== "body_chunk") throw new Error(`expected body_chunk, got ${frame.kind}`);
      const value = frame.value as { data: Uint8Array };
      const messages = this.messages.feed(value.data);
      if (messages.length) return messages[0];
    }
  }

  async sendMessage(message: Record<string, unknown>): Promise<void> {
    await this.sendFrame(
      serviceFrame.bodyChunk(this.streamId, { data: encodeMessage(message), endBody: false }),
    );
  }
}

const DEVICE = {
  nodeId: "gadget-abcdef",
  displayName: "Test gadget",
  version: "0.1.0",
  commands: { "system.run": { description: "run" } },
};

async function setup(runCommand?: RunCommandFn) {
  const [deviceWs, vmWs] = pipePair();
  const vm = new FakeVm(vmWs);
  const session = new LinkSession({
    noiseHost: "vm.example",
    vmId: "vm-1",
    vmAuthToken: "test-vm-token",
    device: DEVICE,
    connect: async (url, headers) => {
      expect(url).toBe("wss://vm.example/v1/noise?vm_id=vm-1");
      expect(headers.Authorization).toBe("Bearer test-vm-token");
      return deviceWs;
    },
    runCommand,
  });
  const vmDone = (async () => {
    await vm.handshake();
    const control = await vm.acceptControlStream();
    const registration = await vm.nextMessage();
    await vm.sendMessage({ type: "res", id: registration.id, ok: true });
    return { control, registration };
  })();
  await session.start();
  const { control, registration } = await vmDone;
  return { session, vm, control, registration };
}

describe("LinkSession vs FakeVm", () => {
  it("logs stage names only, never the VM auth token", async () => {
    const lines: string[] = [];
    const spy = vi.spyOn(console, "log").mockImplementation((...args: unknown[]) => {
      lines.push(args.map(String).join(" "));
    });
    try {
      const { session } = await setup();
      await session.stop();
    } finally {
      spy.mockRestore();
    }
    const joined = lines.join("\n");
    for (const stage of [
      "link.connect",
      "link.handshake",
      "link.handshake.msg1_send",
      "link.handshake.msg2_recv",
      "link.handshake.msg3_send",
      "link.control_open",
      "link.register_wait",
    ]) {
      expect(joined).toContain(`stage=${stage} phase=start`);
      expect(joined).toContain(`stage=${stage} phase=done`);
    }
    expect(joined).not.toContain("test-vm-token");
  });

  it("registers on the control stream (gadget service) with the reference params", async () => {
    const { session, vm, control, registration } = await setup();
    expect(control.kind).toBe("request");
    const value = control.value as { verb: string; path: string; endBody: boolean };
    expect([value.verb, value.path, value.endBody]).toEqual(["POST", "/api/gadget/control", false]);
    expect(vm.services.get(control.streamId)).toEqual(new Set([ServiceType.SERVICE_GADGET]));

    expect(registration.method).toBe("link.register");
    const params = registration.params as Record<string, unknown>;
    expect(params.node_id).toBe("gadget-abcdef");
    expect([params.platform, params.device_family]).toEqual(["linux", "gadget"]);
    expect(params.commands_v2).toHaveProperty("system.run");
    expect(session.registered).toBe(true);
    await session.stop();
  });

  it("send_chat posts to /chat/stream on the daemon service and returns the ack", async () => {
    const { session, vm } = await setup();
    const replying = (async () => {
      const request = await vm.nextFrame();
      const body = { accepted: true };
      await vm.sendFrame(
        serviceFrame.response(request.streamId, {
          status: 200,
          headers: [],
          body: new TextEncoder().encode(JSON.stringify(body)),
          endBody: true,
        }),
      );
      return request;
    })();
    const result = await session.sendChat("porch light on", "side-1");
    const request = await replying;
    expect(result).toEqual({ ok: true, status: 200, response: { accepted: true } });
    const value = request.value as { verb: string; path: string; body: Uint8Array };
    expect([value.verb, value.path]).toEqual(["POST", "/chat/stream"]);
    expect(vm.services.get(request.streamId)).toEqual(new Set([ServiceType.SERVICE_DAEMON]));
    expect(JSON.parse(new TextDecoder().decode(value.body))).toEqual({
      message: "porch light on",
      session_id: "side-1",
      output_modality: "text",
      device_id: "gadget-abcdef",
    });
    await session.stop();
  });

  it("openSideChat reports exists=false on a 404", async () => {
    const { session, vm } = await setup();
    const replying = (async () => {
      const request = await vm.nextFrame();
      await vm.sendFrame(
        serviceFrame.response(request.streamId, {
          status: 404,
          headers: [],
          body: new Uint8Array(0),
          endBody: true,
        }),
      );
      return request;
    })();
    const side = await session.openSideChat("no-such-chat");
    await replying;
    expect(side).toEqual({ sessionId: "no-such-chat", exists: false });
    await session.stop();
  });

  it("openSideChat decides from the response head of a still-open subscribe stream, then resets it", async () => {
    const { session, vm } = await setup();
    const replying = (async () => {
      const request = await vm.nextFrame();
      // A live NDJSON subscription: head arrives, body never ends.
      await vm.sendFrame(
        serviceFrame.response(request.streamId, {
          status: 200,
          headers: [{ key: "Content-Type", value: "application/x-ndjson" }],
          body: new TextEncoder().encode('{"type":"event"}\n'),
          endBody: false,
        }),
      );
      return request;
    })();
    const side = await session.openSideChat("side-1");
    const request = await replying;
    expect(side).toEqual({ sessionId: "side-1", exists: true });
    const value = request.value as {
      verb: string;
      path: string;
      headers: { key: string; value: string }[];
    };
    expect([value.verb, value.path]).toEqual(["POST", "/chat/subscribe"]);
    // The common headers the reference's stream_http() always sends.
    expect(value.headers.map((h) => h.key)).toContain("x-request-id");
    expect(value.headers).toContainEqual({ key: "x-app-id", value: "musegadget" });
    // The still-open stream is cancelled with a reset on the same id.
    const reset = await vm.nextFrame();
    expect(reset.kind).toBe("reset");
    expect(reset.streamId).toBe(request.streamId);
    await session.stop();
  });

  it("answers link.invoke through the injected command handler", async () => {
    const calls: unknown[] = [];
    const { session, vm } = await setup(async (command, params, timeoutMs) => {
      calls.push([command, params, timeoutMs]);
      return { ok: true, payload: { stdout: "hi\n", exit_code: 0 } };
    });
    await vm.sendMessage({
      method: "link.invoke",
      id: "inv-1",
      command: "system.run",
      params: { command: "echo hi" },
      timeout_ms: 5000,
    });
    const result = await vm.nextMessage();
    expect(result).toEqual({
      method: "link.result",
      id: "inv-1",
      ok: true,
      payload: { stdout: "hi\n", exit_code: 0 },
    });
    expect(calls).toEqual([["system.run", { command: "echo hi" }, 5000]]);
    await session.stop();
  });

  it("ends the session on link.unpaired", async () => {
    const { session, vm } = await setup();
    await vm.sendMessage({ event: "link.unpaired" });
    await expect(session.outcome).resolves.toBe("unpaired");
  });
});
