import assert from "node:assert/strict";
import { runInNewContext } from "node:vm";
import test from "node:test";
import { script } from "../src/web-page.js";

class Element {
  value = "";
  textContent = "";
  hidden = false;
  disabled = false;
  files: Array<{ size: number; name: string; arrayBuffer(): Promise<ArrayBuffer> }> = [];
  className = "";
  private listeners = new Map<string, () => unknown>();
  addEventListener(name: string, listener: () => unknown): void { this.listeners.set(name, listener); }
  dispatchEvent(event: Event): unknown { return this.listeners.get(event.type)?.(); }
  append(): void {}
  replaceChildren(): void {}
}

function page(fetcher: typeof fetch) {
  const elements = new Map<string, Element>();
  const document = {
    getElementById(id: string) { if (!elements.has(id)) elements.set(id, new Element()); return elements.get(id)!; },
    createElement() { return new Element(); },
    createTextNode() { return new Element(); },
  };
  runInNewContext(script, { document, fetch: fetcher, Event, TextDecoder, TextEncoder });
  return document.getElementById.bind(document);
}

const resultFor = (source: string) => Response.json({ transformations: [], findings: [], indicators: [], reconstructedSource: source, partial: false });

test("hides an old report as soon as the source changes", async () => {
  const get = page(async (_url, init) => resultFor(JSON.parse(String(init?.body)).source));
  get("source").value = "set x to 1";
  get("source").dispatchEvent(new Event("input"));
  await get("analyze").dispatchEvent(new Event("click"));
  assert.equal(get("report").hidden, false);
  get("source").value = "set x to 2";
  get("source").dispatchEvent(new Event("input"));
  assert.equal(get("report").hidden, true);
});

test("discards an analysis response after the source changes", async () => {
  let finish: ((response: Response) => void) | undefined;
  const get = page(async () => new Promise<Response>(resolve => { finish = resolve; }));
  get("source").value = "set x to 1";
  get("source").dispatchEvent(new Event("input"));
  const pending = get("analyze").dispatchEvent(new Event("click"));
  get("source").value = "set x to 2";
  get("source").dispatchEvent(new Event("input"));
  finish!(resultFor("set x to 1"));
  await pending;
  assert.equal(get("report").hidden, true);
  assert.equal(get("analyze").disabled, false);
});

test("rejects a file whose JSON request would exceed the server limit", async () => {
  const get = page(async () => { throw new Error("network called"); });
  const content = "\n".repeat(170_000);
  get("file").files = [{ size: 170_000, name: "large.applescript", arrayBuffer: async () => new TextEncoder().encode(content).buffer }];
  await get("file").dispatchEvent(new Event("change"));
  assert.equal(get("source").value, "");
  assert.match(get("status").textContent, /limite/);
});

test("does not overwrite typing with an older file read", async () => {
  const get = page(async () => { throw new Error("network called"); });
  let finish: ((bytes: ArrayBuffer) => void) | undefined;
  get("file").files = [{ size: 10, name: "old.applescript", arrayBuffer: () => new Promise(resolve => { finish = resolve; }) }];
  const pending = get("file").dispatchEvent(new Event("change"));
  get("source").value = "set current to 1";
  get("source").dispatchEvent(new Event("input"));
  finish!(new TextEncoder().encode("set old to 1").buffer);
  await pending;
  assert.equal(get("source").value, "set current to 1");
});
