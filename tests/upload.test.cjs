const { test } = require("node:test");
const assert = require("node:assert/strict");
const vm = require("node:vm");
const { readFileSync } = require("node:fs");
const script = readFileSync(require.resolve("../assets/upload.js"), "utf8");

class Element {
  children = [];
  textContent = "";
  addEventListener(event, fn) { this[event] = fn; }
  append(...nodes) { for(const node of nodes) this.appendChild(node); }
  appendChild(node) { this.children.push(node); node.parentElement = this; }
  remove() { const list = this.parentElement.children; list.splice(list.indexOf(this), 1); }
  replaceChildren() { this.children = []; }
}

function page() {
  const body = new Element();
  const picker = new Element();
  body.append(picker);
  const requests = [];
  let reloads = 0;
  class Request extends Element {
    upload = new Element();
    open(method, path) { this.path = path; }
    send() { requests.push(this); }
    abort() { this.aborted = true; this.finish(0); }
    finish(status) { this.status = status; this.loadend(); }
  }
  const window = new Element();
  window.location = {reload() { ++reloads; }};
  const document = {
    location: {pathname: "/base"},
    getElementsByTagName: () => [body],
    querySelector: () => picker,
    createElement: () => new Element(),
    createTextNode: () => new Element(),
  };
  vm.runInNewContext(script, {window, document, XMLHttpRequest: Request, queueMicrotask});
  window.DOMContentLoaded();
  const [, , cancel, errors, rows] = body.children;
  return {
    picker, requests, cancel, errors, rows, reloads: () => reloads,
    select(count) {
      picker.files = Array.from({length: count}, (_, i) => ({name: "file " + i}));
      picker.change();
    },
    drop(entry) {
      body.drop({preventDefault() {}, dataTransfer: {
        types: ["Files"], items: [{kind: "file", webkitGetAsEntry: () => entry}]
      }});
    },
  };
}

test("a failed selection is bounded and does not poison the next selection", async () => {
  const p = page();
  p.select(100);
  assert.equal(p.requests.length, 4);
  for(let i = 0; i < 100; i++) {
    assert.ok(p.rows.children.length <= 8);
    assert.ok(p.requests.length - i <= 4);
    p.requests[i].finish(i ? 200 : 413);
    await Promise.resolve();
  }
  assert.equal(p.reloads(), 0);
  assert.equal(p.errors.hidden, false);
  assert.match(p.errors.children[1].textContent, /file 0.*413/);
  assert.ok(!p.picker.disabled);
  assert.equal(p.picker.value, "");
  p.errors.children[2].onclick();
  assert.equal(p.errors.hidden, true);
  p.select(1);
  p.requests[100].finish(201);
  await Promise.resolve();
  assert.equal(p.reloads(), 1);
});

test("directory discovery waits for both the last page and file reads", async () => {
  const p = page();
  let read, ready;
  p.drop({createReader: () => ({readEntries(done) { read = done; }})});
  read([{isFile: true, fullPath: "/one/two file", file(done) { ready = done; }}]);
  ready({name: "two file"});
  assert.equal(p.requests[0].path, "/base/one/two%20file");
  p.requests[0].finish(200);
  await Promise.resolve();
  assert.equal(p.reloads(), 0);
  read([]);
  assert.equal(p.reloads(), 1);
});

test("cancel discards queued files and late discovery callbacks", async () => {
  const p = page();
  let ready;
  p.select(10);
  p.drop({isFile: true, fullPath: "/old", file(done) { ready = done; }});
  p.cancel.onclick();
  assert.ok(p.requests.every(r => r.aborted));
  assert.equal(p.rows.children.length, 0);
  p.select(1);
  ready({name: "old"});
  assert.equal(p.requests.length, 5);
  p.requests[4].finish(200);
  await Promise.resolve();
  assert.equal(p.reloads(), 1);
});

test("directory errors settle without blocking the next drop", async () => {
  const p = page();
  p.drop({createReader() { throw new Error("cannot read"); }, fullPath: "/bad"});
  assert.match(p.errors.children[1].textContent, /cannot read/);
  p.drop({isFile: true, fullPath: "/ok", file(done) { done({name: "ok"}); }});
  p.requests[0].finish(200);
  await Promise.resolve();
  assert.equal(p.reloads(), 1);
});
