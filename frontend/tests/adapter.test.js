// node --test frontend/tests/   (fixtures are real /graph responses generated from the backend's own graph builder)
const test = require("node:test"), assert = require("node:assert");
const A = require("../js/00-adapter.js"), L = require("../js/00-layout.js");
const base = require("./fixtures/graph_baseline.json"), exposed = require("./fixtures/graph_exposed.json");

test("baseline: nodes come from the data, sg is not a node, no hot edge", () => {
  const v = A.buildView(base), ids = v.nodes.map(n => n.id).sort();
  assert.deepEqual(ids, ["ec2:i-web", "internet", "role:AppRole", "s3:customer-data", "s3:public-assets"]);
  assert.equal(v.paths.length, 0); assert.ok(!v.edges.some(e => e.hot)); assert.ok(!v.edges.some(e => e.type === "exposed"));
});
test("exposed: sg collapses into a gate on internet -> ec2, paths mapped to drawable ids", () => {
  const v = A.buildView(exposed), ex = v.edges.find(e => e.type === "exposed");
  assert.equal(ex.a, "internet"); assert.equal(ex.b, "ec2:i-web"); assert.equal(ex.gates[0].id, "sg-web"); assert.ok(ex.hot && ex.admin);
  assert.equal(v.paths.length, 2); assert.ok(v.paths.every(p => p.nodes.every(n => !n.startsWith("sg:") && !n.startsWith("bucket:"))));
  assert.ok(v.edges.find(e => e.a === "internet" && e.b === "s3:customer-data" && e.hot));
  assert.ok(v.nodes.find(n => n.id === "s3:customer-data").onPath && v.nodes.find(n => n.id === "s3:customer-data").tags.some(t => t[0] === "PUBLIC"));
});
test("empty graph is handled", () => { const v = A.buildView({ snapshot_id: "x", elements: { nodes: [], edges: [] }, paths: [] }); assert.equal(v.nodes.length, 0); });
test("escaping", () => assert.equal(A.esc('<img onerror="x">'), "&lt;img onerror=&quot;x&quot;&gt;"));
test("layout gives every node a position for every style", () => {
  const v = A.buildView(exposed);
  for (const s of ["zones", "blue", "radar", "min"]) { const r = L.compute(s, v.nodes); assert.equal(Object.keys(r.pos).length, v.nodes.length); }
});
