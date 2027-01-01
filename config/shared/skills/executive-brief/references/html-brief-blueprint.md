# Interactive HTML Executive Brief Blueprint

Use this blueprint when generating a self-contained `.html` brief for complex architectures (>7 nodes), unfamiliar repository knowledge maps, or high-stakes decision gates.

## Required Layout Sections

1. **Sticky Decision Command Header (`<header class="cmd-bar">`)**:
   - Badge (`待拍板` amber / `已验证` emerald)
   - One-sentence **Action Required from User** + **Recommended Choice**
   - Default next action once approved
2. **Two-Column Interactive Knowledge Map + Ontology Panel**:
   - **Left (`60%`) — Interactive Architecture / Knowledge Map**: SVG or structured lane cards (`上游输入` → `★ 核心改动域` → `下游/存储` + `🔒 禁碰边界`) with `data-entity="..."` attributes. Clicking any node highlights connected nodes and selects its Ontology row.
   - **Right (`40%`) — Live Ontology Inspector**: Displays the selected entity's **States**, **Relations (Upstream/Downstream)**, **Hard Invariants**, and **Exact Source Paths**.
3. **Decision Trade-off & Evidence Accordion (`<details>`)**:
   - Recommended approach vs single strongest alternative (1-row comparison on Cost, Complexity, Blast Radius, Reversibility).
   - Collapsed verification receipts and file references so the primary screen fits in **one viewport without scrolling**.

## Minimal Self-Contained Skeleton

```html
<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Executive Brief</title>
<style>
  :root {
    --bg: #0f1117; --panel: #171a23; --border: #282e3e;
    --text: #eef1f7; --muted: #9aa3b5; --accent: #4f8cff;
    --star: #f59e0b; --reuse: #10b981; --forbid: #ef4444;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font: 14px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: var(--bg); color: var(--text); }
  .cmd-bar { position: sticky; top: 0; z-index: 10; background: #131826; border-bottom: 1px solid var(--accent); padding: 14px 24px; display: grid; gap: 4px; }
  .cmd-bar strong { color: #93bbfc; }
  .grid { display: grid; grid-template-columns: 1.4fr 1fr; gap: 16px; padding: 20px 24px; max-width: 1400px; margin: 0 auto; }
  .card { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 16px; }
  .lane { display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 12px; }
  .node { cursor: pointer; padding: 10px 12px; border-radius: 8px; border: 1px solid var(--border); background: #1e2330; transition: 0.15s; }
  .node.active { border-color: var(--accent); box-shadow: 0 0 0 2px rgba(79,140,255,0.25); }
  .tag { font-size: 11px; padding: 2px 6px; border-radius: 4px; margin-right: 6px; font-weight: 600; }
  .tag-star { background: rgba(245,158,11,0.18); color: var(--star); }
  .tag-reuse { background: rgba(16,185,129,0.18); color: var(--reuse); }
  .tag-forbid { background: rgba(239,68,68,0.18); color: var(--forbid); }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
  th { color: var(--muted); font-weight: 600; }
  details { margin-top: 12px; }
  summary { cursor: pointer; color: var(--muted); font-weight: 600; }
  @media (max-width: 900px) { .grid { grid-template-columns: 1fr; } }
</style>
</head>
<body>
  <header class="cmd-bar">
    <div><span class="tag tag-star">待你拍板</span> <strong>你只需确认：</strong> {{ACTION_REQUIRED}}</div>
    <div><strong>推荐理由与边界：</strong> {{WHY_AND_RISK}} ｜ <strong>确认后自动执行：</strong> {{NEXT_AUTO_STEP}}</div>
  </header>
  <main class="grid">
    <section class="card">
      <h3>🗺️ 知识地图（点击节点高亮上下游与本体契约）</h3>
      <div id="map"></div>
    </section>
    <section class="card">
      <h3>🧬 领域本体 (Ontology & Invariants)</h3>
      <div id="inspector"></div>
    </section>
  </main>
  <script>
    const ENTITIES = [];
    const mapEl = document.getElementById('map');
    const inspEl = document.getElementById('inspector');
    function selectEntity(id) {
      document.querySelectorAll('.node').forEach(el => el.classList.toggle('active', el.dataset.id === id));
      const e = ENTITIES.find(x => x.id === id) || ENTITIES[0];
      if (!e) return;
      inspEl.innerHTML = `<table>
        <tr><th>实体</th><td><strong>${e.name}</strong></td></tr>
        <tr><th>状态生命周期</th><td><code>${e.states}</code></td></tr>
        <tr><th>上下游关系</th><td>${e.relations}</td></tr>
        <tr><th>硬不变量 (红线)</th><td>${e.invariant}</td></tr>
        <tr><th>代码落点</th><td><code>${e.files}</code></td></tr>
      </table>`;
    }
    ENTITIES.forEach(e => {
      const btn = document.createElement('div');
      btn.className = 'node'; btn.dataset.id = e.id;
      const cls = e.role === 'star' ? 'tag-star' : (e.role === 'reuse' ? 'tag-reuse' : 'tag-forbid');
      const label = e.role === 'star' ? '★ 核心改动' : (e.role === 'reuse' ? '♻️ 复用' : '🔒 边界');
      btn.innerHTML = `<span class="tag ${cls}">${label}</span><strong>${e.name}</strong><div style="color:#9aa3b5;font-size:12px">${e.lane}</div>`;
      btn.onclick = () => selectEntity(e.id);
      mapEl.appendChild(btn);
    });
    if (ENTITIES.length) selectEntity(ENTITIES[0].id);
  </script>
</body>
</html>
```
