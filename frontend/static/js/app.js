/* ═══════════════════════════════════════════════════════════════════════
   CipherSleuth — CTF 编码工具 — 前端逻辑
   拖拽排序 + 自动解码 + 编解码切换开关
   ═══════════════════════════════════════════════════════════════════════ */

// ---- State ----
let _uid = 0;
const state = {
    operations: [],
    recipe: [],              // [{uid, id, name, category, params, values}]
    theme: "dark",
    direction: "decode",     // "encode" | "decode" — 当前执行方向
    autoTimer: null,
    running: false,
    deepSearchAbort: null,   // AbortController | null — 深度搜索进行中
};

// ---- DOM ----
const $  = (sel) => document.querySelector(sel);
const dom = {
    inputArea:    $("#input-area"),
    outputArea:   $("#output-area"),
    inputLength:  $("#input-length"),
    outputLength: $("#output-length"),
    opsList:      $("#ops-list"),
    searchOps:    $("#search-ops"),
    recipeArea:   $("#recipe-area"),
    placeholder:  $("#recipe-placeholder"),
    toast:        $("#toast-container"),
    runDot:       $("#run-dot"),
    toggleDir:    $("#toggle-direction"),
};

// ═══════════════════════════ 初始化 ═══════════════════════════

async function init() {
    loadTheme();
    await loadOperations();
    renderOperations();
    bindEvents();
    updateCharCount();
}

function loadTheme() {
    const saved = localStorage.getItem("ctf-tool-theme");
    if (saved === "light" || saved === "dark") state.theme = saved;
    document.documentElement.setAttribute("data-theme", state.theme);
}

// ═══════════════════════════ API ═══════════════════════════

async function apiCall(endpoint, body, signal = null) {
    try {
        const res = await fetch(endpoint, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(body),
            signal,
        });
        return await res.json();
    } catch (e) {
        if (e.name === "AbortError") throw e;  // 向上传递中止信号
        return { ok: false, error: `网络错误: ${e.message}` };
    }
}

// ═══════════════════════════ 操作列表 ═══════════════════════════

async function loadOperations() {
    try {
        const res = await fetch("/api/methods");
        const data = await res.json();
        if (data.ok) state.operations = data.methods;
    } catch (e) { console.error(e); }
}

const CAT_NAMES = {
    base: "基础编码", web: "Web 编码", escape: "转义 / 工具",
    classic: "古典密码", hash: "哈希算法", crypto: "加密算法",
};
const CAT_ICONS = {
    base: "🔤", web: "🌐", escape: "\\n", classic: "🏛️", hash: "🔐", crypto: "🔒",
};

function renderOperations(filter = "") {
    dom.opsList.innerHTML = "";
    const groups = {};
    for (const op of state.operations) {
        const match = !filter ||
            op.name.toLowerCase().includes(filter.toLowerCase()) ||
            op.id.toLowerCase().includes(filter.toLowerCase());
        if (!match) continue;
        (groups[op.category] ??= []).push(op);
    }

    for (const [cat, ops] of Object.entries(groups)) {
        const hdr = document.createElement("div");
        hdr.className = "ops-category";
        hdr.textContent = CAT_NAMES[cat] || cat;
        dom.opsList.appendChild(hdr);

        for (const op of ops) {
            const item = document.createElement("div");
            item.className = "op-item";
            item.draggable = true;
            item.dataset.id = op.id;
            item.dataset.name = op.name;
            item.dataset.category = op.category;
            item.innerHTML = `
                <span class="op-icon">${CAT_ICONS[op.category] || "⚙"}</span>
                <span>${op.name}</span>
            `;
            item.addEventListener("dragstart", onOpDragStart);
            item.addEventListener("dragend", onOpDragEnd);
            item.addEventListener("click", () => { addToRecipe(op); });
            dom.opsList.appendChild(item);
        }
    }
}

// ═══════════════════════════ 搜索 ═══════════════════════════

dom.searchOps.addEventListener("input", () => {
    renderOperations(dom.searchOps.value.trim());
});

// ═══════════════════════════ 配方链 ═══════════════════════════

function addToRecipe(op) {
    const full = state.operations.find(o => o.id === op.id) || op;
    const step = {
        uid: ++_uid,
        id: full.id,
        name: full.name,
        category: full.category,
        params: full.params || [],
        values: {},
    };
    for (const p of step.params) {
        step.values[p.name] = p.default || "";
    }
    state.recipe.push(step);
    renderRecipe();
    scheduleAuto();
    toast(`已添加: ${step.name}`, "success");
}

function removeFromRecipe(uid) {
    const idx = state.recipe.findIndex(r => r.uid === uid);
    if (idx < 0) return;
    const removed = state.recipe[idx];
    state.recipe.splice(idx, 1);
    renderRecipe();
    scheduleAuto();
    toast(`已移除: ${removed.name}`);
}

function moveRecipeItem(fromIndex, toIndex) {
    // 更新 state
    const [item] = state.recipe.splice(fromIndex, 1);
    state.recipe.splice(toIndex, 0, item);
    // 直接重排 DOM 节点（不重建），保持拖拽句柄状态
    reorderDOM(fromIndex, toIndex);
    scheduleAuto();
}

/** 直接重排 recipe-area 中的 .recipe-step 子节点 */
function reorderDOM(fromIdx, toIdx) {
    const steps = [...dom.recipeArea.querySelectorAll(".recipe-step")];
    if (steps.length === 0 || fromIdx >= steps.length || toIdx >= steps.length) return;
    const el = steps[fromIdx];
    // 更新所有步骤的序号
    if (fromIdx < toIdx) {
        dom.recipeArea.insertBefore(el, steps[toIdx].nextSibling);
    } else {
        dom.recipeArea.insertBefore(el, steps[toIdx]);
    }
    // 更新 dataset.index 和 step-num 文字
    dom.recipeArea.querySelectorAll(".recipe-step").forEach((s, i) => {
        s.dataset.index = i;
        const num = s.querySelector(".step-num");
        if (num) num.textContent = i + 1;
    });
}

function renderRecipe() {
    dom.recipeArea.innerHTML = "";

    if (state.recipe.length === 0) {
        dom.placeholder.style.display = "flex";
        dom.recipeArea.appendChild(dom.placeholder);
        return;
    }

    dom.placeholder.style.display = "none";
    state.recipe.forEach((op, i) => {
        const step = document.createElement("div");
        step.className = "recipe-step";
        step.dataset.index = i;
        step.dataset.uid = op.uid;

        let paramsHTML = "";
        if (op.params && op.params.length > 0) {
            paramsHTML = '<div class="step-params">';
            for (const p of op.params) {
                const val = op.values[p.name] || p.default || "";
                if (p.type === "number") {
                    const min = p.min ? `min="${p.min}"` : "";
                    const max = p.max ? `max="${p.max}"` : "";
                    paramsHTML += `<input class="param-input" data-param="${p.name}" type="number" value="${val}" placeholder="${p.label}" ${min} ${max} title="${p.label}">`;
                } else {
                    paramsHTML += `<input class="param-input" data-param="${p.name}" type="text" value="${val}" placeholder="${p.label}" title="${p.label}">`;
                }
            }
            paramsHTML += '</div>';
        }

        step.innerHTML = `
            <span class="step-handle" title="拖拽排序">⠿</span>
            <span class="step-num">${i + 1}</span>
            <span class="step-name">${op.name}</span>
            ${paramsHTML}
            <button class="step-remove" title="移除">&times;</button>
        `;

        // 参数变化
        step.querySelectorAll(".param-input").forEach(inp => {
            inp.addEventListener("input", (e) => {
                e.stopPropagation();
                op.values[inp.dataset.param] = inp.value;
                scheduleAuto();
            });
        });

        // 移除按钮
        step.querySelector(".step-remove").addEventListener("click", (e) => {
            e.stopPropagation();
            removeFromRecipe(op.uid);
        });

        // 整个 step 可拖拽排序
        step.draggable = true;
        step.addEventListener("dragstart", onStepDragStart);
        step.addEventListener("dragend", onStepDragEnd);
        step.addEventListener("dragover", onStepDragOver);
        step.addEventListener("dragleave", onStepDragLeave);
        step.addEventListener("drop", onStepDrop);

        dom.recipeArea.appendChild(step);
    });
}

// ═══════════════════════════ 执行 ═══════════════════════════

function _buildBody(op, text) {
    const body = { method: op.id, text };
    if (op.values) Object.assign(body, op.values);
    return body;
}

async function doExecute() {
    const input = dom.inputArea.value;
    if (!input.trim()) { dom.outputArea.value = ""; updateCharCount(); return; }
    if (state.recipe.length === 0) return;

    const endpoint = state.direction === "encode" ? "/api/encode" : "/api/decode";
    let current = input;
    for (const op of state.recipe) {
        const data = await apiCall(endpoint, _buildBody(op, current));
        if (!data.ok) {
            toast(`"${op.name}" 失败: ${data.error}`, "error");
            return;
        }
        current = data.result;
    }
    dom.outputArea.value = current;
    updateCharCount();
}

// ═══════════════════════════ 自动执行 ═══════════════════════════

function scheduleAuto() {
    if (state.autoTimer) clearTimeout(state.autoTimer);
    state.autoTimer = setTimeout(() => runAuto(), 300);
}

async function runAuto() {
    if (state.recipe.length === 0 || !dom.inputArea.value.trim()) {
        dom.outputArea.value = "";
        updateCharCount();
        return;
    }
    state.running = true;
    dom.runDot.classList.add("active");
    await doExecute();
    dom.runDot.classList.remove("active");
    state.running = false;
}

// ═══════════════════════════ 深度搜索 ═══════════════════════════

function _enterDeepSearchLoading() {
    const btn = $("#btn-deep-search");
    const searchInput = $("#search-target");
    btn.classList.add("loading");
    btn.textContent = "⏹";
    btn.title = "点击停止搜索";
    searchInput.disabled = true;
    dom.inputArea.disabled = true;
}

function _exitDeepSearchLoading() {
    state.deepSearchAbort = null;
    const btn = $("#btn-deep-search");
    const searchInput = $("#search-target");
    btn.classList.remove("loading");
    btn.textContent = "🔍";
    btn.title = "";
    searchInput.disabled = false;
    dom.inputArea.disabled = false;
}

async function doDeepSearch() {
    // 如果正在搜索中，再次点击 = 停止搜索
    if (state.deepSearchAbort) {
        state.deepSearchAbort.abort();
        // _exitDeepSearchLoading() will be called in the catch path
        return;
    }

    const input = dom.inputArea.value;
    if (!input.trim()) return toast("请先在输入区粘贴密文", "error");
    const target = $("#search-target").value.trim();
    if (!target) return toast("请输入预期明文片段", "error");

    const maxDepth = parseInt($("#set-depth").value) || 5;
    const maxTime = parseInt($("#set-timeout").value) || 30;
    const threads = parseInt($("#set-threads").value) || 4;

    // 进入加载态
    state.deepSearchAbort = new AbortController();
    _enterDeepSearchLoading();
    toast(`多线程搜索 "${target}" (深度${maxDepth} 超时${maxTime}s ${threads}线程)...`, "success");
    const t0 = performance.now();

    try {
        const data = await apiCall("/api/brute-force", {
            text: input,
            expected: target,
            max_depth: maxDepth,
            max_time: maxTime,
            threads: threads,
        }, state.deepSearchAbort.signal);

        // 检查是否已被中止（AbortError 已由 try/catch 捕获）
        if (!state.deepSearchAbort) return;

        const elapsed = ((performance.now() - t0) / 1000).toFixed(1);
        if (!data.ok) {
            toast(`搜索失败: ${data.error}`, "error");
            _exitDeepSearchLoading();
            return;
        }

        if (data.count === 0) {
            toast(`未找到包含 "${target}" 的解码链 (${elapsed}s)`, "error");
            _exitDeepSearchLoading();
            return;
        }

        // 用最短链填充配方并执行
        const best = data.chains[0];
        const chainNames = best.steps.join(" → ");
        toast(`找到 ${data.count} 条链 (${elapsed}s)，已应用最短链: ${chainNames}`, "success");

        // 将链转为配方步骤
        state.recipe = best.steps.map(name => {
            const op = state.operations.find(o => o.name === name);
            return {
                uid: ++_uid,
                id: op ? op.id : name,
                name: name,
                category: op ? op.category : "",
                params: op ? (op.params || []) : [],
                values: {},
            };
        });
        renderRecipe();
        dom.outputArea.value = best.result;
        updateCharCount();

        // 如果找到多条链，在输出区显示所有链
        if (data.chains.length > 1) {
            const chainsText = data.chains.map((c, i) =>
                `${i + 1}. ${c.steps.join(" → ")}`).join("\n");
            dom.outputArea.value = best.result + "\n\n--- 所有解码链 ---\n" + chainsText;
            updateCharCount();
        }

        _exitDeepSearchLoading();
    } catch (e) {
        const wasAborted = state.deepSearchAbort === null || e.name === "AbortError";
        if (wasAborted) {
            toast("搜索已停止", "success");
        } else {
            toast(`搜索失败: ${e.message}`, "error");
        }
        _exitDeepSearchLoading();
    }
}

// ═══════════════════════════ 一键智能解码 ═══════════════════════════

async function autoDetectAndDecode() {
    const input = dom.inputArea.value;
    if (!input.trim()) return toast("请输入文本", "error");

    toast("正在智能多层解码...", "success");

    const smartData = await apiCall("/api/smart-decode", { text: input });
    if (smartData.ok && smartData.chain.length > 0) {
        state.recipe = smartData.chain.map(s => ({
            uid: ++_uid,
            id: s.method, name: s.name, category: "", params: [], values: {},
        }));
        renderRecipe();
        dom.outputArea.value = smartData.result;
        updateCharCount();
        const steps = smartData.chain.map(s => s.name).join(" → ");
        toast(`智能解码 ${smartData.chain.length} 层: ${steps}`, "success");
        return;
    }

    const detectData = await apiCall("/api/detect", { text: input });
    if (!detectData.ok || detectData.results.length === 0) {
        return toast("未能识别编码方式", "error");
    }

    const best = detectData.results[0];
    state.recipe = [{ uid: ++_uid, id: best.method, name: best.name, category: "", params: [], values: {} }];
    renderRecipe();

    const decodeData = await apiCall("/api/decode", { method: best.method, text: input });
    if (!decodeData.ok) return toast(`解码失败: ${decodeData.error}`, "error");

    dom.outputArea.value = decodeData.result;
    updateCharCount();
    toast(`解码成功! (${best.name})`, "success");
}

// ═══════════════════════════ I/O 工具 ═══════════════════════════

function updateCharCount() {
    dom.inputLength.textContent = `${dom.inputArea.value.length} 字符`;
    dom.outputLength.textContent = `${dom.outputArea.value.length} 字符`;
}

function swapIO() {
    const tmp = dom.inputArea.value;
    dom.inputArea.value = dom.outputArea.value;
    dom.outputArea.value = tmp;
    updateCharCount();
    scheduleAuto();
    toast("已交换输入和输出");
}

async function copyToClipboard(text, label = "内容") {
    try {
        await navigator.clipboard.writeText(text);
        toast(`已复制${label}`, "success");
    } catch { toast("复制失败", "error"); }
}

async function pasteFromClipboard(target) {
    try {
        const text = await navigator.clipboard.readText();
        target.value = text;
        updateCharCount();
        scheduleAuto();
        toast("已粘贴");
    } catch { toast("粘贴失败", "error"); }
}

// ═══════════════════════════ 主题 ═══════════════════════════

function toggleTheme() {
    state.theme = state.theme === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", state.theme);
    localStorage.setItem("ctf-tool-theme", state.theme);
}

// ═══════════════════════════ Toast ═══════════════════════════

function toast(msg, type = "") {
    const el = document.createElement("div");
    el.className = `toast ${type}`;
    el.textContent = msg;
    dom.toast.appendChild(el);
    setTimeout(() => el.remove(), 2500);
}

// ═══════════════════════════ 拖拽 — 操作面板 → 配方区 ═══════════════════════════

let dragOp = null;

function onOpDragStart(e) {
    dragOp = {
        id: e.currentTarget.dataset.id,
        name: e.currentTarget.dataset.name,
        category: e.currentTarget.dataset.category,
    };
    e.dataTransfer.effectAllowed = "copy";
    e.currentTarget.style.opacity = "0.5";
}

function onOpDragEnd(e) {
    e.currentTarget.style.opacity = "";
    dragOp = null;
}

dom.recipeArea.addEventListener("dragover", (e) => {
    e.preventDefault();
    dom.recipeArea.classList.add("drag-over");
});
dom.recipeArea.addEventListener("dragleave", (e) => {
    if (!dom.recipeArea.contains(e.relatedTarget))
        dom.recipeArea.classList.remove("drag-over");
});
dom.recipeArea.addEventListener("drop", (e) => {
    e.preventDefault();
    dom.recipeArea.classList.remove("drag-over");
    if (!dragOp) return;
    addToRecipe(dragOp);
    dragOp = null;
});

// ═══════════════════════════ 拖拽 — 配方内排序 ═══════════════════════════

let dragStepIdx = -1;

function onStepDragStart(e) {
    dragStepIdx = parseInt(e.currentTarget.dataset.index, 10);
    e.dataTransfer.effectAllowed = "move";
    e.currentTarget.classList.add("dragging");
}

function onStepDragEnd(e) {
    e.currentTarget.classList.remove("dragging");
    dragStepIdx = -1;
    dom.recipeArea.querySelectorAll(".recipe-step").forEach(s =>
        s.classList.remove("drag-target"));
}

function onStepDragOver(e) {
    e.preventDefault();
    e.dataTransfer.dropEffect = "move";
    const idx = parseInt(e.currentTarget.dataset.index, 10);
    if (idx !== dragStepIdx) {
        e.currentTarget.classList.add("drag-target");
    }
}

function onStepDragLeave(e) {
    e.currentTarget.classList.remove("drag-target");
}

function onStepDrop(e) {
    e.preventDefault();
    e.currentTarget.classList.remove("drag-target");
    const toIdx = parseInt(e.currentTarget.dataset.index, 10);
    if (dragStepIdx >= 0 && dragStepIdx !== toIdx) {
        moveRecipeItem(dragStepIdx, toIdx);
    }
    dragStepIdx = -1;
}

// ═══════════════════════════ 事件绑定 ═══════════════════════════

function bindEvents() {
    // 输入变化 → 自动执行
    dom.inputArea.addEventListener("input", () => {
        updateCharCount();
        scheduleAuto();
    });

    // 深度搜索
    $("#btn-deep-search").addEventListener("click", doDeepSearch);
    $("#search-target").addEventListener("keydown", (e) => {
        if (e.key === "Enter") { e.preventDefault(); doDeepSearch(); }
    });
    $("#btn-settings-toggle").addEventListener("click", () => {
        const panel = $("#settings-panel");
        panel.classList.toggle("open");
    });

    // 编解码方向切换
    dom.toggleDir.addEventListener("change", () => {
        state.direction = dom.toggleDir.checked ? "decode" : "encode";
        // 更新标签高亮
        document.querySelectorAll(".toggle-label").forEach((l, i) => {
            l.classList.toggle("active", (i === 0) !== dom.toggleDir.checked);
        });
        scheduleAuto();
    });

    // 一键智能解码
    $("#btn-auto-decode").addEventListener("click", autoDetectAndDecode);

    // 清空
    $("#btn-clear-all").addEventListener("click", () => {
        state.recipe = [];
        _uid = 0;
        renderRecipe();
        dom.inputArea.value = "";
        dom.outputArea.value = "";
        updateCharCount();
        toast("已清空");
    });

    // 交换输入输出
    $("#btn-swap-io").addEventListener("click", swapIO);

    // 输入区
    $("#btn-input-paste").addEventListener("click", () => pasteFromClipboard(dom.inputArea));
    $("#btn-input-copy").addEventListener("click", () => {
        dom.inputArea.value ? copyToClipboard(dom.inputArea.value, "输入") : toast("无内容", "error");
    });
    $("#btn-input-clear").addEventListener("click", () => {
        dom.inputArea.value = "";
        updateCharCount();
        scheduleAuto();
    });

    // 强制执行按钮
    $("#btn-execute").addEventListener("click", doExecute);

    // 输出区
    $("#btn-output-copy").addEventListener("click", () => {
        dom.outputArea.value ? copyToClipboard(dom.outputArea.value, "输出") : toast("无内容", "error");
    });

    // 主题
    $("#btn-theme").addEventListener("click", toggleTheme);

    // 快捷键
    document.addEventListener("keydown", (e) => {
        if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
            e.preventDefault();
            doExecute();
        }
        if ((e.ctrlKey || e.metaKey) && e.key === "z" && !e.shiftKey) {
            e.preventDefault();
            if (state.recipe.length > 0) {
                removeFromRecipe(state.recipe[state.recipe.length - 1].uid);
            }
        }
    });

    // I/O 面板拖拽调整大小
    let dragging = false;
    const toolbar = document.querySelector(".io-toolbar");
    const ioBlock1 = toolbar.previousElementSibling;
    const ioBlock2 = toolbar.nextElementSibling;
    const panelIo = toolbar.parentElement;

    toolbar.addEventListener("mousedown", (e) => {
        if (e.target.closest(".btn-swap")) return;  // 不拦截交换按钮
        dragging = true;
        panelIo.style.userSelect = "none";
    });

    document.addEventListener("mousemove", (e) => {
        if (!dragging) return;
        const rect = panelIo.getBoundingClientRect();
        const y = e.clientY - rect.top;
        const totalH = rect.height - toolbar.offsetHeight;
        const pct = Math.max(20, Math.min(80, (y / totalH) * 100));
        ioBlock1.style.flex = `${pct}`;
        ioBlock2.style.flex = `${100 - pct}`;
    });

    document.addEventListener("mouseup", () => {
        if (dragging) { dragging = false; panelIo.style.userSelect = ""; }
    });
}

// ═══════════════════════════ 启动 ═══════════════════════════

init();
