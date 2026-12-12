// rustmail 文档站首页动效（无第三方依赖）
// - 内存仪表盘：圆环扫入 + 数字滚动
// - 卡片/区块滚动进场（IntersectionObserver）
// 遵循 prefers-reduced-motion；兼容 MkDocs Material 的即时导航（document$）。

(function () {
  const CIRC = 754; // 与 extra.css 中圆环周长保持一致（r = 120）

  function reducedMotion() {
    return window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  }

  function animateNumber(el, to, duration) {
    if (reducedMotion()) {
      el.textContent = to.toFixed(1);
      return;
    }
    const start = performance.now();
    const from = 0;
    function tick(now) {
      const p = Math.min(1, (now - start) / duration);
      // easeOutCubic
      const eased = 1 - Math.pow(1 - p, 3);
      el.textContent = (from + (to - from) * eased).toFixed(1);
      if (p < 1) requestAnimationFrame(tick);
    }
    requestAnimationFrame(tick);
  }

  function setupGauge(root) {
    // 数字与标签在 .rm-gauge-wrap 里（SVG 只负责圆环），所以作用域要取 wrap。
    const wrap = root.querySelector(".rm-gauge-wrap");
    const gauge = wrap && wrap.querySelector(".rm-gauge");
    if (!wrap || !gauge || gauge.dataset.done === "1") return;
    const bar = gauge.querySelector(".rm-gauge-bar");
    const valueEl = wrap.querySelector("[data-count-to]");
    if (!bar) return;
    gauge.dataset.done = "1";

    const value = parseFloat(valueEl ? valueEl.dataset.countTo : "27.1") || 27.1;
    const max = parseFloat(gauge.dataset.max || "140") || 140;
    const ratio = Math.max(0.04, Math.min(1, value / max));
    const offset = CIRC * (1 - ratio);

    // 下一帧再改，确保初始 754 的过渡能跑起来
    requestAnimationFrame(function () {
      bar.style.strokeDashoffset = String(offset);
    });
    const numEl = wrap.querySelector(".rm-gauge-num");
    if (numEl) animateNumber(numEl, value, 1600);
  }

  function setupReveal(root) {
    const items = root.querySelectorAll(".rm-reveal:not(.is-in)");
    if (!items.length) return;
    if (!("IntersectionObserver" in window) || reducedMotion()) {
      items.forEach(function (el) {
        el.classList.add("is-in");
      });
      return;
    }
    const io = new IntersectionObserver(
      function (entries) {
        entries.forEach(function (entry) {
          if (entry.isIntersecting) {
            entry.target.classList.add("is-in");
            io.unobserve(entry.target);
          }
        });
      },
      { rootMargin: "0px 0px -8% 0px", threshold: 0.08 }
    );
    items.forEach(function (el) {
      io.observe(el);
    });
  }

  function setup() {
    const root = document.querySelector(".md-content") || document;
    setupGauge(root);
    setupReveal(root);
  }

  if (typeof window.document$ !== "undefined" && window.document$.subscribe) {
    window.document$.subscribe(setup);
  } else if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", setup);
  } else {
    setup();
  }
})();
