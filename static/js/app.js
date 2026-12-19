const themeSelect = document.querySelector('#theme-select');
const themeOptions = new Set(['dark', 'light', 'system']);
let themeTransitionTimer;
const applyTheme = (theme, persist = false) => {
  const selected = themeOptions.has(theme) ? theme : 'dark';
  if (persist && !window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
    document.documentElement.classList.add('theme-transition');
    window.clearTimeout(themeTransitionTimer);
    themeTransitionTimer = window.setTimeout(() => document.documentElement.classList.remove('theme-transition'), 240);
  }
  document.documentElement.dataset.theme = selected;
  if (themeSelect) themeSelect.value = selected;
  const browserThemeColor = getComputedStyle(document.documentElement).getPropertyValue('--bg-app').trim();
  if (browserThemeColor) document.querySelector('meta[name="theme-color"]')?.setAttribute('content', browserThemeColor);
  if (persist) {
    try { window.localStorage.setItem('websecure-theme', selected); } catch (_error) { /* Theme remains active for this page. */ }
  }
  document.dispatchEvent(new CustomEvent('websecure:themechange', { detail: { theme: selected } }));
};
applyTheme(document.documentElement.dataset.theme || 'dark');
themeSelect?.addEventListener('change', () => applyTheme(themeSelect.value, true));
window.matchMedia('(prefers-color-scheme: light)').addEventListener?.('change', () => {
  if (document.documentElement.dataset.theme === 'system') applyTheme('system');
});

const menuToggle = document.querySelector('.menu-toggle');
const sidebar = document.querySelector('.sidebar');
const appFrame = document.querySelector('.app-frame');
const sidebarScrim = document.querySelector('.sidebar-scrim');
const mobileNav = window.matchMedia('(max-width: 740px)');
const closeMobileNav = () => {
  if (!appFrame || !mobileNav.matches) return;
  appFrame.classList.remove('sidebar-open');
  menuToggle?.setAttribute('aria-expanded', 'false');
};
if (menuToggle && sidebar && appFrame) {
  menuToggle.addEventListener('click', () => {
    if (mobileNav.matches) {
      const open = appFrame.classList.toggle('sidebar-open');
      menuToggle.setAttribute('aria-expanded', String(open));
    } else {
      const collapsed = appFrame.classList.toggle('sidebar-collapsed');
      menuToggle.setAttribute('aria-expanded', String(!collapsed));
      menuToggle.setAttribute('aria-label', collapsed ? 'Expand navigation' : 'Collapse navigation');
    }
  });
  sidebarScrim?.addEventListener('click', closeMobileNav);
  sidebar.querySelectorAll('a').forEach((link) => link.addEventListener('click', closeMobileNav));
  document.addEventListener('keydown', (event) => { if (event.key === 'Escape') closeMobileNav(); });
  mobileNav.addEventListener?.('change', closeMobileNav);
}

const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
if ('IntersectionObserver' in window && !reducedMotion) {
  const revealObserver = new IntersectionObserver((entries, observer) => {
    entries.forEach((entry) => {
      if (!entry.isIntersecting) return;
      entry.target.classList.add('is-visible');
      observer.unobserve(entry.target);
    });
  }, { threshold: 0.12 });
  document.querySelectorAll('.feature, .workflow-card, .stat-card, .vulnerability-card, .comparison-finding-card').forEach((element) => {
    element.classList.add('scroll-reveal');
    revealObserver.observe(element);
  });
}
document.querySelectorAll('[data-counter]').forEach((element) => {
  const target = Number.parseInt(element.textContent.replaceAll(',', ''), 10);
  if (!Number.isFinite(target) || target < 0 || reducedMotion || !('requestAnimationFrame' in window)) return;
  const started = performance.now();
  const duration = 720;
  const render = (now) => {
    const progress = Math.min((now - started) / duration, 1);
    const eased = 1 - ((1 - progress) ** 3);
    element.textContent = Math.round(target * eased).toLocaleString();
    if (progress < 1) window.requestAnimationFrame(render);
  };
  element.textContent = '0';
  window.requestAnimationFrame(render);
});

const chartRows = document.querySelectorAll('.severity-bar-row');
if (chartRows.length && 'IntersectionObserver' in window && !reducedMotion) {
  const chartObserver = new IntersectionObserver((entries, observer) => {
    entries.forEach((entry) => {
      if (!entry.isIntersecting) return;
      entry.target.classList.add('is-visible');
      observer.unobserve(entry.target);
    });
  }, { threshold: 0.25 });
  chartRows.forEach((row) => chartObserver.observe(row));
}

const copyTargets = document.querySelectorAll('.code-compare pre, .finding-evidence pre');
copyTargets.forEach((codeBlock) => {
  const button = document.createElement('button');
  button.type = 'button';
  button.className = 'copy-code-button';
  button.textContent = 'Copy';
  button.setAttribute('aria-label', 'Copy this code');
  codeBlock.parentElement?.classList.add('copyable-code');
  codeBlock.parentElement?.append(button);
  button.addEventListener('click', async () => {
    const text = codeBlock.textContent || '';
    try {
      if (navigator.clipboard?.writeText) await navigator.clipboard.writeText(text);
      else {
        const temporary = document.createElement('textarea');
        temporary.value = text;
        temporary.style.position = 'fixed';
        temporary.style.opacity = '0';
        document.body.append(temporary);
        temporary.select();
        document.execCommand('copy');
        temporary.remove();
      }
      button.textContent = 'Copied';
      window.setTimeout(() => { button.textContent = 'Copy'; }, 1400);
    } catch (_error) {
      button.textContent = 'Select code';
    }
  });
});

document.querySelectorAll('[data-print-report]').forEach((button) => {
  button.addEventListener('click', () => window.print());
});

document.querySelectorAll('form[data-cancel-job]').forEach((form) => {
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    const button = form.querySelector('button[type="submit"]');
    const feedback = form.querySelector('[data-cancel-feedback]');
    if (!button || !feedback || button.disabled) return;
    button.disabled = true;
    feedback.textContent = 'Requesting cancellation…';
    try {
      const response = await fetch(form.action, {
        method: 'POST',
        body: new FormData(form),
        headers: { Accept: 'application/json' },
        cache: 'no-store',
      });
      const result = await response.json();
      feedback.textContent = result.message || result.status || 'Cancellation request received.';
      if (!response.ok) button.disabled = false;
    } catch (_error) {
      feedback.textContent = 'Could not send the request. Retry when the connection is available.';
      button.disabled = false;
    }
  });
});

const progressPanel = document.querySelector('[data-crawl-progress]');
if (progressPanel && ['Pending', 'Running'].includes(progressPanel.dataset.status)) {
  const progressEndpoint = progressPanel.dataset.endpoint;
  const progressBar = progressPanel.querySelector('[data-progress-bar]');
  const progressPercent = progressPanel.querySelector('[data-progress-percent]');
  const progressMessage = progressPanel.querySelector('[data-progress-message]');
  const progressCurrent = progressPanel.querySelector('[data-progress-current]');
  const statusBadge = document.querySelector('[data-scan-status]');
  const ariaProgress = progressPanel.querySelector('[role="progressbar"]');
  const pollProgress = async () => {
    try {
      const response = await fetch(progressEndpoint, { headers: { Accept: 'application/json' } });
      if (!response.ok) throw new Error('Progress request failed');
      const state = await response.json();
      const percent = Number(state.crawl_progress) || 0;
      progressBar.style.width = `${percent}%`;
      progressPercent.textContent = `${percent}%`;
      progressMessage.textContent = state.crawl_message || state.status;
      progressCurrent.textContent = state.crawl_current_url ? `Current page: ${state.crawl_current_url}` : '';
      ariaProgress.setAttribute('aria-valuenow', String(percent));
      if (statusBadge) {
        statusBadge.textContent = state.status;
        statusBadge.className = `pill status-${String(state.status).toLowerCase()}`;
      }
      if (state.status === 'Completed' || state.status === 'Failed') {
        window.location.reload();
        return;
      }
    } catch (_error) {
      progressMessage.textContent = 'Progress connection interrupted; retrying…';
    }
    window.setTimeout(pollProgress, 800);
  };
  window.setTimeout(pollProgress, 500);
}
