import './style.css';
import { renderSignPanel } from './ui/signPanel.js';
import { renderVerifyWorkbench } from './ui/verifyWorkbench.js';
import { setVerifyOpener, loadVerifyCase, type LoadVerifyDetail } from './ui/workbenchBridge.js';
import { renderEquationPanel } from './ui/equationPanel.js';
import { renderAttackPanel } from './ui/attackPanel.js';
import { renderVectorsPanel } from './ui/vectorsPanel.js';
import { renderLinearityPanel } from './ui/linearityPanel.js';

type PanelKey = 'sign' | 'verify' | 'equation' | 'attack' | 'vectors' | 'linearity' | 'challenge';

const renderers: Record<PanelKey, (root: HTMLElement) => void> = {
  sign: renderSignPanel,
  verify: renderVerifyWorkbench,
  equation: renderEquationPanel,
  attack: renderAttackPanel,
  vectors: renderVectorsPanel,
  linearity: renderLinearityPanel,
  // The Challenge arrives in its own chunk the first time its tab opens, so the first paint stays
  // as small as before (see scripts/size-budget.mjs). It is mounted once and never drawn again, so
  // a student's program survives every change of tab. Python itself loads only on the first Run.
  challenge: (root) => {
    const mountPoint = root.querySelector<HTMLElement>('#challenge');
    if (!mountPoint) throw new Error('The Challenge mount point is missing.');
    challengeMounted = import('./student-challenge.js').then(
      ({ mountSchnorrForgeChallenge }) => { mountSchnorrForgeChallenge(mountPoint); },
      (cause: unknown) => {
        // Never leave the tab empty: say what happened and what to do.
        mountPoint.innerHTML = '<p role="alert">The Challenge could not be loaded. Check your connection, then reload this page.</p>';
        console.error(cause);
      },
    );
  },
};

/** Settles when the Challenge panel stands on the page, or when its message says why it does not. */
let challengeMounted: Promise<void> = Promise.resolve();

const rendered = new Set<PanelKey>();

function panelEl(key: PanelKey): HTMLElement {
  return document.getElementById(`panel-${key}`) as HTMLElement;
}

function ensureRendered(key: PanelKey): void {
  if (rendered.has(key)) return;
  renderers[key](panelEl(key));
  rendered.add(key);
}

function selectTab(key: PanelKey): void {
  const tabs = Array.from(document.querySelectorAll<HTMLButtonElement>('.tab-btn'));
  for (const tab of tabs) {
    const isActive = tab.dataset.panel === key;
    tab.setAttribute('aria-selected', String(isActive));
    tab.tabIndex = isActive ? 0 : -1;
    tab.classList.toggle('active', isActive);
    const panel = panelEl(tab.dataset.panel as PanelKey);
    panel.hidden = !isActive;
  }
  ensureRendered(key);
}

/** Old names of the Challenge link; each one opens the Challenge tab. */
const CHALLENGE_HASHES = ['#challenge', '#student-adversary', '#attack-challenge'];

/** Opening the Challenge by hand puts #challenge in the address, and any other tab takes it out. */
function openTabByHand(key: PanelKey): void {
  if (key === 'challenge') {
    if (location.hash !== '#challenge') history.replaceState(null, '', `${location.pathname}${location.search}#challenge`);
  } else if (CHALLENGE_HASHES.includes(location.hash)) {
    history.replaceState(null, '', `${location.pathname}${location.search}`);
  }
  selectTab(key);
}

function wireTabs(): void {
  const tabs = Array.from(document.querySelectorAll<HTMLButtonElement>('.tab-btn'));
  tabs.forEach((tab, i) => {
    tab.addEventListener('click', () => {
      openTabByHand(tab.dataset.panel as PanelKey);
      // A click shows the panel from its top, just under the site header (the panel's
      // scroll-margin-top). Only on a click: arrow keys keep the focused tab in view, and
      // the first load does not scroll at all.
      panelEl(tab.dataset.panel as PanelKey).scrollIntoView({ block: 'start' });
    });
    // Roving-tabindex arrow-key navigation across the tablist (WAI-ARIA pattern).
    tab.addEventListener('keydown', (e) => {
      let next = -1;
      if (e.key === 'ArrowRight') next = (i + 1) % tabs.length;
      else if (e.key === 'ArrowLeft') next = (i - 1 + tabs.length) % tabs.length;
      else if (e.key === 'Home') next = 0;
      else if (e.key === 'End') next = tabs.length - 1;
      if (next >= 0) {
        e.preventDefault();
        tabs[next].focus();
        openTabByHand(tabs[next].dataset.panel as PanelKey);
      }
    });
  });
}

// A "Load in Verify Workbench" action (from the vectors table) renders the
// workbench if needed, switches to it, then loads the public case.
setVerifyOpener((detail?: LoadVerifyDetail) => {
  ensureRendered('verify');
  selectTab('verify');
  if (detail) loadVerifyCase(detail);
});

wireTabs();

// Permalink: #verify?pk=..&sig=..&msg=.. opens the workbench pre-loaded with a
// PUBLIC verification case. Only public artifacts are ever read from the URL.
function openFromHash(): boolean {
  const hash = location.hash.replace(/^#/, '');
  if (!hash.startsWith('verify')) return false;
  const q = new URLSearchParams(hash.slice(hash.indexOf('?') + 1));
  const pk = q.get('pk');
  const sig = q.get('sig');
  const msg = q.get('msg') ?? '';
  ensureRendered('verify');
  selectTab('verify');
  if (pk && sig) loadVerifyCase({ pubkeyHex: pk, sigHex: sig, msgHex: msg });
  return true;
}

/**
 * #challenge, the two older names for it, and shared-program links (#share=...) open the Challenge
 * tab, at page load and on every hash change. The older names become #challenge.
 */
function openChallengeFromHash(): boolean {
  const shared = location.hash.startsWith('#share=');
  if (!shared && !CHALLENGE_HASHES.includes(location.hash)) return false;
  if (!shared && location.hash !== '#challenge') history.replaceState(null, '', `${location.pathname}${location.search}#challenge`);
  selectTab('challenge');
  // The page has its final height only after the panel's chunk has arrived, so scroll after that.
  void challengeMounted.then(() => requestAnimationFrame(() => panelEl('challenge').scrollIntoView({ block: 'start' })));
  return true;
}

if (!openFromHash() && !openChallengeFromHash()) selectTab('sign');
window.addEventListener('hashchange', openFromHash);
window.addEventListener('hashchange', openChallengeFromHash);
