// PolyZing landing page. Everything here is an enhancement: the page is complete without this
// script, and nothing it does moves anything unless the visitor allows motion.
'use strict';

(() => {
  const root = document.documentElement;
  const motion = matchMedia('(prefers-reduced-motion: no-preference)');
  const canObserve = 'IntersectionObserver' in window;
  root.classList.add('js');

  // True once enough of an observed element is on screen. One too tall for the window ever to
  // show that share of it (a small window, a deep zoom) counts as soon as any of it shows, so
  // nothing can stay hidden for good.
  const onScreen = (entry, share) =>
    entry.isIntersecting &&
    (entry.intersectionRatio >= share || entry.boundingClientRect.height * share > innerHeight / 2);

  // Section reveals. Only sections still below the fold are hidden, so nothing on screen
  // flickers at load, and each one is shown once and then forgotten. Returns "show the rest".
  const initReveals = () => {
    if (!canObserve || !motion.matches) return () => {};
    const SHARE = 0.15;
    const waiting = new Set();
    const observer = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) if (onScreen(entry, SHARE)) show(entry.target);
      },
      { threshold: [0, SHARE] },
    );
    const show = (section) => {
      section.classList.remove('wait');
      observer.unobserve(section);
      waiting.delete(section);
    };
    for (const section of document.querySelectorAll('[data-reveal]')) {
      if (section.getBoundingClientRect().top < innerHeight) continue;
      section.classList.add('wait');
      waiting.add(section);
      observer.observe(section);
    }
    return () => {
      for (const section of [...waiting]) show(section);
    };
  };

  // The hero demo: trade arrives (1), rule matches (2), alert delivered (3), one cycle per
  // destination tab. It keeps its final state until it is first on screen, then runs only while
  // it is on screen, the tab is visible, and neither the pointer nor the focus is inside it;
  // it stops after the last cycle. Returns "stop now".
  const initDemo = () => {
    const demo = document.getElementById('demo');
    if (!demo) return () => {};
    const lanes = demo.querySelector('.lanes');
    const toggle = demo.querySelector('.demo-toggle');
    const tabs = [...demo.querySelectorAll('[role="tab"]')];
    // Milliseconds to rest in step 0, 1, 2 and 3 before moving on.
    const REST = [500, 1000, 900, 4200];
    const LAST = REST.length - 1;
    const SHARE = 0.35;

    let step = LAST;
    let cycle = 0;
    let timer = 0;
    let swaps = 0;
    let inView = false;
    let hovered = false;
    let focused = false;
    let paused = false;
    let done = true;
    // Armed, but not yet played: the first time it is on screen starts it.
    let fresh = canObserve && motion.matches;

    const setStep = (next) => {
      step = next;
      demo.dataset.step = String(next);
    };

    const apply = (tab) => {
      for (const other of tabs) {
        const on = other === tab;
        other.setAttribute('aria-selected', String(on));
        other.tabIndex = on ? 0 : -1;
        document.getElementById(other.getAttribute('aria-controls')).classList.toggle('on', on);
      }
    };

    // Crossfade through a view transition where there is one; the stylesheet's opacity
    // crossfade covers the rest, and with reduced motion the swap is instant.
    const select = async (tab, animate) => {
      if (!animate || !motion.matches || !document.startViewTransition) {
        apply(tab);
        return;
      }
      swaps += 1;
      const mine = swaps;
      demo.classList.add('vt');
      try {
        await document.startViewTransition(() => apply(tab)).finished;
      } finally {
        if (mine === swaps) demo.classList.remove('vt');
      }
    };

    const running = () =>
      motion.matches && inView && !document.hidden && !hovered && !focused && !paused && !done;

    const advance = () => {
      if (step < LAST) {
        setStep(step + 1);
      } else if (cycle + 1 < tabs.length) {
        cycle += 1;
        setStep(0);
        apply(tabs[cycle]);
      } else {
        done = true;
      }
      sync();
    };

    const sync = () => {
      clearTimeout(timer);
      timer = running() ? setTimeout(advance, REST[step]) : 0;
      toggle.textContent = fresh ? 'Play' : done ? 'Replay' : paused ? 'Play' : 'Pause';
    };

    const restart = () => {
      fresh = false;
      cycle = 0;
      done = false;
      paused = false;
      apply(tabs[0]);
      setStep(0);
      sync();
    };

    const stop = () => {
      fresh = false;
      done = true;
      setStep(LAST);
      sync();
    };

    // Choosing a destination by hand ends the replay on the delivered alert.
    const choose = async (tab) => {
      const animate = step === LAST;
      stop();
      await select(tab, animate);
    };

    toggle.addEventListener('click', () => {
      if (fresh || done) {
        restart();
        return;
      }
      paused = !paused;
      sync();
    });
    for (const tab of tabs) tab.addEventListener('click', () => choose(tab));
    demo.querySelector('[role="tablist"]').addEventListener('keydown', (event) => {
      const at = tabs.indexOf(document.activeElement);
      const to = { ArrowRight: at + 1, ArrowLeft: at - 1, Home: 0, End: tabs.length - 1 }[event.key];
      if (at < 0 || to === undefined) return;
      event.preventDefault();
      const tab = tabs[(to + tabs.length) % tabs.length];
      tab.focus();
      return choose(tab);
    });

    lanes.addEventListener('pointerenter', () => {
      hovered = true;
      sync();
    });
    lanes.addEventListener('pointerleave', () => {
      hovered = false;
      sync();
    });
    lanes.addEventListener('focusin', () => {
      focused = true;
      sync();
    });
    lanes.addEventListener('focusout', (event) => {
      focused = lanes.contains(event.relatedTarget);
      sync();
    });
    document.addEventListener('visibilitychange', sync);

    if (canObserve) {
      new IntersectionObserver(
        (entries) => {
          inView = onScreen(entries[entries.length - 1], SHARE);
          if (inView && fresh) restart();
          else sync();
        },
        { threshold: [0, SHARE] },
      ).observe(demo);
    }
    sync();
    return stop;
  };

  // Copy buttons. A blocked clipboard is reported, and the text is selected so the visitor
  // can still copy it by hand.
  const initCopy = () => {
    for (const button of document.querySelectorAll('.copy')) {
      const source = document.getElementById(button.dataset.copy);
      const status = button.nextElementSibling;
      let reset = 0;
      button.addEventListener('click', async () => {
        let copied = true;
        try {
          await navigator.clipboard.writeText(source.textContent.trim());
        } catch {
          copied = false;
          getSelection().selectAllChildren(source);
        }
        button.textContent = copied ? 'Copied' : 'Selected';
        status.textContent = copied
          ? 'Copied to the clipboard.'
          : 'Copying is blocked here. The text is selected, so you can copy it yourself.';
        clearTimeout(reset);
        reset = setTimeout(() => {
          button.textContent = 'Copy';
          status.textContent = '';
        }, 1600);
      });
    }
  };

  const showAll = initReveals();
  const stopDemo = initDemo();
  initCopy();
  motion.addEventListener('change', () => {
    if (motion.matches) return;
    showAll();
    stopDemo();
  });
})();
