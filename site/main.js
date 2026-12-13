// PolyZing landing page. Everything here is an enhancement: the page is complete without this
// script, and nothing it does moves anything unless the visitor allows motion.
'use strict';

(() => {
  const root = document.documentElement;
  const motion = matchMedia('(prefers-reduced-motion: no-preference)');
  const canObserve = 'IntersectionObserver' in window;
  root.classList.add('js');

  // True once enough of a section is on screen to reveal it. One too tall for the window ever
  // to show that share of it (a small window, a deep zoom) counts as soon as any of it shows,
  // so nothing can stay hidden for good.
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

  // The hero demo: trade arrives (1), rule matches (2), alert delivered (3), one run per
  // destination tab, then it rests on the delivered alert. It moves only while playback is
  // allowed: motion is allowed, the panel is on screen, the browser tab is visible, and neither
  // the pointer nor the focus is inside the panel. Held in between, it never waits on the empty
  // step 0: it shows the delivered alert that came before. Without IntersectionObserver the
  // script cannot tell that the panel is on screen, so it never plays and the control stays
  // hidden. Returns "stop now".
  const initDemo = () => {
    const demo = document.getElementById('demo');
    if (!demo) return () => {};
    const lanes = demo.querySelector('.lanes');
    const previews = demo.querySelector('.previews');
    const toggle = demo.querySelector('.demo-toggle');
    const tabs = [...demo.querySelectorAll('[role="tab"]')];
    // Milliseconds to rest in step 0, 1, 2 and 3 before moving on.
    const REST = [500, 1000, 900, 4200];
    const LAST = REST.length - 1;
    const SHARE = 0.35;
    // rest: on the last delivered alert, nothing to play. playing: moving whenever playback is
    // allowed. paused: frozen by the control. The control names what a click does.
    const LABEL = { rest: 'Replay', playing: 'Pause', paused: 'Play' };
    const ON_CLICK = { rest: 'playing', playing: 'paused', paused: 'playing' };

    let mode = canObserve && motion.matches ? 'playing' : 'rest';
    // The place in the sequence. Cycle -1 is "before the first run": the panel still shows
    // the delivered alert it loaded with.
    let cycle = -1;
    let step = LAST;
    let timer = 0;
    // The destination that should be showing. A view transition's update runs a frame after it
    // was asked for and applies this, so a choice made in between is not undone.
    let current = tabs[0];
    let fading = false;
    let inView = false;
    // The script can start late, with the pointer already resting on the panel or the focus
    // already inside it, and neither will send an event to say so.
    let hovered = lanes.matches(':hover');
    let focused = lanes.contains(document.activeElement);

    const setStep = (next) => {
      step = next;
      demo.dataset.step = String(next);
      // Before the alert is delivered its preview is invisible, so it must not take focus.
      previews.inert = next !== LAST;
    };

    const apply = (tab) => {
      current = tab;
      for (const other of tabs) {
        const on = other === tab;
        other.setAttribute('aria-selected', String(on));
        other.tabIndex = on ? 0 : -1;
        document.getElementById(other.getAttribute('aria-controls')).classList.toggle('on', on);
      }
    };

    // Crossfade through a view transition where there is one and none is running; otherwise
    // the swap is immediate and the stylesheet fades the chosen preview in. With reduced
    // motion nothing fades.
    const select = async (tab, animate) => {
      if (!animate || fading || !motion.matches || !document.startViewTransition) {
        apply(tab);
        return;
      }
      current = tab;
      fading = true;
      demo.classList.add('vt');
      try {
        await document.startViewTransition(() => apply(current)).finished;
      } finally {
        fading = false;
        demo.classList.remove('vt');
      }
    };

    const allowed = () =>
      motion.matches && inView && !document.hidden && !hovered && !focused;

    // One place forward: the next step, the next destination's run, or the end.
    const forward = () => {
      if (step < LAST) {
        setStep(step + 1);
      } else if (cycle + 1 < tabs.length) {
        cycle += 1;
        apply(tabs[cycle]);
        setStep(0);
      } else {
        mode = 'rest';
      }
    };

    // Shows a delivered alert without ending the run: this run's own, or from the empty step 0
    // the one before it.
    const settle = () => {
      if (step === 0) {
        cycle -= 1;
        if (cycle >= 0) apply(tabs[cycle]);
      }
      setStep(LAST);
    };

    // The one place that moves the sequence or schedules its next move.
    const sync = () => {
      clearTimeout(timer);
      timer = 0;
      if (mode === 'playing') {
        const go = allowed();
        if (!go && step === 0) settle();
        // The first run needs no rest before it.
        if (go && cycle < 0) forward();
        if (go) {
          timer = setTimeout(() => {
            forward();
            sync();
          }, REST[step]);
        }
      }
      toggle.textContent = LABEL[mode];
    };

    const stop = () => {
      mode = 'rest';
      setStep(LAST);
      sync();
    };

    // Choosing a destination by hand ends the run on the delivered alert.
    const choose = async (tab) => {
      const animate = step === LAST;
      stop();
      await select(tab, animate);
    };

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

    if (canObserve) {
      demo.classList.add('playable');
      toggle.addEventListener('click', () => {
        if (mode === 'rest') cycle = -1;
        mode = ON_CLICK[mode];
        sync();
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
        // The focus must not rest beside a preview that is still invisible.
        if (step < LAST) settle();
        sync();
      });
      lanes.addEventListener('focusout', (event) => {
        focused = lanes.contains(event.relatedTarget);
        sync();
      });
      document.addEventListener('visibilitychange', sync);
      // On screen means SHARE of the panel, or half the window where the panel is too tall to
      // show that much (a phone, a deep zoom). The steps let the browser report either.
      new IntersectionObserver(
        (entries) => {
          const entry = entries[entries.length - 1];
          const need = Math.min(entry.boundingClientRect.height * SHARE, innerHeight / 2);
          inView = entry.isIntersecting && entry.intersectionRect.height >= need;
          sync();
        },
        { threshold: [0, 0.05, 0.1, 0.15, 0.2, 0.25, 0.3, SHARE] },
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
