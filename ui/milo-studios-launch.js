// MYLO Studios - rail launcher.
//
// ============================================================================
// WHY A SEPARATE MODULE AND NOT A VIEW
// ============================================================================
//
// MYLO Studios is a VIEW now: it is mounted into the `view-studios` panel
// of the workbench, directly under the Chat destination, and the studios
// module fills that panel. It used to be a second WINDOW, and the reason
// it could be was a product one: a production run outlives the workbench
// window, so it must not die with a panel that is hidden.
//
// Both are true at once, and this module is where they meet. The RUN lives
// in the backend orchestrator, not in the panel: the panel is a view onto
// a run that keeps going after the window is closed. The launcher owns the
// DESTINATION, and the destination is a view.
//
// ============================================================================
// WHY THE BUTTON IS IN THE MARKUP
// -------------------------------
//
// `VIEWS` drives three things at once: which panel is shown, which palette
// entries exist, and which Ctrl+digit chord each destination gets
// (`viewShortcut` is `VIEWS.indexOf(id) + 1`). The studios are a panel
// like every other, so their button is part of the markup - one control,
// one owner, one place that says which destination is current.
//
// ============================================================================
// THE WINDOW IS STILL THERE
// -------------------------
//
// `open_studio_window` is not dead code. It is the FALLBACK: if the
// in-surface panel cannot be mounted - a broken module, a webview that
// refused the markup - the destination still opens, in a window, instead
// of becoming a button that does nothing. A control that cannot fail
// open is a control that fails silently.
const STUDIOS_LABEL = 'MYLO Studios';

// A clapperboard-ish glyph. Distinct from every other rail icon at 20px:
// the other ones are a chat bubble, a folder, a cube, a bar chart, a
// headset, a grid, a card and sliders, and a ninth variation on those
// would be misread as one of them.
const STUDIOS_ICON = 'M3.5 5.5h13v9h-13zM3.5 5.5l2.5-2.5h13v2.5M16.5 14.5l2.5-2.5h-13v2.5M7 8.5l6 3.5-6 3.5z';

export function installStudiosLauncher(ctx) {
  const { invoke, notice } = ctx;

  /**
   * Open, or focus if already open. Errors are stated, never swallowed.
   *
   * The host owns `ctx.open` when it supplies one. Two openers for one
   * destination is how the rail button and the palette entry end up
   * disagreeing about whether the window opened - and, worse, how a
   * renamed Tauri command survives in one caller and not the other. When
   * the host provides the function, that function IS the opener and this
   * one is a thin forwarder; otherwise the standalone path below is used,
   * so the module still works mounted on its own.
   */
  async function open() {
    if (typeof ctx.open === 'function') {
      try {
        await ctx.open();
      } catch (e) {
        notice('MYLO Studios could not be opened: ' +
          (e && e.message ? e.message : String(e)), 8000);
      }
      return;
    }
    try {
      const res = await invoke('open_studio_window', {});
      if (res && res.focused) {
        notice('MYLO Studios is already open - the window was brought to the front.');
      }
    } catch (e) {
      // A window that refuses to open is a real fault: a second-instance
      // policy, a missing frontend bundle, a wedged webview. Saying so
      // beats a button that does nothing and looks broken.
      notice('MYLO Studios could not be opened: ' +
        (e && e.message ? e.message : String(e)), 8000);
    }
  }

  function install() {
    const nav = document.querySelector('.rail-nav');
    if (!nav) return null;

    // The button is part of the markup now, because the studios are a
    // view and a view's button belongs to the view's markup. A button
    // built at runtime would be a second control for the same
    // destination, and the two could disagree about which one is
    // pressed.
    let b = document.getElementById('tab-studios');
    const created = !b;
    if (created) {
      b = document.createElement('button');
      b.type = 'button';
      b.id = 'tab-studios';
      b.className = 'nav-btn';
      // `button`, not `tab`: this control opens a view, and announcing it
      // as a tab would tell a screen reader the wrong thing about what
      // activating it does.
      b.setAttribute('role', 'button');
      b.setAttribute('aria-haspopup', 'dialog');
      b.setAttribute('aria-label', STUDIOS_LABEL + ' - autonomous film production');
      b.title = STUDIOS_LABEL + ' - autonomous film production';

      const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
      svg.setAttribute('viewBox', '0 0 20 20');
      svg.setAttribute('aria-hidden', 'true');
      const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
      path.setAttribute('d', STUDIOS_ICON);
      svg.appendChild(path);
      b.appendChild(svg);

      const span = document.createElement('span');
      span.textContent = STUDIOS_LABEL;
      b.appendChild(span);

      // Directly after Chat: the two things a user opens MYLO to do are
      // "have it build something" and "have it make something", and they
      // belong next to each other at the top of the rail.
      const chat = document.getElementById('tab-chat');
      if (chat && chat.parentNode === nav) {
        nav.insertBefore(b, chat.nextSibling);
      } else {
        nav.appendChild(b);
      }

      // The rail is a `role="tablist"`. A button that opens a view is not
      // a tab, and a tablist that contains non-tabs lies about every other
      // member to assistive technology. The nav keeps `role="tablist"` for
      // the tabs it actually has, and this button sits outside it.
      b.classList.add('nav-external');
    }

    // A button that is part of the markup already has a click handler:
    // the host wires every rail tab to its view. Attaching a second one
    // would open the destination twice.
    if (created) b.addEventListener('click', open);

    // Palette entry. The command palette is how a user reaches anything
    // that has no chord, and this button deliberately has no chord.
    if (typeof ctx.registerViewItems === 'function') {
      ctx.registerViewItems([{
        label: STUDIOS_LABEL,
        hint: 'View',
        run: open,
      }]);
    }

    // A chord, because the rail button has none and every other rail
    // destination does. Ctrl+Shift+S is unused in this surface and reads
    // as "studio" in an English layout as well as a German one.
    //
    // Bound here rather than through a host callback: the workbench owns
    // Ctrl+digit for its views, and a launcher that had to be granted a
    // hook to exist would be a launcher that silently loses its chord the
    // day the host's hook list changes shape.
    const onKey = (e) => {
      if (!e.ctrlKey || !e.shiftKey) return;
      if (e.altKey || e.metaKey) return;
      if (String(e.key).toLowerCase() !== 's') return;
      e.preventDefault();
      open();
    };
    document.addEventListener('keydown', onKey);
    b.addEventListener('milo-studios:teardown', () => {
      document.removeEventListener('keydown', onKey);
    });

    return b;
  }

  // NO `onView` HERE, and its absence is deliberate rather than an
  // oversight.
  //
  // The two add-ons that DO own a panel inside `#shell` publish one:
  // `setView` calls `state.eng.onView(name)` and `state.studio.onView(name)`
  // on every switch, because a panel that is hidden still holds data that
  // has gone stale. This launcher owns no panel of its own: the studios
  // panel is mounted by `milo-studios.js`, and the workbench asks THAT
  // module directly when the view is entered.
  //
  // Publishing an `onView` here would advertise a hook the host does not
  // call - and a hook nobody calls is a claim that rots.
  return {
    install,
    open,
  };
}

export { STUDIOS_LABEL };
