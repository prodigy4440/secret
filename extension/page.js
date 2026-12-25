// Runs in the page of a sign-in, apart from the page's own scripts. Finds the form, and fills it in and sends it
// in one go. Never reads a value.
globalThis.secretPage ??= (() => {
  const CODE = /(^|[^a-z])(otp|totp|mfa|2fa|passcode)([^a-z]|$)|(verification|security|auth|one.?time|sms|login).?code/i;
  const isShown = (one) => one.checkVisibility({ visibilityProperty: true });
  // What was filled in here. A script can go on in the same page.
  let filled = [];

  function kind(input) {
    if (input.disabled || input.readOnly || !isShown(input)) return undefined;
    const says = input.autocomplete.split(" ").pop();
    const name = `${input.name} ${input.id}`;
    if (says === "one-time-code" || CODE.test(name)) return "code";
    if (says === "new-password") return "newPassword";
    if (input.type === "password") return "password";
    if (!["text", "email", "tel"].includes(input.type)) return undefined;
    return says === "username" || says === "email" || /user|login|e-?mail/i.test(name) ? "username" : undefined;
  }

  // Every form with such fields. Those outside of any form count as one.
  function find() {
    const forms = new Map();
    for (const input of document.querySelectorAll("input")) {
      const field = kind(input);
      if (field) forms.set(input.form, [...(forms.get(input.form) ?? []), { field, input }]);
    }
    return forms;
  }

  // The one that Enter would press.
  const button = (form) =>
    [...form.elements].find((one) => one.type === "submit" && isShown(one));

  // Not `form.action`, which is an input if the page has one with that name.
  function setting(form, pressed, name) {
    return pressed?.getAttribute(`form${name}`) ?? form.getAttribute(name) ?? "";
  }
  const target = (form, pressed) => new URL(setting(form, pressed, "action") || location.href, document.baseURI).href;

  function look() {
    const forms = find();
    const [form] = forms.size === 1 ? forms.keys() : [];
    return {
      forms: forms.size,
      fields: [...forms.values()].flat().slice(0, 20).map((one) => one.field),
      target: form ? target(form, button(form)) : "",
      isOpen: filled.some((input) => input.isConnected && isShown(input)),
      isError: performance.getEntriesByType("navigation")[0]?.responseStatus >= 400,
    };
  }

  function put(input, text) {
    input.value = text;
    input.dispatchEvent(new Event("input", { bubbles: true }));
    input.dispatchEvent(new Event("change", { bubbles: true }));
  }

  // Answers "sent", or why nothing was sent.
  async function fill(address, destination, values) {
    // Exactly what the user was asked about, or nothing.
    const same = () => {
      const forms = find();
      if (location.href !== address || forms.size !== 1) return undefined;
      const [[form, inputs]] = forms;
      if (!form || target(form, button(form)) !== destination || inputs.length !== values.length) return undefined;
      return values.every(({ field }) => inputs.some((one) => one.field === field)) ? { form, inputs } : undefined;
    };
    const found = same();
    if (!found) return "changed";
    const { form, inputs } = found;
    const empty = () => inputs.forEach(({ input }) => put(input, ""));
    for (const { field, text } of values) put(inputs.find((one) => one.field === field).input, text);
    // Some sites let the button be pressed only after they have noticed the text.
    for (let tries = 0; button(form)?.disabled; tries++) {
      if (tries === 5) { empty(); return "changed"; }
      await new Promise((done) => setTimeout(done, 200));
    }
    if (same()?.form !== form) { empty(); return "changed"; }

    const pressed = button(form);
    const checks = !form.hasAttribute("novalidate") && !pressed?.hasAttribute("formnovalidate");
    if (checks && !form.checkValidity()) { empty(); return "invalid"; }

    let refused;
    const refuse = (event, reason) => { refused = reason; event.preventDefault(); event.stopImmediatePropagation(); };
    const isPost = setting(form, pressed, "method").toLowerCase() === "post";
    // Before the page's own scripts, which can end the event.
    const before = (event) => {
      if (event.target === form && target(form, event.submitter) !== destination) refuse(event, "changed");
    };
    const after = (event) => {
      // A site that sends it with a script has stopped the usual way by now. Otherwise the password would become
      // part of an address.
      if (event.target === form && !event.defaultPrevented && !isPost) refuse(event, "unsafe");
    };
    window.addEventListener("submit", before, true);
    window.addEventListener("submit", after);
    // If a script ends the event early, or sends the form by itself, there is still no password in an address.
    const old = form.getAttribute("method");
    if (!isPost) {
      form.setAttribute("method", "post");
      pressed?.removeAttribute("formmethod");
    }
    filled = inputs.map(({ input }) => input);
    if (pressed) pressed.click(); else form.requestSubmit();
    window.removeEventListener("submit", before, true);
    window.removeEventListener("submit", after);
    if (!refused) return "sent";
    if (!isPost) old === null ? form.removeAttribute("method") : form.setAttribute("method", old);
    filled = [];
    empty();
    return refused;
  }

  return { look, fill };
})();
